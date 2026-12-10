"""Versioned HTTP API routes with scoped bearer authentication."""

from __future__ import annotations

import hmac
import json
import logging
import time
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import ValidationError

from incident_platform import __version__
from incident_platform.config import Settings
from incident_platform.console import CONSOLE_DIR
from incident_platform.correlation.service import CorrelationService
from incident_platform.ingestion.rate_limiter import SlidingWindowRateLimiter
from incident_platform.observability.logging import log_event
from incident_platform.observability.metrics import (
    CIRCUIT_BREAKER_OPEN,
    WEBHOOK_ACK_LATENCY,
    WEBHOOKS_RECEIVED,
    render_prometheus_metrics,
    sync_store_metrics,
)
from incident_platform.schemas import AlertmanagerWebhookPayload, ApprovalDecisionRequest
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.workers.runner import DurableWorkerPool

logger = logging.getLogger("incident_platform.ingestion")

_CONSOLE_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; "
        "script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

_CONSOLE_ASSETS: dict[str, tuple[str, str]] = {
    "console.css": ("console.css", "text/css; charset=utf-8"),
    "console.js": ("console.js", "application/javascript; charset=utf-8"),
    "icon.svg": ("icon.svg", "image/svg+xml"),
}


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer Authorization header",
        )
    token = auth_header[len("Bearer ") :].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token",
        )
    return token


def require_webhook_auth(request: Request) -> None:
    """Verify Alertmanager ingestion bearer token (`alerts:ingest` scope)."""
    settings: Settings = request.app.state.settings
    token = _extract_bearer_token(request)
    expected = settings.WEBHOOK_AUTH_TOKEN.get_secret_value()
    if not expected or not hmac.compare_digest(token, expected):
        WEBHOOKS_RECEIVED.labels(outcome="rejected").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid webhook ingestion credentials",
        )


def require_operator_principal(request: Request) -> str:
    """Resolve authenticated operator principal from scoped token (`approvals:decide`)."""
    settings: Settings = request.app.state.settings
    auth_fail_limiter: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "auth_fail_limiter", None
    )
    client_host = request.client.host if request.client else "unknown"
    fail_key = f"op-auth:{client_host}"
    if auth_fail_limiter is not None and auth_fail_limiter.is_limited(fail_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed operator authentication attempts",
        )
    try:
        token = _extract_bearer_token(request)
    except HTTPException:
        if auth_fail_limiter is not None:
            auth_fail_limiter.allow(fail_key)
        raise
    principal = settings.resolve_operator_principal(token)
    if principal is None:
        if auth_fail_limiter is not None:
            auth_fail_limiter.allow(fail_key)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operator credentials required for this operation",
        )
    return principal


def enforce_rate_limit(request: Request) -> None:
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
    client_host = request.client.host if request.client else "unknown"
    if not limiter.allow(client_host):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
        )


def _enqueue_resolved_notifications(
    request: Request,
    background_tasks: BackgroundTasks,
    resolved_items: list[dict[str, object]],
) -> None:
    notifier = getattr(request.app.state, "notifier", None)
    if notifier is None or not resolved_items:
        return
    for item in resolved_items:
        background_tasks.add_task(
            notifier.notify,
            event_type="INCIDENT_RESOLVED",
            incident_id=str(item.get("incident_id", "")),
            alertname=str(item.get("alertname", "UnknownAlert")),
            service=str(item.get("service", "unknown")),
            instance=str(item.get("instance", "global")),
            severity=str(item.get("severity", "info")),
            note="Resolved by upstream Alertmanager notification.",
        )


def build_router() -> APIRouter:
    router = APIRouter()

    @router.get("/")
    async def root_descriptor() -> dict[str, str]:
        return {
            "product": "OpsWeft",
            "descriptor": "Incident Intelligence & Verified Remediation Platform",
            "tagline": "Signals in. Verified recovery out.",
            "version": __version__,
            "console_url": "/console",
            "docs_url": "/docs",
            "readyz_url": "/readyz",
            "metrics_url": "/metrics",
        }

    @router.get("/console")
    async def operator_console() -> HTMLResponse:
        html_text = (CONSOLE_DIR / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(content=html_text, headers=_CONSOLE_SECURITY_HEADERS)

    @router.get("/console/assets/{asset_name}")
    async def operator_console_asset(asset_name: str) -> Response:
        asset = _CONSOLE_ASSETS.get(asset_name)
        if asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Console asset not found",
            )
        filename, media_type = asset
        raw = (CONSOLE_DIR / filename).read_bytes()
        return Response(content=raw, media_type=media_type, headers=_CONSOLE_SECURITY_HEADERS)

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/readyz")
    async def readyz(request: Request) -> Response:
        store: SQLiteStore = request.app.state.store
        settings: Settings = request.app.state.settings

        def _read_ready() -> tuple[bool, dict[str, Any], dict[str, int]]:
            ok = store.check_health()
            br = store.get_circuit_breaker_state() if ok else {}
            qc = store.get_queue_counts() if ok else {}
            return ok, br, qc

        db_ok, breaker, queue_counts = await store.run_read(_read_ready)
        CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
        payload = {
            "product": "OpsWeft",
            "status": "ready" if db_ok else "degraded",
            "sqlite_ok": db_ok,
            "dry_run": settings.DRY_RUN,
            "slack_live": settings.live_slack_active,
            "dqn_mode": settings.DQN_MODE,
            "circuit_breaker_open": bool(breaker.get("open")),
            "queue_counts": queue_counts,
        }
        return JSONResponse(
            content=payload,
            status_code=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @router.get("/metrics")
    async def metrics(request: Request) -> Response:
        store: SQLiteStore = request.app.state.store

        def _sync_and_render() -> tuple[bytes, str]:
            if store.check_health():
                sync_store_metrics(store)
            return render_prometheus_metrics()

        data, content_type = await store.run_read(_sync_and_render)
        return Response(content=data, media_type=content_type)

    @router.post(
        "/api/v1/alerts/webhook",
        dependencies=[Depends(enforce_rate_limit), Depends(require_webhook_auth)],
    )
    async def ingest_alertmanager_webhook(
        request: Request,
        background_tasks: BackgroundTasks,
    ) -> JSONResponse:
        t0 = time.perf_counter()
        settings: Settings = request.app.state.settings
        raw_body = await request.body()
        if len(raw_body) > settings.MAX_WEBHOOK_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Webhook payload exceeds maximum size",
            )
        try:
            body_json = json.loads(raw_body.decode("utf-8"))
            payload = AlertmanagerWebhookPayload.model_validate(body_json)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            WEBHOOKS_RECEIVED.labels(outcome="rejected").inc()
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid Alertmanager payload: {exc}",
            ) from exc

        store: SQLiteStore = request.app.state.store
        correlator: CorrelationService = request.app.state.correlator
        worker_pool: DurableWorkerPool = request.app.state.worker_pool

        summary = await store.run_write(correlator.ingest_batch_sync, payload)
        if summary.accepted:
            worker_pool.notify()
        if summary.resolved:
            _enqueue_resolved_notifications(request, background_tasks, summary.resolved)

        elapsed = time.perf_counter() - t0
        WEBHOOK_ACK_LATENCY.observe(elapsed)
        log_event(
            logger,
            "info",
            "Webhook batch processed",
            accepted_count=len(summary.accepted),
            deduplicated_count=len(summary.deduplicated),
            resolved_count=len(summary.resolved),
            ignored_count=len(summary.ignored),
            ack_ms=round(elapsed * 1000.0, 2),
        )

        http_status = (
            status.HTTP_202_ACCEPTED
            if (summary.accepted or summary.deduplicated or summary.resolved)
            else status.HTTP_200_OK
        )
        return JSONResponse(
            status_code=http_status,
            content={
                "status": "accepted" if summary.accepted else "processed",
                "accepted": summary.accepted,
                "deduplicated": summary.deduplicated,
                "resolved": summary.resolved,
                "ignored": summary.ignored,
            },
        )

    @router.get(
        "/api/v1/incidents",
        dependencies=[Depends(require_operator_principal)],
    )
    async def list_incidents(
        request: Request,
        incident_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        rows = await store.run_read(
            store.list_incidents, status=incident_status, limit=limit, offset=offset
        )
        return {"items": rows, "count": len(rows)}

    @router.get(
        "/api/v1/incidents/{incident_id}",
        dependencies=[Depends(require_operator_principal)],
    )
    async def get_incident(request: Request, incident_id: str) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        detail = await store.run_read(store.get_incident_detail, incident_id)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found",
            )
        return dict(detail)

    @router.get(
        "/api/v1/approvals",
        dependencies=[Depends(require_operator_principal)],
    )
    async def list_approvals(
        request: Request,
        approval_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        rows = await store.run_read(
            store.list_approvals, status=approval_status, limit=limit, offset=offset
        )
        return {"items": rows, "count": len(rows)}

    @router.get(
        "/api/v1/system/overview",
        dependencies=[Depends(require_operator_principal)],
    )
    async def system_overview(request: Request) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        settings: Settings = request.app.state.settings

        def _read_overview() -> (
            tuple[bool, bool, dict[str, Any], dict[str, int], dict[str, int], int]
        ):
            db_ok = store.check_health()
            if not db_ok:
                return False, False, {}, {}, {}, 0
            return (
                True,
                store.verify_audit_chain(),
                store.get_circuit_breaker_state(),
                store.get_incident_status_counts(),
                store.get_queue_counts(),
                len(store.list_approvals(status="PENDING_APPROVAL", limit=200)),
            )

        (
            db_ok,
            audit_ok,
            breaker,
            inc_counts,
            queue_counts,
            pending_approvals,
        ) = await store.run_read(_read_overview)
        return {
            "product": "OpsWeft",
            "version": __version__,
            "health": {
                "sqlite_ok": db_ok,
                "audit_chain_valid": audit_ok,
                "circuit_breaker": breaker,
            },
            "runtime_flags": {
                "app_env": settings.APP_ENV,
                "dry_run": settings.DRY_RUN,
                "auto_remediate": settings.AUTO_REMEDIATE,
                "llm_provider": settings.LLM_PROVIDER,
                "ollama_model": settings.OLLAMA_MODEL,
                "slack_live": settings.live_slack_active,
                "dqn_mode": settings.DQN_MODE,
            },
            "incident_counts": inc_counts,
            "pending_approvals_count": pending_approvals,
            "queue_counts": queue_counts,
        }

    @router.post("/api/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        request: Request,
        approval_id: str,
        body: ApprovalDecisionRequest,
        principal: str = Depends(require_operator_principal),
    ) -> JSONResponse:
        store: SQLiteStore = request.app.state.store
        worker_pool: DurableWorkerPool = request.app.state.worker_pool
        client_ip = request.client.host if request.client else "unknown"

        code, data = await store.run_write(
            store.decide_approval,
            approval_id,
            body.decision,
            body.incident_id,
            body.decision_id,
            body.requested_action.value,
            body.target_host,
            principal,
            client_ip,
            body.comment,
        )
        if code == "not_found":
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
        if code == "mismatch":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Approval binding mismatch against incident, decision, action, or target",
            )
        if code == "expired":
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Approval window expired",
            )
        if code == "breaker_open":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Global circuit breaker is open; reset breaker before approving execution",
            )
        if code == "conflict":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval has already been decided or cancelled",
            )
        if code == "approved":
            worker_pool.notify()
        return JSONResponse(status_code=status.HTTP_200_OK, content=data)

    @router.post("/api/v1/system/circuit-breaker/reset")
    async def reset_circuit_breaker(
        request: Request,
        principal: str = Depends(require_operator_principal),
    ) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        state = await store.run_write(store.reset_circuit_breaker, principal)
        CIRCUIT_BREAKER_OPEN.set(0)
        log_event(logger, "warning", "Circuit breaker reset by operator", principal=principal)
        return {"circuit_breaker": state}

    @router.post("/api/v1/test/simulate")
    async def simulate_incident(
        request: Request,
        background_tasks: BackgroundTasks,
        payload: AlertmanagerWebhookPayload,
        principal: str = Depends(require_operator_principal),
    ) -> JSONResponse:
        settings: Settings = request.app.state.settings
        if not settings.ENABLE_TEST_ENDPOINT:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Test simulation endpoint is disabled",
            )
        store: SQLiteStore = request.app.state.store
        correlator: CorrelationService = request.app.state.correlator
        worker_pool: DurableWorkerPool = request.app.state.worker_pool
        summary = await store.run_write(correlator.ingest_batch_sync, payload)
        if summary.accepted:
            worker_pool.notify()
        if summary.resolved:
            _enqueue_resolved_notifications(request, background_tasks, summary.resolved)
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "triggered_by": principal,
                "accepted": summary.accepted,
                "deduplicated": summary.deduplicated,
                "resolved": summary.resolved,
            },
        )

    return router
