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
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from incident_platform.config import Settings
from incident_platform.correlation.service import CorrelationService
from incident_platform.ingestion.rate_limiter import SlidingWindowRateLimiter
from incident_platform.observability.logging import log_event
from incident_platform.observability.metrics import (
    CIRCUIT_BREAKER_OPEN,
    WEBHOOK_ACK_LATENCY,
    WEBHOOKS_RECEIVED,
    render_prometheus_metrics,
)
from incident_platform.schemas import AlertmanagerWebhookPayload, ApprovalDecisionRequest
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.workers.runner import DurableWorkerPool

logger = logging.getLogger("incident_platform.ingestion")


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
    token = _extract_bearer_token(request)
    principal = settings.resolve_operator_principal(token)
    if principal is None:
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

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/readyz")
    async def readyz(request: Request) -> Response:
        store: SQLiteStore = request.app.state.store
        settings: Settings = request.app.state.settings
        db_ok = store.check_health()
        breaker = store.get_circuit_breaker_state()
        CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
        payload = {
            "status": "ready" if db_ok else "degraded",
            "sqlite_ok": db_ok,
            "dry_run": settings.DRY_RUN,
            "slack_live": settings.live_slack_active,
            "dqn_mode": settings.DQN_MODE,
            "circuit_breaker_open": bool(breaker.get("open")),
            "queue_counts": store.get_queue_counts() if db_ok else {},
        }
        return JSONResponse(
            content=payload,
            status_code=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @router.get("/metrics")
    async def metrics() -> Response:
        data, content_type = render_prometheus_metrics()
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
        rows = store.list_incidents(status=incident_status, limit=limit, offset=offset)
        return {"items": rows, "count": len(rows)}

    @router.get(
        "/api/v1/incidents/{incident_id}",
        dependencies=[Depends(require_operator_principal)],
    )
    async def get_incident(request: Request, incident_id: str) -> dict[str, Any]:
        store: SQLiteStore = request.app.state.store
        detail = store.get_incident_detail(incident_id)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found",
            )
        return detail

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
