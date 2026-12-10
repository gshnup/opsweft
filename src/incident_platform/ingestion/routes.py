"""Versioned HTTP API routes with RBAC bearer auth, trusted-proxy handling, and console CSP."""

from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import urlparse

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
from pydantic import BaseModel, Field, ValidationError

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
from incident_platform.security import (
    AuthenticatedPrincipal,
    OperatorRole,
    derive_token_id,
    has_role_permission,
    resolve_client_ip_and_proto,
)
from incident_platform.storage.backup import create_backup_for_store
from incident_platform.storage.base import IncidentStore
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


class TokenRevokeRequest(BaseModel):
    token_id: str | None = Field(default=None, min_length=4, max_length=64)
    raw_token: str | None = Field(default=None, min_length=1, max_length=512)
    principal: str = Field(default="operator", min_length=1, max_length=128)
    reason: str = Field(default="operator_revoked", max_length=256)


class RetentionPruneRequest(BaseModel):
    incident_days: int | None = Field(default=None, ge=0, le=3650)
    audit_days: int | None = Field(default=None, ge=0, le=3650)


def _client_context(request: Request) -> tuple[str, str]:
    settings: Settings = request.app.state.settings
    peer_ip = request.client.host if request.client else "unknown"
    return resolve_client_ip_and_proto(
        peer_ip=peer_ip,
        forwarded_for=request.headers.get("X-Forwarded-For"),
        forwarded_proto=request.headers.get("X-Forwarded-Proto"),
        trusted_networks=settings.trusted_proxy_networks,
    )


def _response_security_headers(
    request: Request, base: dict[str, str] | None = None
) -> dict[str, str]:
    settings: Settings = request.app.state.settings
    _, effective_proto = _client_context(request)
    headers = dict(base or {})
    headers.setdefault("X-Content-Type-Options", "nosniff")
    if settings.ENABLE_HSTS or effective_proto == "https" or request.url.scheme == "https":
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return headers


def _enforce_browser_origin_if_present(request: Request) -> None:
    """Reject cross-origin state-changing browser requests unless Origin is explicitly allowed."""
    origin = request.headers.get("Origin")
    if not origin:
        return
    settings: Settings = request.app.state.settings
    cleaned = origin.strip().rstrip("/")
    if cleaned in settings.cors_origins_list:
        return
    parsed_origin = urlparse(cleaned)
    host_hdr = (request.headers.get("Host") or "").strip().lower()
    if parsed_origin.netloc and host_hdr and parsed_origin.netloc.lower() == host_hdr:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Cross-origin browser write rejected",
    )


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
    if not settings.verify_webhook_token(token):
        WEBHOOKS_RECEIVED.labels(outcome="rejected").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid webhook ingestion credentials",
        )


def _authenticate_operator(request: Request) -> AuthenticatedPrincipal:
    settings: Settings = request.app.state.settings
    store: IncidentStore = request.app.state.store
    auth_fail_limiter: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "auth_fail_limiter", None
    )
    client_host, _ = _client_context(request)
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

    ident = settings.resolve_operator_identity(token)
    if ident is None or store.is_token_revoked(ident.token_id):
        if auth_fail_limiter is not None:
            auth_fail_limiter.allow(fail_key)
        detail = (
            "Operator token has been revoked"
            if ident is not None
            else "Operator credentials required for this operation"
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)
    return ident


def require_role(required_role: OperatorRole) -> Any:
    """FastAPI dependency factory enforcing least-privilege operator RBAC."""

    def _dependency(request: Request) -> AuthenticatedPrincipal:
        ident = _authenticate_operator(request)
        if not has_role_permission(ident.role, required_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{ident.role}' lacks required permission '{required_role}'",
            )
        return ident

    return _dependency


def require_operator_principal(request: Request) -> str:
    """Resolve authenticated operator principal string (`operator` or higher)."""
    ident = _authenticate_operator(request)
    if not has_role_permission(ident.role, "viewer"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
    return ident.principal


def enforce_rate_limit(request: Request) -> None:
    limiter: SlidingWindowRateLimiter = request.app.state.rate_limiter
    client_host, _ = _client_context(request)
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
    async def operator_console(request: Request) -> HTMLResponse:
        html_text = (CONSOLE_DIR / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(
            content=html_text,
            headers=_response_security_headers(request, _CONSOLE_SECURITY_HEADERS),
        )

    @router.get("/console/assets/{asset_name}")
    async def operator_console_asset(request: Request, asset_name: str) -> Response:
        asset = _CONSOLE_ASSETS.get(asset_name)
        if asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Console asset not found",
            )
        filename, media_type = asset
        raw = (CONSOLE_DIR / filename).read_bytes()
        return Response(
            content=raw,
            media_type=media_type,
            headers=_response_security_headers(request, _CONSOLE_SECURITY_HEADERS),
        )

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @router.get("/readyz")
    async def readyz(request: Request) -> Response:
        store: IncidentStore = request.app.state.store
        settings: Settings = request.app.state.settings

        def _read_ready() -> tuple[bool, dict[str, Any], dict[str, int]]:
            ok = store.check_health()
            br = store.get_circuit_breaker_state() if ok else {}
            qc = store.get_queue_counts() if ok else {}
            return ok, br, qc

        db_ok, breaker, queue_counts = await store.run_read(_read_ready)
        CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
        backend_name = getattr(store, "backend_name", settings.STORAGE_BACKEND)
        payload = {
            "product": "OpsWeft",
            "status": "ready" if db_ok else "degraded",
            "storage_backend": backend_name,
            "db_ok": db_ok,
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
        store: IncidentStore = request.app.state.store

        def _sync_and_render() -> tuple[bytes, str]:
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

        store: IncidentStore = request.app.state.store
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
        dependencies=[Depends(require_role("viewer"))],
    )
    async def list_incidents(
        request: Request,
        incident_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        rows = await store.run_read(
            store.list_incidents, status=incident_status, limit=limit, offset=offset
        )
        return {"items": rows, "count": len(rows)}

    @router.get(
        "/api/v1/incidents/{incident_id}",
        dependencies=[Depends(require_role("viewer"))],
    )
    async def get_incident(request: Request, incident_id: str) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        detail = await store.run_read(store.get_incident_detail, incident_id)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found",
            )
        return dict(detail)

    @router.get(
        "/api/v1/approvals",
        dependencies=[Depends(require_role("viewer"))],
    )
    async def list_approvals(
        request: Request,
        approval_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        rows = await store.run_read(
            store.list_approvals, status=approval_status, limit=limit, offset=offset
        )
        return {"items": rows, "count": len(rows)}

    @router.get(
        "/api/v1/system/overview",
        dependencies=[Depends(require_role("viewer"))],
    )
    async def system_overview(request: Request) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        settings: Settings = request.app.state.settings

        def _read_overview() -> (
            tuple[
                bool,
                bool,
                dict[str, Any],
                dict[str, int],
                dict[str, int],
                int,
                int,
                float,
                dict[str, Any],
                int,
            ]
        ):
            db_ok = store.check_health()
            if not db_ok:
                return False, False, {}, {}, {}, 0, 0, 0.0, {}, 0
            return (
                True,
                store.verify_audit_chain(),
                store.get_circuit_breaker_state(),
                store.get_incident_status_counts(),
                store.get_queue_counts(),
                len(store.list_approvals(status="PENDING_APPROVAL", limit=200)),
                store.get_db_size_bytes(),
                store.get_oldest_pending_job_age_seconds(),
                store.get_backup_status(),
                len(store.list_revoked_tokens()),
            )

        (
            db_ok,
            audit_ok,
            breaker,
            inc_counts,
            queue_counts,
            pending_approvals,
            db_size_bytes,
            oldest_job_age,
            last_backup,
            revoked_tokens_count,
        ) = await store.run_read(_read_overview)
        backend_name = getattr(store, "backend_name", settings.STORAGE_BACKEND)
        return {
            "product": "OpsWeft",
            "version": __version__,
            "health": {
                "storage_backend": backend_name,
                "db_ok": db_ok,
                "sqlite_ok": db_ok,
                "db_size_bytes": db_size_bytes,
                "audit_chain_valid": audit_ok,
                "circuit_breaker": breaker,
                "oldest_pending_job_age_seconds": round(oldest_job_age, 2),
                "last_backup": last_backup,
                "revoked_tokens_count": revoked_tokens_count,
            },
            "runtime_flags": {
                "app_env": settings.APP_ENV,
                "storage_backend": backend_name,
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
        ident: AuthenticatedPrincipal = Depends(require_role("operator")),
    ) -> JSONResponse:
        _enforce_browser_origin_if_present(request)
        store: IncidentStore = request.app.state.store
        worker_pool: DurableWorkerPool = request.app.state.worker_pool
        client_ip, _ = _client_context(request)

        code, data = await store.run_write(
            store.decide_approval,
            approval_id,
            body.decision,
            body.incident_id,
            body.decision_id,
            body.requested_action.value,
            body.target_host,
            ident.principal,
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
        ident: AuthenticatedPrincipal = Depends(require_role("operator")),
    ) -> dict[str, Any]:
        _enforce_browser_origin_if_present(request)
        store: IncidentStore = request.app.state.store
        state = await store.run_write(store.reset_circuit_breaker, ident.principal)
        CIRCUIT_BREAKER_OPEN.set(0)
        log_event(
            logger,
            "warning",
            "Circuit breaker reset by operator",
            principal=ident.principal,
            role=ident.role,
        )
        return {"circuit_breaker": state}

    @router.post("/api/v1/system/tokens/revoke")
    async def revoke_operator_token(
        request: Request,
        body: TokenRevokeRequest,
        ident: AuthenticatedPrincipal = Depends(require_role("admin")),
    ) -> dict[str, Any]:
        _enforce_browser_origin_if_present(request)
        settings: Settings = request.app.state.settings
        token_id = body.token_id or ""
        target_principal = body.principal
        if not token_id and body.raw_token:
            matched = settings.resolve_operator_identity(body.raw_token)
            if matched is not None:
                token_id = matched.token_id
                target_principal = matched.principal
            else:
                token_id = derive_token_id(body.raw_token)
        if not token_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Provide either token_id or raw_token",
            )
        store: IncidentStore = request.app.state.store
        await store.run_write(
            store.revoke_token,
            token_id,
            target_principal,
            ident.principal,
            body.reason,
        )
        log_event(
            logger,
            "warning",
            "Operator token revoked",
            token_id=token_id,
            revoked_by=ident.principal,
        )
        return {"revoked": True, "token_id": token_id, "revoked_by": ident.principal}

    @router.get("/api/v1/system/tokens/active")
    async def list_active_tokens(
        request: Request,
        _ident: AuthenticatedPrincipal = Depends(require_role("admin")),
    ) -> dict[str, Any]:
        settings: Settings = request.app.state.settings
        store: IncidentStore = request.app.state.store
        revoked_ids = {str(r["token_id"]) for r in await store.run_read(store.list_revoked_tokens)}
        items = [
            {
                "token_id": rec.token_id,
                "principal": rec.principal,
                "role": rec.role,
                "expires_at": rec.expires_at.isoformat() if rec.expires_at else None,
                "revoked": rec.token_id in revoked_ids,
            }
            for rec in settings.operator_token_records
        ]
        return {"items": items, "count": len(items)}

    @router.get("/api/v1/system/tokens/revoked")
    async def list_revoked_tokens(
        request: Request,
        _ident: AuthenticatedPrincipal = Depends(require_role("viewer")),
    ) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        items = await store.run_read(store.list_revoked_tokens)
        return {"items": items, "count": len(items)}

    @router.post("/api/v1/system/retention/prune")
    async def prune_retention_endpoint(
        request: Request,
        body: RetentionPruneRequest | None = None,
        ident: AuthenticatedPrincipal = Depends(require_role("admin")),
    ) -> dict[str, Any]:
        _enforce_browser_origin_if_present(request)
        settings: Settings = request.app.state.settings
        store: IncidentStore = request.app.state.store
        inc_days = (
            body.incident_days
            if body is not None and body.incident_days is not None
            else settings.INCIDENT_RETENTION_DAYS
        )
        aud_days = (
            body.audit_days
            if body is not None and body.audit_days is not None
            else settings.AUDIT_RETENTION_DAYS
        )
        res: dict[str, int] = dict(await store.run_write(store.prune_retention, inc_days, aud_days))
        log_event(
            logger,
            "info",
            "Retention pruning invoked by admin",
            principal=ident.principal,
            **res,
        )
        return res

    @router.post("/api/v1/system/backup")
    async def backup_database_endpoint(
        request: Request,
        ident: AuthenticatedPrincipal = Depends(require_role("admin")),
    ) -> dict[str, Any]:
        _enforce_browser_origin_if_present(request)
        settings: Settings = request.app.state.settings
        store: IncidentStore = request.app.state.store
        artifact = await store.run_write(
            create_backup_for_store, settings, store, actor=ident.principal
        )
        return {
            "backend": artifact.backend,
            "artifact_path": str(artifact.artifact_path),
            "manifest_path": str(artifact.manifest_path),
            "sha256": artifact.sha256,
            "size_bytes": artifact.size_bytes,
            "audit_chain_valid": artifact.audit_chain_valid,
        }

    @router.get("/api/v1/system/audit-verify")
    async def verify_audit_endpoint(
        request: Request,
        _ident: AuthenticatedPrincipal = Depends(require_role("viewer")),
    ) -> dict[str, Any]:
        store: IncidentStore = request.app.state.store
        valid = await store.run_read(store.verify_audit_chain)
        return {"audit_chain_valid": valid}

    @router.post("/api/v1/test/simulate")
    async def simulate_incident(
        request: Request,
        background_tasks: BackgroundTasks,
        payload: AlertmanagerWebhookPayload,
        ident: AuthenticatedPrincipal = Depends(require_role("operator")),
    ) -> JSONResponse:
        _enforce_browser_origin_if_present(request)
        settings: Settings = request.app.state.settings
        if not settings.ENABLE_TEST_ENDPOINT:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Test simulation endpoint is disabled",
            )
        store: IncidentStore = request.app.state.store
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
                "triggered_by": ident.principal,
                "accepted": summary.accepted,
                "deduplicated": summary.deduplicated,
                "resolved": summary.resolved,
            },
        )

    return router
