"""FastAPI application factory and lifespan manager."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from incident_platform import __version__
from incident_platform.config import Settings, get_settings
from incident_platform.correlation.service import CorrelationService
from incident_platform.ingestion.rate_limiter import SlidingWindowRateLimiter
from incident_platform.ingestion.routes import build_router
from incident_platform.observability.logging import configure_logging, log_event
from incident_platform.observability.metrics import sync_store_metrics
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.storage.factory import create_store
from incident_platform.workers.orchestrator import IncidentOrchestrator
from incident_platform.workers.runner import DurableWorkerPool, JobProcessor


def create_app(
    settings: Settings | None = None,
    orchestrator_override: JobProcessor | None = None,
) -> FastAPI:
    """Create configured FastAPI application instance."""
    cfg = settings or get_settings()
    app_logger = configure_logging(cfg.LOG_LEVEL)

    store = create_store(cfg)
    correlator = CorrelationService(store, cfg.CORRELATION_WINDOW_SECONDS)
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.RATE_LIMIT_PER_MINUTE, window_seconds=60.0
    )
    auth_fail_limiter = SlidingWindowRateLimiter(
        max_requests=max(5, min(cfg.RATE_LIMIT_PER_MINUTE, 30)),
        window_seconds=60.0,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store.initialize()
        sync_store_metrics(store)
        if hasattr(app.state, "custom_processor") and app.state.custom_processor is not None:
            processor: JobProcessor = app.state.custom_processor
        elif orchestrator_override is not None:
            processor = orchestrator_override
        else:
            processor = IncidentOrchestrator(settings=cfg, store=store)

        worker_pool = DurableWorkerPool(
            store=store,
            processor=processor,
            concurrency=cfg.INVESTIGATION_CONCURRENCY,
            poll_interval_seconds=cfg.WORKER_POLL_INTERVAL_SECONDS,
            lease_seconds=cfg.WORKER_LEASE_SECONDS,
            retention_sweep_interval_seconds=cfg.RETENTION_SWEEP_INTERVAL_SECONDS,
            incident_retention_days=cfg.INCIDENT_RETENTION_DAYS,
            audit_retention_days=cfg.AUDIT_RETENTION_DAYS,
        )
        app.state.worker_pool = worker_pool
        app.state.notifier = getattr(processor, "notifier", None) or SlackNotifier(
            enabled=cfg.live_slack_active,
            webhook_url=cfg.SLACK_WEBHOOK_URL.get_secret_value(),
            timeout_seconds=cfg.SLACK_TIMEOUT_SECONDS,
        )
        await worker_pool.start()
        log_event(
            app_logger,
            "info",
            "Incident platform started",
            env=cfg.APP_ENV,
            storage_backend=getattr(store, "backend_name", cfg.STORAGE_BACKEND),
            dry_run=cfg.DRY_RUN,
            slack_live=cfg.live_slack_active,
            dqn_mode=cfg.DQN_MODE,
        )
        try:
            yield
        finally:
            await worker_pool.stop()
            store.close()
            log_event(app_logger, "info", "Incident platform stopped cleanly")

    app = FastAPI(
        title="OpsWeft — Incident Intelligence & Verified Remediation Platform",
        description="Signals in. Verified recovery out.",
        version=__version__,
        lifespan=lifespan,
    )
    if cfg.cors_origins_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins_list,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
        )
    app.state.settings = cfg
    app.state.store = store
    app.state.correlator = correlator
    app.state.rate_limiter = rate_limiter
    app.state.auth_fail_limiter = auth_fail_limiter
    app.state.custom_processor = None
    app.state.notifier = None
    app.include_router(build_router())

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        log_event(
            app_logger,
            "error",
            "Unhandled server exception",
            path=str(request.url.path),
            error_type=type(exc).__name__,
            error=str(exc),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    return app


app = create_app()
