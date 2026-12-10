"""Bounded asyncio worker runner backed by SQLite or PostgreSQL durable job leases."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from typing import Protocol

from incident_platform.observability.logging import log_event
from incident_platform.observability.metrics import (
    JOB_DEAD_LETTERS_TOTAL,
    JOB_RETRIES_TOTAL,
    WORKER_HEARTBEAT_TIMESTAMP_SECONDS,
    sync_store_metrics,
)
from incident_platform.schemas import IncidentStatus, JobStatus
from incident_platform.storage.base import IncidentStore, JobRecord

logger = logging.getLogger("incident_platform.workers")


class JobProcessor(Protocol):
    """Protocol invoked by workers to process claimed jobs."""

    async def process_job(self, job: JobRecord) -> None: ...


class DefaultNoopJobProcessor:
    """Stage 1 baseline processor marking investigated incidents ready for review."""

    def __init__(self, store: IncidentStore) -> None:
        self.store = store

    async def process_job(self, job: JobRecord) -> None:
        await self.store.run_write(
            self.store.update_incident_status,
            job.incident_id,
            IncidentStatus.DECIDING,
            "stage1_worker",
            {"job_id": job.job_id, "job_type": job.job_type.value},
        )


class DurableWorkerPool:
    """Manages bounded async workers with durable job leases and shutdown cleanup."""

    def __init__(
        self,
        store: IncidentStore,
        processor: JobProcessor,
        concurrency: int = 2,
        poll_interval_seconds: float = 0.25,
        lease_seconds: int = 180,
        retention_sweep_interval_seconds: int = 0,
        incident_retention_days: int = 30,
        audit_retention_days: int = 90,
    ) -> None:
        self.store = store
        self.processor = processor
        self.concurrency = max(1, concurrency)
        self.poll_interval_seconds = poll_interval_seconds
        self.lease_seconds = lease_seconds
        self.retention_sweep_interval_seconds = retention_sweep_interval_seconds
        self.incident_retention_days = incident_retention_days
        self.audit_retention_days = audit_retention_days
        self._pool_prefix = f"worker-{uuid.uuid4().hex[:6]}-"
        self._last_retention_sweep = time.monotonic()
        self._stop_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []
        self._sweeper_task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        # In single-node SQLite mode, startup safely sweeps prior IN_PROGRESS rows.
        # In multi-replica PostgreSQL mode, keep sibling leases; rely on TTL + shutdown release.
        force_all = getattr(self.store, "backend_name", "sqlite") == "sqlite"
        recovered = await self.store.run_write(self.store.recover_abandoned_jobs, force_all)
        if recovered:
            log_event(
                logger,
                "warning",
                "Startup recovery swept abandoned in-progress jobs",
                recovered_job_ids=recovered,
                backend=getattr(self.store, "backend_name", "sqlite"),
            )
        WORKER_HEARTBEAT_TIMESTAMP_SECONDS.set(time.time())
        self._stop_event.clear()
        for idx in range(self.concurrency):
            task = asyncio.create_task(
                self._worker_loop(f"{self._pool_prefix}{idx}"),
                name=f"incident-worker-{idx}",
            )
            self._tasks.append(task)
        self._sweeper_task = asyncio.create_task(
            self._lease_sweeper_loop(), name="incident-lease-sweeper"
        )

    def notify(self) -> None:
        """Wake sleeping workers immediately when a new job is enqueued."""
        self._wake_event.set()

    async def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        all_tasks = [*self._tasks]
        if self._sweeper_task is not None:
            all_tasks.append(self._sweeper_task)
        if not all_tasks:
            return
        done, pending = await asyncio.wait(all_tasks, timeout=timeout)
        for task in pending:
            task.cancel()
        for task in pending:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._tasks.clear()
        self._sweeper_task = None
        try:
            released = await self.store.run_write(
                self.store.release_worker_leases, self._pool_prefix
            )
            if released:
                log_event(
                    logger,
                    "info",
                    "Released active worker leases on shutdown",
                    released_job_ids=released,
                )
        except Exception as exc:  # noqa: BLE001
            log_event(
                logger,
                "warning",
                "Failed releasing worker leases during shutdown",
                error=str(exc),
            )

    async def _worker_loop(self, worker_id: str) -> None:
        while not self._stop_event.is_set():
            WORKER_HEARTBEAT_TIMESTAMP_SECONDS.set(time.time())
            try:
                job = await self.store.run_write(
                    self.store.claim_next_job, worker_id, self.lease_seconds
                )
            except Exception as exc:  # noqa: BLE001
                log_event(
                    logger,
                    "error",
                    "Worker failed claiming next job",
                    worker_id=worker_id,
                    error=str(exc),
                )
                await asyncio.sleep(self.poll_interval_seconds)
                continue
            if job is None:
                self._wake_event.clear()
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(
                        self._wake_event.wait(), timeout=self.poll_interval_seconds
                    )
                continue

            heartbeat_task = asyncio.create_task(
                self._renew_lease_loop(job.job_id, worker_id),
                name=f"lease-heartbeat-{job.job_id}",
            )
            await self._update_queue_gauges()
            try:
                await self.processor.process_job(job)
                await self.store.run_write(self.store.complete_job, job.job_id)
            except Exception as exc:  # noqa: BLE001
                log_event(
                    logger,
                    "error",
                    "Worker job execution failed",
                    job_id=job.job_id,
                    incident_id=job.incident_id,
                    error=str(exc),
                )
                try:
                    status = await self.store.run_write(
                        self.store.fail_or_requeue_job, job.job_id, str(exc)
                    )
                    if status == JobStatus.DEAD_LETTER:
                        JOB_DEAD_LETTERS_TOTAL.labels(job_type=job.job_type.value).inc()
                        log_event(
                            logger,
                            "error",
                            "Job transitioned to DEAD_LETTER",
                            job_id=job.job_id,
                            incident_id=job.incident_id,
                        )
                    else:
                        JOB_RETRIES_TOTAL.labels(job_type=job.job_type.value).inc()
                except Exception as requeue_exc:  # noqa: BLE001
                    log_event(
                        logger,
                        "error",
                        "Failed persisting job failure/requeue transition",
                        job_id=job.job_id,
                        error=str(requeue_exc),
                    )
            finally:
                heartbeat_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await heartbeat_task
                await self._update_queue_gauges()

    async def _renew_lease_loop(self, job_id: str, worker_id: str) -> None:
        interval = max(1.0, min(30.0, self.lease_seconds / 3.0))
        while not self._stop_event.is_set():
            await asyncio.sleep(interval)
            try:
                await self.store.run_write(
                    self.store.renew_job_lease, job_id, worker_id, self.lease_seconds
                )
                WORKER_HEARTBEAT_TIMESTAMP_SECONDS.set(time.time())
            except Exception as exc:  # noqa: BLE001
                log_event(
                    logger,
                    "warning",
                    "Failed renewing worker job lease",
                    job_id=job_id,
                    worker_id=worker_id,
                    error=str(exc),
                )

    async def _lease_sweeper_loop(self) -> None:
        while not self._stop_event.is_set():
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
            if self._stop_event.is_set():
                break
            try:
                WORKER_HEARTBEAT_TIMESTAMP_SECONDS.set(time.time())
                expired = await self.store.run_write(self.store.recover_abandoned_jobs, False)
                if expired:
                    log_event(
                        logger,
                        "warning",
                        "Lease sweeper recovered expired jobs",
                        job_ids=expired,
                    )
                    self._wake_event.set()
                await self.store.run_write(self.store.expire_overdue_approvals)
                if (
                    self.retention_sweep_interval_seconds > 0
                    and (time.monotonic() - self._last_retention_sweep)
                    >= self.retention_sweep_interval_seconds
                ):
                    pruned = await self.store.run_write(
                        self.store.prune_retention,
                        self.incident_retention_days,
                        self.audit_retention_days,
                    )
                    self._last_retention_sweep = time.monotonic()
                    if pruned.get("deleted_incidents") or pruned.get("deleted_audit_events"):
                        log_event(
                            logger,
                            "info",
                            "Scheduled retention sweep completed",
                            **pruned,
                        )
                await self._update_queue_gauges()
            except Exception as exc:  # noqa: BLE001
                log_event(
                    logger,
                    "warning",
                    "Lease sweeper cycle encountered transient error",
                    error=str(exc),
                )

    async def _update_queue_gauges(self) -> None:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(sync_store_metrics, self.store)
