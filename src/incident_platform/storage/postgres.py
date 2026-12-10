"""PostgreSQL production persistence backend with pooling and SKIP LOCKED queues."""

from __future__ import annotations

import asyncio
import hmac
import json
import uuid
from datetime import datetime, timedelta
from typing import Any

import psycopg
import psycopg.errors
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from incident_platform.schemas import (
    ApprovalStatus,
    DiagnosisOutput,
    ExecutionResult,
    IncidentStatus,
    JobStatus,
    JobType,
    NormalizedAlert,
    RemediationDecision,
    TelemetryBundle,
    VerificationResult,
)
from incident_platform.storage.base import (
    JobRecord,
    compute_approval_context_hash,
    compute_audit_hash,
    parse_iso,
    to_iso,
    utc_now,
)
from incident_platform.storage.migrations import apply_postgres_migrations


class PostgresStore:
    """Pooled, multi-replica PostgreSQL store implementing IncidentStore."""

    backend_name = "postgres"

    def __init__(
        self,
        dsn: str,
        max_attempts: int = 3,
        min_size: int = 2,
        max_size: int = 10,
        connect_timeout: int = 5,
    ) -> None:
        self.dsn = dsn
        self.max_attempts = max_attempts
        self.min_size = min_size
        self.max_size = max(min_size, max_size)
        self.connect_timeout = connect_timeout
        self._pool: ConnectionPool[psycopg.Connection[dict[str, Any]]] | None = None

    def initialize(self) -> None:
        """Open connection pool, apply schema migrations, and ensure singleton state rows."""
        if self._pool is None:
            pool: ConnectionPool[psycopg.Connection[dict[str, Any]]] = ConnectionPool(
                conninfo=self.dsn,
                min_size=self.min_size,
                max_size=self.max_size,
                timeout=float(self.connect_timeout),
                check=ConnectionPool.check_connection,
                reconnect_timeout=300.0,
                max_lifetime=1800.0,
                kwargs={"autocommit": True, "row_factory": dict_row},
                open=True,
            )
            self._pool = pool

        with self.pool.connection() as conn, conn.transaction():
            apply_postgres_migrations(conn)
            now_str = to_iso(utc_now())
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO system_state(key, value_json, updated_at) "
                    "VALUES ('circuit_breaker', %s, %s) ON CONFLICT (key) DO NOTHING",
                    (json.dumps({"open": False, "consecutive_failures": 0}), now_str),
                )
                cur.execute(
                    "INSERT INTO system_state(key, value_json, updated_at) "
                    "VALUES ('audit_chain_anchor', %s, %s) ON CONFLICT (key) DO NOTHING",
                    (json.dumps({"hash": "0" * 64}), now_str),
                )

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
            self._pool = None

    @property
    def pool(self) -> ConnectionPool[psycopg.Connection[dict[str, Any]]]:
        if self._pool is None:
            raise RuntimeError("PostgresStore has not been initialized")
        return self._pool

    async def run_write(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    async def run_read(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    def check_health(self) -> bool:
        try:
            with self.pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                row = cur.fetchone()
                return bool(row and row.get("ok") == 1)
        except Exception:  # noqa: BLE001
            return False

    def get_db_size_bytes(self) -> int:
        try:
            with self.pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT pg_database_size(current_database()) AS sz")
                row = cur.fetchone()
                return int(row["sz"]) if row else 0
        except Exception:  # noqa: BLE001
            return 0

    def _append_audit_locked(
        self,
        cur: psycopg.Cursor[dict[str, Any]],
        incident_id: str | None,
        event_type: str,
        actor: str,
        from_state: str | None,
        to_state: str | None,
        details: dict[str, Any],
    ) -> None:
        # Serialize concurrent audit appends across pods via singleton row lock.
        cur.execute(
            "SELECT value_json FROM system_state WHERE key = 'audit_chain_anchor' FOR UPDATE"
        )
        anchor_row = cur.fetchone()
        cur.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = (
            str(row["event_hash"])
            if row
            else (
                str(json.loads(str(anchor_row["value_json"])).get("hash", "0" * 64))
                if anchor_row
                else ("0" * 64)
            )
        )
        created_at = to_iso(utc_now())
        event_hash = compute_audit_hash(
            incident_id,
            event_type,
            actor,
            from_state,
            to_state,
            details,
            created_at,
            prev_hash,
        )
        cur.execute(
            """
            INSERT INTO audit_events(
                incident_id, event_type, actor, from_state, to_state,
                prev_event_hash, event_hash, details_json, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                incident_id,
                event_type,
                actor,
                from_state,
                to_state,
                prev_hash,
                event_hash,
                json.dumps(details),
                created_at,
            ),
        )

    def record_audit_event(
        self,
        incident_id: str | None,
        event_type: str,
        actor: str,
        from_state: str | None = None,
        to_state: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            self._append_audit_locked(
                cur, incident_id, event_type, actor, from_state, to_state, details or {}
            )

    def _insert_dedup_alert_locked(
        self,
        cur: psycopg.Cursor[dict[str, Any]],
        inc_id: str,
        inc_status: str,
        alert: NormalizedAlert,
        now_iso: str,
        audit_type: str,
        audit_details: dict[str, Any],
    ) -> None:
        cur.execute(
            "UPDATE incidents SET last_seen_at = %s WHERE incident_id = %s",
            (now_iso, inc_id),
        )
        cur.execute(
            """
            INSERT INTO alert_events(
                incident_id, status, fingerprint, labels_json,
                annotations_json, starts_at, received_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                inc_id,
                alert.status.value,
                alert.fingerprint,
                json.dumps(alert.labels),
                json.dumps(alert.annotations),
                to_iso(alert.starts_at),
                now_iso,
            ),
        )
        self._append_audit_locked(
            cur, inc_id, audit_type, "alertmanager", inc_status, inc_status, audit_details
        )

    def ingest_firing_alert(
        self,
        alert: NormalizedAlert,
        correlation_window_seconds: int,
    ) -> tuple[str, str, bool]:
        now = utc_now()
        now_iso = to_iso(now)
        window_cutoff = to_iso(now - timedelta(seconds=correlation_window_seconds))

        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                SELECT incident_id, status, last_seen_at
                FROM incidents
                WHERE dedup_key = %s AND status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                LIMIT 1
                FOR UPDATE
                """,
                (alert.dedup_key,),
            )
            existing = cur.fetchone()
            if existing is not None:
                inc_id = str(existing["incident_id"])
                self._insert_dedup_alert_locked(
                    cur,
                    inc_id,
                    str(existing["status"]),
                    alert,
                    now_iso,
                    "ALERT_DEDUPLICATED",
                    {"fingerprint": alert.fingerprint, "dedup_key": alert.dedup_key},
                )
                return inc_id, "deduplicated", False

            cur.execute(
                """
                SELECT incident_id, status
                FROM incidents
                WHERE service = %s AND instance = %s
                  AND status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                  AND last_seen_at >= %s
                ORDER BY opened_at DESC
                LIMIT 1
                FOR UPDATE
                """,
                (alert.service, alert.instance, window_cutoff),
            )
            grouped = cur.fetchone()
            if grouped is not None:
                inc_id = str(grouped["incident_id"])
                self._insert_dedup_alert_locked(
                    cur,
                    inc_id,
                    str(grouped["status"]),
                    alert,
                    now_iso,
                    "ALERT_CORRELATED_TO_ACTIVE_INCIDENT",
                    {"alertname": alert.alertname, "fingerprint": alert.fingerprint},
                )
                return inc_id, "deduplicated", False

            incident_id = f"inc-{uuid.uuid4().hex[:12]}"
            try:
                with conn.transaction():
                    cur.execute(
                        """
                        INSERT INTO incidents(
                            incident_id, dedup_key, alertname, service, instance,
                            severity, status, opened_at, last_seen_at, resolved_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NULL)
                        """,
                        (
                            incident_id,
                            alert.dedup_key,
                            alert.alertname,
                            alert.service,
                            alert.instance,
                            alert.severity,
                            IncidentStatus.DETECTED.value,
                            now_iso,
                            now_iso,
                        ),
                    )
            except psycopg.errors.UniqueViolation:
                cur.execute(
                    """
                    SELECT incident_id, status
                    FROM incidents
                    WHERE dedup_key = %s AND status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                    LIMIT 1
                    FOR UPDATE
                    """,
                    (alert.dedup_key,),
                )
                winner = cur.fetchone()
                if winner is None:
                    raise
                win_id = str(winner["incident_id"])
                self._insert_dedup_alert_locked(
                    cur,
                    win_id,
                    str(winner["status"]),
                    alert,
                    now_iso,
                    "ALERT_DEDUPLICATED",
                    {"fingerprint": alert.fingerprint, "dedup_key": alert.dedup_key},
                )
                return win_id, "deduplicated", False

            cur.execute(
                """
                INSERT INTO alert_events(
                    incident_id, status, fingerprint, labels_json,
                    annotations_json, starts_at, received_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    incident_id,
                    alert.status.value,
                    alert.fingerprint,
                    json.dumps(alert.labels),
                    json.dumps(alert.annotations),
                    to_iso(alert.starts_at),
                    now_iso,
                ),
            )
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            idem_key = f"investigate:{incident_id}"
            cur.execute(
                """
                INSERT INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, 0, %s, %s, %s, %s)
                """,
                (
                    job_id,
                    idem_key,
                    incident_id,
                    JobType.INVESTIGATE.value,
                    json.dumps({"incident_id": incident_id}),
                    JobStatus.PENDING.value,
                    self.max_attempts,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            self._append_audit_locked(
                cur,
                incident_id,
                "INCIDENT_DETECTED",
                "alertmanager",
                None,
                IncidentStatus.DETECTED.value,
                {
                    "alertname": alert.alertname,
                    "service": alert.service,
                    "instance": alert.instance,
                    "job_id": job_id,
                    "timestamp_malformed": alert.timestamp_malformed,
                },
            )
            return incident_id, "accepted", True

    def resolve_matching_incident(self, alert: NormalizedAlert) -> tuple[str | None, list[str]]:
        now_iso = to_iso(utc_now())
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                SELECT incident_id, status
                FROM incidents
                WHERE dedup_key = %s AND status NOT IN ('RESOLVED', 'ESCALATED')
                ORDER BY last_seen_at DESC
                LIMIT 1
                FOR UPDATE
                """,
                (alert.dedup_key,),
            )
            row = cur.fetchone()
            if row is None:
                return None, []
            inc_id = str(row["incident_id"])
            old_status = str(row["status"])
            cur.execute(
                """
                INSERT INTO alert_events(
                    incident_id, status, fingerprint, labels_json,
                    annotations_json, starts_at, received_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    inc_id,
                    alert.status.value,
                    alert.fingerprint,
                    json.dumps(alert.labels),
                    json.dumps(alert.annotations),
                    to_iso(alert.starts_at),
                    now_iso,
                ),
            )
            cur.execute(
                "SELECT approval_id FROM approvals "
                "WHERE incident_id = %s AND status = %s FOR UPDATE",
                (inc_id, ApprovalStatus.PENDING_APPROVAL.value),
            )
            cancelled_ids = [str(r["approval_id"]) for r in cur.fetchall()]
            if cancelled_ids:
                cur.execute(
                    """
                    UPDATE approvals
                    SET status = %s, decided_by_principal = 'system:alertmanager_resolved',
                        decided_at = %s, comment = 'Cancelled because alert resolved'
                    WHERE incident_id = %s AND status = %s
                    """,
                    (
                        ApprovalStatus.CANCELLED.value,
                        now_iso,
                        inc_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )
            cur.execute(
                """
                UPDATE job_queue
                SET status = %s, worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                WHERE incident_id = %s AND status = %s
                """,
                (JobStatus.COMPLETED.value, now_iso, inc_id, JobStatus.PENDING.value),
            )
            cur.execute(
                """
                UPDATE incidents
                SET status = %s, resolved_at = %s, last_seen_at = %s
                WHERE incident_id = %s
                """,
                (IncidentStatus.RESOLVED.value, now_iso, now_iso, inc_id),
            )
            self._append_audit_locked(
                cur,
                inc_id,
                "INCIDENT_RESOLVED_BY_ALERTMANAGER",
                "alertmanager",
                old_status,
                IncidentStatus.RESOLVED.value,
                {"cancelled_approvals": cancelled_ids},
            )
            return inc_id, cancelled_ids

    def enqueue_job(
        self,
        incident_id: str,
        job_type: JobType,
        idempotency_key: str,
        payload: dict[str, Any] | None = None,
        max_attempts: int | None = None,
    ) -> str | None:
        now_iso = to_iso(utc_now())
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        attempts_cap = 1 if job_type == JobType.EXECUTE else (max_attempts or self.max_attempts)
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            if job_type in (JobType.EXECUTE, JobType.VERIFY):
                cur.execute("SELECT status FROM incidents WHERE incident_id = %s", (incident_id,))
                inc_row = cur.fetchone()
                if inc_row is None or str(inc_row["status"]) in (
                    IncidentStatus.RESOLVED.value,
                    IncidentStatus.ESCALATED.value,
                    IncidentStatus.RECOVERED.value,
                ):
                    return None
            cur.execute(
                """
                INSERT INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, 0, %s, %s, %s, %s)
                ON CONFLICT (idempotency_key) DO NOTHING
                RETURNING job_id
                """,
                (
                    job_id,
                    idempotency_key,
                    incident_id,
                    job_type.value,
                    json.dumps(payload or {}),
                    JobStatus.PENDING.value,
                    attempts_cap,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            inserted = cur.fetchone()
            return str(inserted["job_id"]) if inserted else None

    def claim_next_job(self, worker_lease_id: str, lease_seconds: int) -> JobRecord | None:
        now = utc_now()
        now_iso = to_iso(now)
        lease_exp = to_iso(now + timedelta(seconds=lease_seconds))
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                UPDATE job_queue
                SET status = %s, worker_lease_id = %s, lease_expires_at = %s, updated_at = %s
                WHERE job_id = (
                    SELECT job_id FROM job_queue
                    WHERE status = %s AND available_at <= %s
                    ORDER BY available_at ASC, created_at ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                RETURNING *
                """,
                (
                    JobStatus.IN_PROGRESS.value,
                    worker_lease_id,
                    lease_exp,
                    now_iso,
                    JobStatus.PENDING.value,
                    now_iso,
                ),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return JobRecord(
                job_id=str(row["job_id"]),
                idempotency_key=str(row["idempotency_key"]),
                incident_id=str(row["incident_id"]),
                job_type=JobType(str(row["job_type"])),
                payload=json.loads(str(row["payload_json"])),
                status=JobStatus(str(row["status"])),
                attempts=int(row["attempts"]),
                max_attempts=int(row["max_attempts"]),
                worker_lease_id=str(row["worker_lease_id"]),
            )

    def complete_job(self, job_id: str) -> None:
        now_iso = to_iso(utc_now())
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                UPDATE job_queue
                SET status = %s, worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                WHERE job_id = %s
                """,
                (JobStatus.COMPLETED.value, now_iso, job_id),
            )

    def renew_job_lease(self, job_id: str, worker_lease_id: str, lease_seconds: int) -> bool:
        now = utc_now()
        now_iso = to_iso(now)
        lease_exp = to_iso(now + timedelta(seconds=lease_seconds))
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                UPDATE job_queue
                SET lease_expires_at = %s, updated_at = %s
                WHERE job_id = %s AND status = %s AND worker_lease_id = %s
                """,
                (lease_exp, now_iso, job_id, JobStatus.IN_PROGRESS.value, worker_lease_id),
            )
            return cur.rowcount == 1

    def fail_or_requeue_job(
        self,
        job_id: str,
        error_message: str,
        backoff_base_seconds: float = 5.0,
    ) -> JobStatus:
        now = utc_now()
        now_iso = to_iso(now)
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT * FROM job_queue WHERE job_id = %s FOR UPDATE", (job_id,))
            row = cur.fetchone()
            if row is None:
                return JobStatus.DEAD_LETTER
            next_attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            job_type = JobType(str(row["job_type"]))
            inc_id = str(row["incident_id"])

            if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                cur.execute(
                    """
                    UPDATE job_queue
                    SET status = %s, attempts = %s, last_error = %s,
                        worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                    WHERE job_id = %s
                    """,
                    (JobStatus.DEAD_LETTER.value, next_attempts, error_message, now_iso, job_id),
                )
                cur.execute(
                    """
                    UPDATE incidents SET status = %s
                    WHERE incident_id = %s AND status NOT IN ('RESOLVED', 'ESCALATED')
                    """,
                    (IncidentStatus.ESCALATED.value, inc_id),
                )
                self._append_audit_locked(
                    cur,
                    inc_id,
                    "JOB_MOVED_TO_DEAD_LETTER",
                    "worker",
                    None,
                    IncidentStatus.ESCALATED.value,
                    {"job_id": job_id, "job_type": job_type.value, "error": error_message},
                )
                return JobStatus.DEAD_LETTER

            delay = backoff_base_seconds * (2 ** (next_attempts - 1))
            next_avail = to_iso(now + timedelta(seconds=delay))
            cur.execute(
                """
                UPDATE job_queue
                SET status = %s, attempts = %s, last_error = %s, available_at = %s,
                    worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                WHERE job_id = %s
                """,
                (
                    JobStatus.PENDING.value,
                    next_attempts,
                    error_message,
                    next_avail,
                    now_iso,
                    job_id,
                ),
            )
            return JobStatus.PENDING

    def recover_abandoned_jobs(self, force_all_in_progress: bool = False) -> list[str]:
        now = utc_now()
        now_iso = to_iso(now)
        recovered_ids: list[str] = []
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            if force_all_in_progress:
                cur.execute(
                    "SELECT * FROM job_queue WHERE status = %s FOR UPDATE SKIP LOCKED",
                    (JobStatus.IN_PROGRESS.value,),
                )
            else:
                cur.execute(
                    "SELECT * FROM job_queue "
                    "WHERE status = %s AND lease_expires_at <= %s FOR UPDATE SKIP LOCKED",
                    (JobStatus.IN_PROGRESS.value, now_iso),
                )
            for row in cur.fetchall():
                job_id = str(row["job_id"])
                inc_id = str(row["incident_id"])
                job_type = JobType(str(row["job_type"]))
                next_attempts = int(row["attempts"]) + 1
                max_attempts = int(row["max_attempts"])
                recovered_ids.append(job_id)

                if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                    cur.execute(
                        """
                        UPDATE job_queue
                        SET status = %s, attempts = %s, last_error = %s,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                        WHERE job_id = %s
                        """,
                        (
                            JobStatus.DEAD_LETTER.value,
                            next_attempts,
                            "Abandoned lease / interrupted execution",
                            now_iso,
                            job_id,
                        ),
                    )
                    cur.execute(
                        """
                        UPDATE incidents SET status = %s
                        WHERE incident_id = %s AND status NOT IN ('RESOLVED', 'ESCALATED')
                        """,
                        (IncidentStatus.ESCALATED.value, inc_id),
                    )
                    self._append_audit_locked(
                        cur,
                        inc_id,
                        "INTERRUPTED_EXECUTION"
                        if job_type == JobType.EXECUTE
                        else "ABANDONED_JOB_DEAD_LETTER",
                        "recovery_sweep",
                        None,
                        IncidentStatus.ESCALATED.value,
                        {"job_id": job_id, "job_type": job_type.value},
                    )
                else:
                    cur.execute(
                        """
                        UPDATE job_queue
                        SET status = %s, attempts = %s, last_error = %s, available_at = %s,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                        WHERE job_id = %s
                        """,
                        (
                            JobStatus.PENDING.value,
                            next_attempts,
                            "Recovered from expired worker lease",
                            now_iso,
                            now_iso,
                            job_id,
                        ),
                    )
                    self._append_audit_locked(
                        cur,
                        inc_id,
                        "JOB_RECOVERED_FROM_EXPIRED_LEASE",
                        "recovery_sweep",
                        None,
                        None,
                        {"job_id": job_id, "attempt": next_attempts},
                    )
        return recovered_ids

    def release_worker_leases(self, worker_lease_prefix: str) -> list[str]:
        now_iso = to_iso(utc_now())
        released: list[str] = []
        prefix_like = f"{worker_lease_prefix}%"
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM job_queue WHERE status = %s AND worker_lease_id LIKE %s FOR UPDATE",
                (JobStatus.IN_PROGRESS.value, prefix_like),
            )
            for row in cur.fetchall():
                job_id = str(row["job_id"])
                inc_id = str(row["incident_id"])
                job_type = JobType(str(row["job_type"]))
                next_attempts = int(row["attempts"]) + 1
                max_attempts = int(row["max_attempts"])
                released.append(job_id)
                if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                    cur.execute(
                        """
                        UPDATE job_queue
                        SET status = %s, attempts = %s, last_error = %s,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                        WHERE job_id = %s
                        """,
                        (
                            JobStatus.DEAD_LETTER.value,
                            next_attempts,
                            "Graceful shutdown interrupted active job",
                            now_iso,
                            job_id,
                        ),
                    )
                    cur.execute(
                        """
                        UPDATE incidents SET status = %s
                        WHERE incident_id = %s AND status NOT IN ('RESOLVED', 'ESCALATED')
                        """,
                        (IncidentStatus.ESCALATED.value, inc_id),
                    )
                    self._append_audit_locked(
                        cur,
                        inc_id,
                        "INTERRUPTED_EXECUTION",
                        "graceful_shutdown",
                        None,
                        IncidentStatus.ESCALATED.value,
                        {"job_id": job_id, "job_type": job_type.value},
                    )
                else:
                    cur.execute(
                        """
                        UPDATE job_queue
                        SET status = %s, attempts = %s, last_error = %s, available_at = %s,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = %s
                        WHERE job_id = %s
                        """,
                        (
                            JobStatus.PENDING.value,
                            next_attempts,
                            "Released cleanly during worker shutdown",
                            now_iso,
                            now_iso,
                            job_id,
                        ),
                    )
                    self._append_audit_locked(
                        cur,
                        inc_id,
                        "JOB_LEASE_RELEASED_ON_SHUTDOWN",
                        "graceful_shutdown",
                        None,
                        None,
                        {"job_id": job_id, "attempt": next_attempts},
                    )
        return released

    def update_incident_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str = "worker",
        details: dict[str, Any] | None = None,
    ) -> None:
        now_iso = to_iso(utc_now())
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT status FROM incidents WHERE incident_id = %s FOR UPDATE", (incident_id,)
            )
            row = cur.fetchone()
            if row is None:
                return
            old_status = str(row["status"])
            if old_status in (IncidentStatus.RESOLVED.value, IncidentStatus.ESCALATED.value):
                return
            if new_status == IncidentStatus.RESOLVED:
                cur.execute(
                    "UPDATE incidents SET status = %s, resolved_at = %s WHERE incident_id = %s",
                    (new_status.value, now_iso, incident_id),
                )
            else:
                cur.execute(
                    "UPDATE incidents SET status = %s WHERE incident_id = %s",
                    (new_status.value, incident_id),
                )
            self._append_audit_locked(
                cur,
                incident_id,
                f"STATUS_{new_status.value}",
                actor,
                old_status,
                new_status.value,
                details or {},
            )

    def save_telemetry_snapshot(self, bundle: TelemetryBundle) -> None:
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO telemetry_snapshots(
                    incident_id, prom_status, loki_status, metrics_json, logs_json,
                    peak_error_rate, error_log_count, collected_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    bundle.incident_id,
                    bundle.prom_status.value,
                    bundle.loki_status.value,
                    json.dumps({k: v.model_dump(mode="json") for k, v in bundle.metrics.items()}),
                    bundle.logs.model_dump_json(),
                    bundle.peak_error_rate,
                    bundle.logs.error_count,
                    to_iso(bundle.collected_at),
                ),
            )

    def save_diagnosis(self, incident_id: str, diagnosis: DiagnosisOutput) -> str:
        diag_id = f"diag-{uuid.uuid4().hex[:12]}"
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO diagnoses(
                    diagnosis_id, incident_id, provider_status, model_name, root_cause,
                    confidence, evidence_grounded, confirmed_evidence_json,
                    unavailable_signals_json, suggested_fix, latency_seconds, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    diag_id,
                    incident_id,
                    diagnosis.status,
                    diagnosis.model_name,
                    diagnosis.root_cause,
                    diagnosis.confidence,
                    1 if diagnosis.evidence_grounded else 0,
                    json.dumps(diagnosis.confirmed_evidence),
                    json.dumps(diagnosis.unavailable_signals),
                    diagnosis.potential_remediation,
                    diagnosis.latency_seconds,
                    to_iso(utc_now()),
                ),
            )
        return diag_id

    def save_decision(self, decision: RemediationDecision) -> None:
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO remediation_decisions(
                    decision_id, incident_id, policy_action, execution_mode, target_host,
                    playbook, dqn_shadow_json, reason, blocked_by_safety, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    decision.decision_id,
                    decision.incident_id,
                    decision.policy_action.value,
                    decision.execution_mode.value,
                    decision.target_host,
                    decision.playbook,
                    decision.dqn_shadow.model_dump_json() if decision.dqn_shadow else None,
                    decision.reason,
                    1 if decision.blocked_by_safety else 0,
                    to_iso(utc_now()),
                ),
            )

    def create_approval(self, decision: RemediationDecision, ttl_seconds: int) -> str:
        approval_id = f"apr-{uuid.uuid4().hex[:12]}"
        nonce = uuid.uuid4().hex
        now = utc_now()
        exp = now + timedelta(seconds=ttl_seconds)
        context_hash = compute_approval_context_hash(
            decision.incident_id,
            decision.decision_id,
            decision.policy_action.value,
            decision.target_host or "",
            decision.playbook or "",
            decision.reason,
        )
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT status FROM incidents WHERE incident_id = %s FOR UPDATE",
                (decision.incident_id,),
            )
            inc_row = cur.fetchone()
            if inc_row is None or str(inc_row["status"]) in (
                IncidentStatus.RESOLVED.value,
                IncidentStatus.ESCALATED.value,
                IncidentStatus.RECOVERED.value,
            ):
                return ""
            cur.execute(
                """
                INSERT INTO approvals(
                    approval_id, decision_id, incident_id, status, requested_action,
                    target_host, approval_nonce, context_hash, expires_at, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    approval_id,
                    decision.decision_id,
                    decision.incident_id,
                    ApprovalStatus.PENDING_APPROVAL.value,
                    decision.policy_action.value,
                    decision.target_host or "",
                    nonce,
                    context_hash,
                    to_iso(exp),
                    to_iso(now),
                ),
            )
            self._append_audit_locked(
                cur,
                decision.incident_id,
                "APPROVAL_REQUESTED",
                "policy_engine",
                IncidentStatus.DECIDING.value,
                IncidentStatus.AWAITING_APPROVAL.value,
                {
                    "approval_id": approval_id,
                    "decision_id": decision.decision_id,
                    "action": decision.policy_action.value,
                    "target_host": decision.target_host,
                    "context_hash": context_hash,
                    "expires_at": to_iso(exp),
                },
            )
        return approval_id

    def decide_approval(
        self,
        approval_id: str,
        decision_choice: str,
        incident_id: str,
        decision_id: str,
        requested_action: str,
        target_host: str,
        principal: str,
        client_ip: str,
        comment: str,
    ) -> tuple[str, dict[str, Any]]:
        now = utc_now()
        now_iso = to_iso(now)
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM approvals WHERE approval_id = %s FOR UPDATE",
                (approval_id,),
            )
            row = cur.fetchone()
            if row is None:
                return "not_found", {}

            cur.execute(
                "SELECT * FROM remediation_decisions WHERE decision_id = %s",
                (decision_id,),
            )
            dec_row = cur.fetchone()
            cur.execute(
                """
                SELECT decision_id FROM remediation_decisions
                WHERE incident_id = %s
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (incident_id,),
            )
            latest_dec_row = cur.fetchone()
            cur.execute(
                "SELECT status FROM incidents WHERE incident_id = %s FOR UPDATE",
                (incident_id,),
            )
            inc_row = cur.fetchone()

            if (
                str(row["incident_id"]) != incident_id
                or str(row["decision_id"]) != decision_id
                or str(row["requested_action"]) != requested_action
                or str(row["target_host"]) != target_host
                or dec_row is None
                or (
                    latest_dec_row is not None and str(latest_dec_row["decision_id"]) != decision_id
                )
            ):
                self._append_audit_locked(
                    cur,
                    str(row["incident_id"]),
                    "APPROVAL_BINDING_MISMATCH",
                    principal,
                    None,
                    None,
                    {"approval_id": approval_id, "client_ip": client_ip},
                )
                return "mismatch", {}

            stored_ctx_hash = row.get("context_hash")
            if stored_ctx_hash:
                expected_ctx_hash = compute_approval_context_hash(
                    str(dec_row["incident_id"]),
                    str(dec_row["decision_id"]),
                    str(dec_row["policy_action"]),
                    str(dec_row["target_host"] or ""),
                    str(dec_row["playbook"] or ""),
                    str(dec_row["reason"]),
                )
                if not hmac.compare_digest(str(stored_ctx_hash), expected_ctx_hash):
                    self._append_audit_locked(
                        cur,
                        incident_id,
                        "APPROVAL_BINDING_MISMATCH",
                        principal,
                        None,
                        None,
                        {"approval_id": approval_id, "reason": "context_hash_mismatch"},
                    )
                    return "mismatch", {}

            current_status = str(row["status"])
            if current_status == ApprovalStatus.EXPIRED.value:
                return "expired", {"status": current_status}
            if current_status != ApprovalStatus.PENDING_APPROVAL.value:
                return "conflict", {"status": current_status}

            if parse_iso(str(row["expires_at"])) <= now:
                cur.execute(
                    """
                    UPDATE approvals
                    SET status = %s, decided_by_principal = 'system:ttl_sweeper', decided_at = %s
                    WHERE approval_id = %s AND status = %s
                    """,
                    (
                        ApprovalStatus.EXPIRED.value,
                        now_iso,
                        approval_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )
                cur.execute(
                    """
                    UPDATE incidents SET status = %s
                    WHERE incident_id = %s AND status NOT IN ('RESOLVED', 'ESCALATED')
                    """,
                    (IncidentStatus.ESCALATED.value, incident_id),
                )
                self._append_audit_locked(
                    cur,
                    incident_id,
                    "APPROVAL_EXPIRED",
                    principal,
                    IncidentStatus.AWAITING_APPROVAL.value,
                    IncidentStatus.ESCALATED.value,
                    {"approval_id": approval_id},
                )
                return "expired", {"status": ApprovalStatus.EXPIRED.value}

            if inc_row is not None and str(inc_row["status"]) in (
                IncidentStatus.RESOLVED.value,
                IncidentStatus.ESCALATED.value,
                IncidentStatus.RECOVERED.value,
            ):
                return "conflict", {"status": str(inc_row["status"])}

            if decision_choice == "approve":
                cur.execute("SELECT value_json FROM system_state WHERE key = 'circuit_breaker'")
                breaker_row = cur.fetchone()
                breaker_state = (
                    dict(json.loads(str(breaker_row["value_json"])))
                    if breaker_row is not None
                    else {"open": False}
                )
                if breaker_state.get("open"):
                    self._append_audit_locked(
                        cur,
                        incident_id,
                        "APPROVAL_BLOCKED_CIRCUIT_BREAKER",
                        principal,
                        current_status,
                        current_status,
                        {"approval_id": approval_id, "client_ip": client_ip},
                    )
                    return "breaker_open", {
                        "status": current_status,
                        "circuit_breaker_open": True,
                    }

            target_status = (
                ApprovalStatus.APPROVED.value
                if decision_choice == "approve"
                else ApprovalStatus.REJECTED.value
            )
            cur.execute(
                """
                UPDATE approvals
                SET status = %s, decided_by_principal = %s, client_ip = %s,
                    comment = %s, decided_at = %s
                WHERE approval_id = %s AND status = %s
                """,
                (
                    target_status,
                    principal,
                    client_ip,
                    comment,
                    now_iso,
                    approval_id,
                    ApprovalStatus.PENDING_APPROVAL.value,
                ),
            )
            if cur.rowcount != 1:
                return "conflict", {}

            if decision_choice == "reject":
                cur.execute(
                    "UPDATE incidents SET status = %s WHERE incident_id = %s",
                    (IncidentStatus.ESCALATED.value, incident_id),
                )
                self._append_audit_locked(
                    cur,
                    incident_id,
                    "APPROVAL_REJECTED",
                    principal,
                    IncidentStatus.AWAITING_APPROVAL.value,
                    IncidentStatus.ESCALATED.value,
                    {"approval_id": approval_id, "comment": comment, "client_ip": client_ip},
                )
                return "rejected", {"approval_id": approval_id, "status": target_status}

            playbook = str(dec_row["playbook"]) if dec_row and dec_row["playbook"] else ""
            cur.execute(
                "UPDATE incidents SET status = %s WHERE incident_id = %s",
                (IncidentStatus.EXECUTING.value, incident_id),
            )
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            idem_key = f"execute:{decision_id}:{target_host}"
            cur.execute(
                """
                INSERT INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, 0, 1, %s, %s, %s)
                ON CONFLICT (idempotency_key) DO NOTHING
                """,
                (
                    job_id,
                    idem_key,
                    incident_id,
                    JobType.EXECUTE.value,
                    json.dumps(
                        {
                            "incident_id": incident_id,
                            "decision_id": decision_id,
                            "action": requested_action,
                            "playbook": playbook,
                            "target_host": target_host,
                            "approval_id": approval_id,
                        }
                    ),
                    JobStatus.PENDING.value,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            self._append_audit_locked(
                cur,
                incident_id,
                "APPROVAL_GRANTED",
                principal,
                IncidentStatus.AWAITING_APPROVAL.value,
                IncidentStatus.EXECUTING.value,
                {
                    "approval_id": approval_id,
                    "decision_id": decision_id,
                    "action": requested_action,
                    "target_host": target_host,
                    "client_ip": client_ip,
                    "job_id": job_id,
                },
            )
            return "approved", {
                "approval_id": approval_id,
                "status": target_status,
                "job_id": job_id,
            }

    def expire_overdue_approvals(self) -> list[str]:
        now_iso = to_iso(utc_now())
        expired_incidents: list[str] = []
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                SELECT approval_id, incident_id
                FROM approvals
                WHERE status = %s AND expires_at <= %s
                FOR UPDATE SKIP LOCKED
                """,
                (ApprovalStatus.PENDING_APPROVAL.value, now_iso),
            )
            for r in cur.fetchall():
                apr_id = str(r["approval_id"])
                inc_id = str(r["incident_id"])
                cur.execute(
                    """
                    UPDATE approvals
                    SET status = %s, decided_by_principal = 'system:ttl_sweeper', decided_at = %s
                    WHERE approval_id = %s AND status = %s
                    """,
                    (
                        ApprovalStatus.EXPIRED.value,
                        now_iso,
                        apr_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )
                cur.execute(
                    """
                    UPDATE incidents SET status = %s
                    WHERE incident_id = %s AND status = %s
                    """,
                    (
                        IncidentStatus.ESCALATED.value,
                        inc_id,
                        IncidentStatus.AWAITING_APPROVAL.value,
                    ),
                )
                self._append_audit_locked(
                    cur,
                    inc_id,
                    "APPROVAL_EXPIRED",
                    "ttl_sweeper",
                    IncidentStatus.AWAITING_APPROVAL.value,
                    IncidentStatus.ESCALATED.value,
                    {"approval_id": apr_id},
                )
                expired_incidents.append(inc_id)
        return expired_incidents

    def has_execution_idempotency_key(self, idempotency_key: str) -> bool:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT execution_id FROM remediation_executions WHERE idempotency_key = %s",
                (idempotency_key,),
            )
            return cur.fetchone() is not None

    def save_execution_result(
        self,
        decision_id: str,
        incident_id: str,
        idempotency_key: str,
        result: ExecutionResult,
        started_at: datetime,
    ) -> None:
        now_iso = to_iso(utc_now())
        excerpt = (result.stdout_excerpt + "\n" + result.stderr_excerpt).strip()[-4000:]
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO remediation_executions(
                    execution_id, idempotency_key, decision_id, incident_id,
                    adapter, playbook, target_host, dry_run, return_code,
                    status, duration_seconds, output_excerpt, started_at, finished_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (idempotency_key) DO NOTHING
                """,
                (
                    result.execution_id,
                    idempotency_key,
                    decision_id,
                    incident_id,
                    result.adapter,
                    result.playbook,
                    result.target_host,
                    1 if result.dry_run else 0,
                    result.return_code,
                    result.status,
                    result.duration_seconds,
                    excerpt,
                    to_iso(started_at),
                    now_iso,
                ),
            )

    def save_verification_result(self, result: VerificationResult) -> None:
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_results(
                    verification_id, execution_id, incident_id, outcome,
                    consecutive_passes, final_probe_state_json, reason, verified_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    result.verification_id,
                    result.execution_id,
                    result.incident_id,
                    result.outcome.value,
                    result.consecutive_passes,
                    json.dumps(result.final_probe_state),
                    result.reason,
                    to_iso(result.verified_at),
                ),
            )

    def recent_real_executions(self, target_host: str, window_seconds: int) -> list[dict[str, Any]]:
        cutoff = to_iso(utc_now() - timedelta(seconds=window_seconds))
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT execution_id, status, started_at
                FROM remediation_executions
                WHERE target_host = %s AND dry_run = 0 AND started_at >= %s
                ORDER BY started_at DESC
                """,
                (target_host, cutoff),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_circuit_breaker_state(self) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT value_json FROM system_state WHERE key = 'circuit_breaker'")
            row = cur.fetchone()
        if row is None:
            return {"open": False, "consecutive_failures": 0}
        return dict(json.loads(str(row["value_json"])))

    def record_remediation_outcome_for_breaker(
        self, succeeded: bool, threshold: int
    ) -> dict[str, Any]:
        now_iso = to_iso(utc_now())
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                "SELECT value_json FROM system_state WHERE key = 'circuit_breaker' FOR UPDATE"
            )
            row = cur.fetchone()
            state = (
                dict(json.loads(str(row["value_json"])))
                if row
                else {"open": False, "consecutive_failures": 0}
            )
            if succeeded:
                state["consecutive_failures"] = 0
            else:
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if state["consecutive_failures"] >= threshold:
                    state["open"] = True
            cur.execute(
                """
                INSERT INTO system_state(key, value_json, updated_at)
                VALUES ('circuit_breaker', %s, %s)
                ON CONFLICT (key) DO UPDATE
                    SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at
                """,
                (json.dumps(state), now_iso),
            )
            return state

    def reset_circuit_breaker(self, principal: str) -> dict[str, Any]:
        now_iso = to_iso(utc_now())
        new_state = {"open": False, "consecutive_failures": 0}
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO system_state(key, value_json, updated_at)
                VALUES ('circuit_breaker', %s, %s)
                ON CONFLICT (key) DO UPDATE
                    SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at
                """,
                (json.dumps(new_state), now_iso),
            )
            self._append_audit_locked(
                cur, None, "CIRCUIT_BREAKER_RESET", principal, "OPEN", "CLOSED", new_state
            )
        return new_state

    def list_incidents(
        self, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self.pool.connection() as conn, conn.cursor() as cur:
            if status:
                cur.execute(
                    """
                    SELECT * FROM incidents WHERE status = %s
                    ORDER BY opened_at DESC LIMIT %s OFFSET %s
                    """,
                    (status, limit, offset),
                )
            else:
                cur.execute(
                    "SELECT * FROM incidents ORDER BY opened_at DESC LIMIT %s OFFSET %s",
                    (limit, offset),
                )
            return [dict(r) for r in cur.fetchall()]

    def get_incident_detail(self, incident_id: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,))
            inc = cur.fetchone()
            if inc is None:
                return None

            def _fetch(sql: str) -> list[dict[str, Any]]:
                cur.execute(sql, (incident_id,))
                return [dict(r) for r in cur.fetchall()]

            return {
                "incident": dict(inc),
                "alert_events": _fetch(
                    "SELECT * FROM alert_events WHERE incident_id = %s ORDER BY id ASC"
                ),
                "telemetry_snapshots": _fetch(
                    "SELECT * FROM telemetry_snapshots WHERE incident_id = %s ORDER BY id ASC"
                ),
                "diagnoses": _fetch(
                    "SELECT * FROM diagnoses WHERE incident_id = %s ORDER BY created_at ASC"
                ),
                "decisions": _fetch(
                    "SELECT * FROM remediation_decisions "
                    "WHERE incident_id = %s ORDER BY created_at ASC"
                ),
                "approvals": _fetch(
                    "SELECT * FROM approvals WHERE incident_id = %s ORDER BY created_at ASC"
                ),
                "executions": _fetch(
                    "SELECT * FROM remediation_executions "
                    "WHERE incident_id = %s ORDER BY started_at ASC"
                ),
                "verifications": _fetch(
                    "SELECT * FROM verification_results "
                    "WHERE incident_id = %s ORDER BY verified_at ASC"
                ),
                "audit_events": _fetch(
                    "SELECT * FROM audit_events WHERE incident_id = %s ORDER BY id ASC"
                ),
            }

    def get_queue_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in JobStatus}
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT status, COUNT(*) AS cnt FROM job_queue GROUP BY status")
            for r in cur.fetchall():
                counts[str(r["status"])] = int(r["cnt"])
        return counts

    def get_oldest_pending_job_age_seconds(self) -> float:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT MIN(created_at) AS oldest FROM job_queue WHERE status = %s",
                (JobStatus.PENDING.value,),
            )
            row = cur.fetchone()
        if row is None or not row["oldest"]:
            return 0.0
        oldest_dt = parse_iso(str(row["oldest"]))
        return max(0.0, (utc_now() - oldest_dt).total_seconds())

    def get_incident_status_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in IncidentStatus}
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT status, COUNT(*) AS cnt FROM incidents GROUP BY status")
            for r in cur.fetchall():
                counts[str(r["status"])] = int(r["cnt"])
        return counts

    def list_approvals(
        self,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        now = utc_now()
        base_sql = """
            SELECT
                a.approval_id,
                a.decision_id,
                a.incident_id,
                a.status,
                a.requested_action,
                a.target_host,
                a.expires_at,
                a.decided_by_principal,
                a.comment,
                a.decided_at,
                a.created_at,
                i.alertname,
                i.service,
                i.instance,
                i.severity,
                i.status AS incident_status,
                d.reason AS decision_reason,
                d.execution_mode,
                d.blocked_by_safety,
                d.playbook
            FROM approvals a
            LEFT JOIN incidents i ON a.incident_id = i.incident_id
            LEFT JOIN remediation_decisions d ON a.decision_id = d.decision_id
        """
        with self.pool.connection() as conn, conn.cursor() as cur:
            if status:
                cur.execute(
                    base_sql + " WHERE a.status = %s ORDER BY a.created_at DESC LIMIT %s OFFSET %s",
                    (status, limit, offset),
                )
            else:
                cur.execute(
                    base_sql + " ORDER BY a.created_at DESC LIMIT %s OFFSET %s",
                    (limit, offset),
                )
            rows = cur.fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["blocked_by_safety"] = bool(item.get("blocked_by_safety"))
            item["is_expired"] = parse_iso(str(item["expires_at"])) <= now
            results.append(item)
        return results

    def prune_retention(self, incident_days: int, audit_days: int) -> dict[str, int]:
        now = utc_now()
        now_iso = to_iso(now)
        inc_cutoff = to_iso(now - timedelta(days=incident_days))
        audit_cutoff = to_iso(now - timedelta(days=audit_days))
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM incidents
                WHERE status IN ('RESOLVED', 'ESCALATED', 'RECOVERED') AND last_seen_at < %s
                """,
                (inc_cutoff,),
            )
            deleted_incidents = cur.rowcount
            cur.execute(
                "SELECT value_json FROM system_state WHERE key = 'audit_chain_anchor' FOR UPDATE"
            )
            cur.execute(
                """
                SELECT id, event_hash FROM audit_events
                WHERE created_at < %s
                ORDER BY id DESC LIMIT 1
                """,
                (audit_cutoff,),
            )
            last_pruned = cur.fetchone()
            deleted_audits = 0
            if last_pruned is not None:
                cur.execute(
                    """
                    INSERT INTO system_state(key, value_json, updated_at)
                    VALUES ('audit_chain_anchor', %s, %s)
                    ON CONFLICT (key) DO UPDATE
                        SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at
                    """,
                    (json.dumps({"hash": str(last_pruned["event_hash"])}), now_iso),
                )
                cur.execute(
                    "DELETE FROM audit_events WHERE id <= %s",
                    (int(last_pruned["id"]),),
                )
                deleted_audits = cur.rowcount
        return {"deleted_incidents": deleted_incidents, "deleted_audit_events": deleted_audits}

    def verify_audit_chain(self) -> bool:
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur.execute("SELECT value_json FROM system_state WHERE key = 'audit_chain_anchor'")
            anchor_row = cur.fetchone()
            cur.execute(
                """
                SELECT incident_id, event_type, actor, from_state, to_state,
                       prev_event_hash, event_hash, details_json, created_at
                FROM audit_events
                ORDER BY id ASC
                """
            )
            rows = cur.fetchall()
        expected_prev = (
            str(json.loads(str(anchor_row["value_json"])).get("hash", "0" * 64))
            if anchor_row is not None
            else ("0" * 64)
        )
        for row in rows:
            if str(row["prev_event_hash"]) != expected_prev:
                return False
            details = json.loads(str(row["details_json"]))
            computed = compute_audit_hash(
                row["incident_id"],
                str(row["event_type"]),
                str(row["actor"]),
                row["from_state"],
                row["to_state"],
                details,
                str(row["created_at"]),
                expected_prev,
            )
            if computed != str(row["event_hash"]):
                return False
            expected_prev = str(row["event_hash"])
        return True

    def record_backup_status(
        self,
        succeeded: bool,
        target: str,
        actor: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        now_iso = to_iso(now)
        payload: dict[str, Any] = {
            "succeeded": succeeded,
            "target": target,
            "actor": actor,
            "timestamp_epoch": now.timestamp(),
            "recorded_at": now_iso,
            "details": details or {},
        }
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO system_state(key, value_json, updated_at)
                VALUES ('last_backup', %s, %s)
                ON CONFLICT (key) DO UPDATE
                    SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at
                """,
                (json.dumps(payload), now_iso),
            )
            self._append_audit_locked(
                cur,
                None,
                "BACKUP_COMPLETED" if succeeded else "BACKUP_FAILED",
                actor,
                None,
                None,
                {"target": target, **(details or {})},
            )
        return payload

    def get_backup_status(self) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT value_json FROM system_state WHERE key = 'last_backup'")
            row = cur.fetchone()
        if row is None:
            return {"succeeded": False, "timestamp_epoch": 0.0, "recorded_at": None, "target": ""}
        return dict(json.loads(str(row["value_json"])))

    def revoke_token(
        self,
        token_id: str,
        principal: str,
        revoked_by: str,
        reason: str = "operator_revoked",
        expires_at: str | None = None,
    ) -> None:
        now_iso = to_iso(utc_now())
        with self.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO revoked_tokens(
                    token_id, principal, revoked_by, reason, expires_at, revoked_at
                ) VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (token_id) DO UPDATE SET
                    principal = EXCLUDED.principal,
                    revoked_by = EXCLUDED.revoked_by,
                    reason = EXCLUDED.reason,
                    expires_at = EXCLUDED.expires_at,
                    revoked_at = EXCLUDED.revoked_at
                """,
                (token_id, principal, revoked_by, reason, expires_at, now_iso),
            )
            self._append_audit_locked(
                cur,
                None,
                "OPERATOR_TOKEN_REVOKED",
                revoked_by,
                None,
                None,
                {"token_id": token_id, "principal": principal, "reason": reason},
            )

    def is_token_revoked(self, token_id: str) -> bool:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT token_id FROM revoked_tokens WHERE token_id = %s", (token_id,))
            return cur.fetchone() is not None

    def list_revoked_tokens(self) -> list[dict[str, Any]]:
        with self.pool.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT token_id, principal, revoked_by, reason, expires_at, revoked_at "
                "FROM revoked_tokens ORDER BY revoked_at DESC"
            )
            return [dict(r) for r in cur.fetchall()]
