"""SQLite WAL durable storage, transactional correlation, job queue, and audit log."""

from __future__ import annotations

import asyncio
import hmac
import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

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
from incident_platform.storage.migrations import apply_sqlite_migrations

_utc_now = utc_now
_iso = to_iso
_parse_iso = parse_iso


class SQLiteStore:
    """Thread-safe, serialized-writer SQLite persistence engine using WAL mode."""

    backend_name = "sqlite"

    def __init__(self, db_path: Path, max_attempts: int = 3) -> None:
        self.db_path = db_path
        self.max_attempts = max_attempts
        self._write_lock = threading.RLock()
        self._async_write_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            WeakKeyDictionary()
        )
        self._conn: sqlite3.Connection | None = None

    def initialize(self) -> None:
        """Create database parent directories, configure WAL pragmas, and apply migrations."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        with self._write_lock:
            apply_sqlite_migrations(conn)
            # Upgrade idx_active_dedup cleanly only when an older schema index lacks RECOVERED
            idx_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_active_dedup'"
            ).fetchone()
            idx_sql = str(idx_row["sql"]) if idx_row and idx_row["sql"] else ""
            if "RECOVERED" not in idx_sql:
                conn.execute("DROP INDEX IF EXISTS idx_active_dedup;")
                conn.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_active_dedup
                    ON incidents(dedup_key)
                    WHERE status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                    """
                )
            now_str = _iso(_utc_now())
            conn.execute(
                "INSERT OR IGNORE INTO system_state(key, value_json, updated_at) "
                "VALUES ('circuit_breaker', ?, ?)",
                (json.dumps({"open": False, "consecutive_failures": 0}), now_str),
            )
            conn.execute(
                "INSERT OR IGNORE INTO system_state(key, value_json, updated_at) "
                "VALUES ('audit_chain_anchor', ?, ?)",
                (json.dumps({"hash": "0" * 64}), now_str),
            )
        self._conn = conn

    def close(self) -> None:
        with self._write_lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLiteStore has not been initialized")
        return self._conn

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize SQLite write transactions using BEGIN IMMEDIATE."""
        with self._write_lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE;")
            try:
                yield c
            except Exception:
                if c.in_transaction:
                    c.execute("ROLLBACK;")
                raise
            else:
                if c.in_transaction:
                    c.execute("COMMIT;")

    async def run_write(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Run a synchronous serialized write transaction safely from async handlers."""
        loop = asyncio.get_running_loop()
        lock = self._async_write_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._async_write_locks[loop] = lock
        async with lock:
            return await asyncio.to_thread(fn, *args, **kwargs)

    async def run_read(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        """Run a synchronous read query off the asyncio event loop thread."""
        return await asyncio.to_thread(fn, *args, **kwargs)

    @staticmethod
    def _compute_audit_hash(
        incident_id: str | None,
        event_type: str,
        actor: str,
        from_state: str | None,
        to_state: str | None,
        details: dict[str, Any],
        created_at: str,
        prev_hash: str,
    ) -> str:
        return compute_audit_hash(
            incident_id, event_type, actor, from_state, to_state, details, created_at, prev_hash
        )

    def _append_audit_locked(
        self,
        c: sqlite3.Connection,
        incident_id: str | None,
        event_type: str,
        actor: str,
        from_state: str | None,
        to_state: str | None,
        details: dict[str, Any],
    ) -> None:
        row = c.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = row["event_hash"] if row else ("0" * 64)
        created_at = _iso(_utc_now())
        event_hash = self._compute_audit_hash(
            incident_id,
            event_type,
            actor,
            from_state,
            to_state,
            details,
            created_at,
            prev_hash,
        )
        c.execute(
            """
            INSERT INTO audit_events(
                incident_id, event_type, actor, from_state, to_state,
                prev_event_hash, event_hash, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        with self.write_transaction() as c:
            self._append_audit_locked(
                c,
                incident_id,
                event_type,
                actor,
                from_state,
                to_state,
                details or {},
            )

    def check_health(self) -> bool:
        try:
            with self._write_lock:
                row = self.conn.execute("PRAGMA quick_check;").fetchone()
            return bool(row and row[0] == "ok")
        except sqlite3.Error:
            return False

    def get_db_size_bytes(self) -> int:
        total = 0
        for candidate in (self.db_path, Path(f"{self.db_path}-wal"), Path(f"{self.db_path}-shm")):
            if candidate.exists():
                total += candidate.stat().st_size
        return total

    def backup_to(self, target_path: Path) -> None:
        """Perform an online consistent SQLite backup including WAL frames."""
        target_path.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock:
            dest = sqlite3.connect(str(target_path))
            try:
                self.conn.backup(dest)
            finally:
                dest.close()

    # ------------------------------------------------------------------ #
    # Correlation & Ingestion Transactions
    # ------------------------------------------------------------------ #

    def ingest_firing_alert(
        self,
        alert: NormalizedAlert,
        correlation_window_seconds: int,
    ) -> tuple[str, str, bool]:
        """Atomically persist firing alert and enqueue INVESTIGATE job if new incident.

        Returns `(incident_id, outcome, job_enqueued)` where `outcome` is
        `'accepted'` or `'deduplicated'`.
        """
        now = _utc_now()
        now_iso = _iso(now)
        window_cutoff = _iso(now - timedelta(seconds=correlation_window_seconds))

        with self.write_transaction() as c:
            existing = c.execute(
                """
                SELECT incident_id, status, last_seen_at
                FROM incidents
                WHERE dedup_key = ? AND status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                LIMIT 1
                """,
                (alert.dedup_key,),
            ).fetchone()

            if existing is not None:
                inc_id = str(existing["incident_id"])
                c.execute(
                    "UPDATE incidents SET last_seen_at = ? WHERE incident_id = ?",
                    (now_iso, inc_id),
                )
                c.execute(
                    """
                    INSERT INTO alert_events(
                        incident_id, status, fingerprint, labels_json,
                        annotations_json, starts_at, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc_id,
                        alert.status.value,
                        alert.fingerprint,
                        json.dumps(alert.labels),
                        json.dumps(alert.annotations),
                        _iso(alert.starts_at),
                        now_iso,
                    ),
                )
                self._append_audit_locked(
                    c,
                    inc_id,
                    "ALERT_DEDUPLICATED",
                    "alertmanager",
                    str(existing["status"]),
                    str(existing["status"]),
                    {"fingerprint": alert.fingerprint, "dedup_key": alert.dedup_key},
                )
                return inc_id, "deduplicated", False

            # Also check active group correlation on (service, instance) within window
            grouped = c.execute(
                """
                SELECT incident_id, status
                FROM incidents
                WHERE service = ? AND instance = ?
                  AND status NOT IN ('RESOLVED', 'ESCALATED', 'RECOVERED')
                  AND last_seen_at >= ?
                ORDER BY opened_at DESC
                LIMIT 1
                """,
                (alert.service, alert.instance, window_cutoff),
            ).fetchone()

            if grouped is not None:
                inc_id = str(grouped["incident_id"])
                c.execute(
                    "UPDATE incidents SET last_seen_at = ? WHERE incident_id = ?",
                    (now_iso, inc_id),
                )
                c.execute(
                    """
                    INSERT INTO alert_events(
                        incident_id, status, fingerprint, labels_json,
                        annotations_json, starts_at, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc_id,
                        alert.status.value,
                        alert.fingerprint,
                        json.dumps(alert.labels),
                        json.dumps(alert.annotations),
                        _iso(alert.starts_at),
                        now_iso,
                    ),
                )
                self._append_audit_locked(
                    c,
                    inc_id,
                    "ALERT_CORRELATED_TO_ACTIVE_INCIDENT",
                    "alertmanager",
                    str(grouped["status"]),
                    str(grouped["status"]),
                    {"alertname": alert.alertname, "fingerprint": alert.fingerprint},
                )
                return inc_id, "deduplicated", False

            incident_id = f"inc-{uuid.uuid4().hex[:12]}"
            c.execute(
                """
                INSERT INTO incidents(
                    incident_id, dedup_key, alertname, service, instance,
                    severity, status, opened_at, last_seen_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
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
            c.execute(
                """
                INSERT INTO alert_events(
                    incident_id, status, fingerprint, labels_json,
                    annotations_json, starts_at, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    alert.status.value,
                    alert.fingerprint,
                    json.dumps(alert.labels),
                    json.dumps(alert.annotations),
                    _iso(alert.starts_at),
                    now_iso,
                ),
            )
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            idem_key = f"investigate:{incident_id}"
            c.execute(
                """
                INSERT INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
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
                c,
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
        """Close active incident matching `dedup_key` and cancel pending approvals.

        Returns `(incident_id_or_None, cancelled_approval_ids)`.
        """
        now_iso = _iso(_utc_now())
        with self.write_transaction() as c:
            row = c.execute(
                """
                SELECT incident_id, status
                FROM incidents
                WHERE dedup_key = ? AND status NOT IN ('RESOLVED', 'ESCALATED')
                ORDER BY last_seen_at DESC
                LIMIT 1
                """,
                (alert.dedup_key,),
            ).fetchone()
            if row is None:
                return None, []

            inc_id = str(row["incident_id"])
            old_status = str(row["status"])
            c.execute(
                """
                INSERT INTO alert_events(
                    incident_id, status, fingerprint, labels_json,
                    annotations_json, starts_at, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    alert.status.value,
                    alert.fingerprint,
                    json.dumps(alert.labels),
                    json.dumps(alert.annotations),
                    _iso(alert.starts_at),
                    now_iso,
                ),
            )

            pending_approvals = c.execute(
                "SELECT approval_id FROM approvals WHERE incident_id = ? AND status = ?",
                (inc_id, ApprovalStatus.PENDING_APPROVAL.value),
            ).fetchall()
            cancelled_ids = [str(r["approval_id"]) for r in pending_approvals]
            if cancelled_ids:
                c.execute(
                    """
                    UPDATE approvals
                    SET status = ?, decided_by_principal = 'system:alertmanager_resolved',
                        decided_at = ?, comment = 'Cancelled because alert resolved'
                    WHERE incident_id = ? AND status = ?
                    """,
                    (
                        ApprovalStatus.CANCELLED.value,
                        now_iso,
                        inc_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )

            c.execute(
                """
                UPDATE job_queue
                SET status = ?, worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE incident_id = ? AND status = ?
                """,
                (JobStatus.COMPLETED.value, now_iso, inc_id, JobStatus.PENDING.value),
            )
            c.execute(
                """
                UPDATE incidents
                SET status = ?, resolved_at = ?, last_seen_at = ?
                WHERE incident_id = ?
                """,
                (IncidentStatus.RESOLVED.value, now_iso, now_iso, inc_id),
            )
            self._append_audit_locked(
                c,
                inc_id,
                "INCIDENT_RESOLVED_BY_ALERTMANAGER",
                "alertmanager",
                old_status,
                IncidentStatus.RESOLVED.value,
                {"cancelled_approvals": cancelled_ids},
            )
            return inc_id, cancelled_ids

    # ------------------------------------------------------------------ #
    # Durable Job Queue & Lease Recovery
    # ------------------------------------------------------------------ #

    def enqueue_job(
        self,
        incident_id: str,
        job_type: JobType,
        idempotency_key: str,
        payload: dict[str, Any] | None = None,
        max_attempts: int | None = None,
    ) -> str | None:
        """Enqueue a durable job idempotently; returns job_id or None if duplicate key."""
        now_iso = _iso(_utc_now())
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        attempts_cap = 1 if job_type == JobType.EXECUTE else (max_attempts or self.max_attempts)
        with self.write_transaction() as c:
            if job_type in (JobType.EXECUTE, JobType.VERIFY):
                inc_row = c.execute(
                    "SELECT status FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                if inc_row is None or str(inc_row["status"]) in (
                    IncidentStatus.RESOLVED.value,
                    IncidentStatus.ESCALATED.value,
                    IncidentStatus.RECOVERED.value,
                ):
                    return None
            existing = c.execute(
                "SELECT job_id FROM job_queue WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return None
            c.execute(
                """
                INSERT INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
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
            return job_id

    def claim_next_job(self, worker_lease_id: str, lease_seconds: int) -> JobRecord | None:
        now = _utc_now()
        now_iso = _iso(now)
        lease_exp = _iso(now + timedelta(seconds=lease_seconds))
        with self.write_transaction() as c:
            row = c.execute(
                """
                UPDATE job_queue
                SET status = ?, worker_lease_id = ?, lease_expires_at = ?, updated_at = ?
                WHERE job_id = (
                    SELECT job_id FROM job_queue
                    WHERE status = ? AND available_at <= ?
                    ORDER BY available_at ASC, created_at ASC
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
            ).fetchone()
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
        now_iso = _iso(_utc_now())
        with self.write_transaction() as c:
            c.execute(
                """
                UPDATE job_queue
                SET status = ?, worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE job_id = ?
                """,
                (JobStatus.COMPLETED.value, now_iso, job_id),
            )

    def renew_job_lease(self, job_id: str, worker_lease_id: str, lease_seconds: int) -> bool:
        """Extend an active worker lease while a long-running job is still executing."""
        now = _utc_now()
        now_iso = _iso(now)
        lease_exp = _iso(now + timedelta(seconds=lease_seconds))
        with self.write_transaction() as c:
            cur = c.execute(
                """
                UPDATE job_queue
                SET lease_expires_at = ?, updated_at = ?
                WHERE job_id = ? AND status = ? AND worker_lease_id = ?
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
        now = _utc_now()
        now_iso = _iso(now)
        with self.write_transaction() as c:
            row = c.execute("SELECT * FROM job_queue WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return JobStatus.DEAD_LETTER
            next_attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            job_type = JobType(str(row["job_type"]))
            inc_id = str(row["incident_id"])

            if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                c.execute(
                    """
                    UPDATE job_queue
                    SET status = ?, attempts = ?, last_error = ?,
                        worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (JobStatus.DEAD_LETTER.value, next_attempts, error_message, now_iso, job_id),
                )
                c.execute(
                    """
                    UPDATE incidents SET status = ?
                    WHERE incident_id = ? AND status NOT IN ('RESOLVED', 'ESCALATED')
                    """,
                    (IncidentStatus.ESCALATED.value, inc_id),
                )
                self._append_audit_locked(
                    c,
                    inc_id,
                    "JOB_MOVED_TO_DEAD_LETTER",
                    "worker",
                    None,
                    IncidentStatus.ESCALATED.value,
                    {"job_id": job_id, "job_type": job_type.value, "error": error_message},
                )
                return JobStatus.DEAD_LETTER

            delay = backoff_base_seconds * (2 ** (next_attempts - 1))
            next_avail = _iso(now + timedelta(seconds=delay))
            c.execute(
                """
                UPDATE job_queue
                SET status = ?, attempts = ?, last_error = ?, available_at = ?,
                    worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE job_id = ?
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
        """Recover expired worker leases (or all IN_PROGRESS jobs at clean startup)."""
        now = _utc_now()
        now_iso = _iso(now)
        recovered_ids: list[str] = []
        with self.write_transaction() as c:
            if force_all_in_progress:
                rows = c.execute(
                    "SELECT * FROM job_queue WHERE status = ?",
                    (JobStatus.IN_PROGRESS.value,),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM job_queue WHERE status = ? AND lease_expires_at <= ?",
                    (JobStatus.IN_PROGRESS.value, now_iso),
                ).fetchall()

            for row in rows:
                job_id = str(row["job_id"])
                inc_id = str(row["incident_id"])
                job_type = JobType(str(row["job_type"]))
                next_attempts = int(row["attempts"]) + 1
                max_attempts = int(row["max_attempts"])
                recovered_ids.append(job_id)

                if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                    c.execute(
                        """
                        UPDATE job_queue
                        SET status = ?, attempts = ?, last_error = ?,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE job_id = ?
                        """,
                        (
                            JobStatus.DEAD_LETTER.value,
                            next_attempts,
                            "Abandoned lease / interrupted execution",
                            now_iso,
                            job_id,
                        ),
                    )
                    c.execute(
                        """
                        UPDATE incidents SET status = ?
                        WHERE incident_id = ? AND status NOT IN ('RESOLVED', 'ESCALATED')
                        """,
                        (IncidentStatus.ESCALATED.value, inc_id),
                    )
                    self._append_audit_locked(
                        c,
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
                    c.execute(
                        """
                        UPDATE job_queue
                        SET status = ?, attempts = ?, last_error = ?, available_at = ?,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE job_id = ?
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
                        c,
                        inc_id,
                        "JOB_RECOVERED_FROM_EXPIRED_LEASE",
                        "recovery_sweep",
                        None,
                        None,
                        {"job_id": job_id, "attempt": next_attempts},
                    )
        return recovered_ids

    def release_worker_leases(self, worker_lease_prefix: str) -> list[str]:
        """Release IN_PROGRESS leases owned by this worker prefix during graceful shutdown."""
        now_iso = _iso(_utc_now())
        released: list[str] = []
        prefix_like = f"{worker_lease_prefix}%"
        with self.write_transaction() as c:
            rows = c.execute(
                "SELECT * FROM job_queue WHERE status = ? AND worker_lease_id LIKE ?",
                (JobStatus.IN_PROGRESS.value, prefix_like),
            ).fetchall()
            for row in rows:
                job_id = str(row["job_id"])
                inc_id = str(row["incident_id"])
                job_type = JobType(str(row["job_type"]))
                next_attempts = int(row["attempts"]) + 1
                max_attempts = int(row["max_attempts"])
                released.append(job_id)
                if job_type == JobType.EXECUTE or next_attempts >= max_attempts:
                    c.execute(
                        """
                        UPDATE job_queue
                        SET status = ?, attempts = ?, last_error = ?,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE job_id = ?
                        """,
                        (
                            JobStatus.DEAD_LETTER.value,
                            next_attempts,
                            "Graceful shutdown interrupted active job",
                            now_iso,
                            job_id,
                        ),
                    )
                    c.execute(
                        """
                        UPDATE incidents SET status = ?
                        WHERE incident_id = ? AND status NOT IN ('RESOLVED', 'ESCALATED')
                        """,
                        (IncidentStatus.ESCALATED.value, inc_id),
                    )
                    self._append_audit_locked(
                        c,
                        inc_id,
                        "INTERRUPTED_EXECUTION",
                        "graceful_shutdown",
                        None,
                        IncidentStatus.ESCALATED.value,
                        {"job_id": job_id, "job_type": job_type.value},
                    )
                else:
                    c.execute(
                        """
                        UPDATE job_queue
                        SET status = ?, attempts = ?, last_error = ?, available_at = ?,
                            worker_lease_id = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE job_id = ?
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
                        c,
                        inc_id,
                        "JOB_LEASE_RELEASED_ON_SHUTDOWN",
                        "graceful_shutdown",
                        None,
                        None,
                        {"job_id": job_id, "attempt": next_attempts},
                    )
        return released

    # ------------------------------------------------------------------ #
    # Domain Persistence Helpers (Telemetry, Diagnosis, Decision, Approvals, Execution)
    # ------------------------------------------------------------------ #

    def update_incident_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str = "worker",
        details: dict[str, Any] | None = None,
    ) -> None:
        now_iso = _iso(_utc_now())
        with self.write_transaction() as c:
            row = c.execute(
                "SELECT status FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return
            old_status = str(row["status"])
            if old_status in (IncidentStatus.RESOLVED.value, IncidentStatus.ESCALATED.value):
                return
            if new_status == IncidentStatus.RESOLVED:
                c.execute(
                    "UPDATE incidents SET status = ?, resolved_at = ? WHERE incident_id = ?",
                    (new_status.value, now_iso, incident_id),
                )
            else:
                c.execute(
                    "UPDATE incidents SET status = ? WHERE incident_id = ?",
                    (new_status.value, incident_id),
                )
            self._append_audit_locked(
                c,
                incident_id,
                f"STATUS_{new_status.value}",
                actor,
                old_status,
                new_status.value,
                details or {},
            )

    def save_telemetry_snapshot(self, bundle: TelemetryBundle) -> None:
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT INTO telemetry_snapshots(
                    incident_id, prom_status, loki_status, metrics_json, logs_json,
                    peak_error_rate, error_log_count, collected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle.incident_id,
                    bundle.prom_status.value,
                    bundle.loki_status.value,
                    json.dumps({k: v.model_dump(mode="json") for k, v in bundle.metrics.items()}),
                    bundle.logs.model_dump_json(),
                    bundle.peak_error_rate,
                    bundle.logs.error_count,
                    _iso(bundle.collected_at),
                ),
            )

    def save_diagnosis(self, incident_id: str, diagnosis: DiagnosisOutput) -> str:
        diag_id = f"diag-{uuid.uuid4().hex[:12]}"
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT INTO diagnoses(
                    diagnosis_id, incident_id, provider_status, model_name, root_cause,
                    confidence, evidence_grounded, confirmed_evidence_json,
                    unavailable_signals_json, suggested_fix, latency_seconds, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _iso(_utc_now()),
                ),
            )
        return diag_id

    def save_decision(self, decision: RemediationDecision) -> None:
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT INTO remediation_decisions(
                    decision_id, incident_id, policy_action, execution_mode, target_host,
                    playbook, dqn_shadow_json, reason, blocked_by_safety, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _iso(_utc_now()),
                ),
            )

    def create_approval(
        self,
        decision: RemediationDecision,
        ttl_seconds: int,
    ) -> str:
        approval_id = f"apr-{uuid.uuid4().hex[:12]}"
        nonce = uuid.uuid4().hex
        now = _utc_now()
        exp = now + timedelta(seconds=ttl_seconds)
        context_hash = compute_approval_context_hash(
            decision.incident_id,
            decision.decision_id,
            decision.policy_action.value,
            decision.target_host or "",
            decision.playbook or "",
            decision.reason,
        )
        with self.write_transaction() as c:
            inc_row = c.execute(
                "SELECT status FROM incidents WHERE incident_id = ?",
                (decision.incident_id,),
            ).fetchone()
            if inc_row is None or str(inc_row["status"]) in (
                IncidentStatus.RESOLVED.value,
                IncidentStatus.ESCALATED.value,
                IncidentStatus.RECOVERED.value,
            ):
                return ""
            c.execute(
                """
                INSERT INTO approvals(
                    approval_id, decision_id, incident_id, status, requested_action,
                    target_host, approval_nonce, context_hash, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _iso(exp),
                    _iso(now),
                ),
            )
            self._append_audit_locked(
                c,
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
                    "expires_at": _iso(exp),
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
        """Atomically approve or reject a pending approval with strict parameter binding.

        Returns `(result_code, payload)` where `result_code` is one of:
        `'approved'`, `'rejected'`, `'not_found'`, `'mismatch'`, `'expired'`, `'conflict'`.
        """
        now = _utc_now()
        now_iso = _iso(now)
        with self.write_transaction() as c:
            row = c.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                return "not_found", {}

            dec_row = c.execute(
                "SELECT * FROM remediation_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            latest_dec_row = c.execute(
                """
                SELECT decision_id FROM remediation_decisions
                WHERE incident_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1
                """,
                (incident_id,),
            ).fetchone()
            inc_row = c.execute(
                "SELECT status FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()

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
                    c,
                    str(row["incident_id"]),
                    "APPROVAL_BINDING_MISMATCH",
                    principal,
                    None,
                    None,
                    {"approval_id": approval_id, "client_ip": client_ip},
                )
                return "mismatch", {}

            stored_ctx_hash = dict(row).get("context_hash")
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
                        c,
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

            if _parse_iso(str(row["expires_at"])) <= now:
                c.execute(
                    """
                    UPDATE approvals
                    SET status = ?, decided_by_principal = 'system:ttl_sweeper', decided_at = ?
                    WHERE approval_id = ? AND status = ?
                    """,
                    (
                        ApprovalStatus.EXPIRED.value,
                        now_iso,
                        approval_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )
                c.execute(
                    """
                    UPDATE incidents SET status = ?
                    WHERE incident_id = ? AND status NOT IN ('RESOLVED', 'ESCALATED')
                    """,
                    (IncidentStatus.ESCALATED.value, incident_id),
                )
                self._append_audit_locked(
                    c,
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
                breaker_row = c.execute(
                    "SELECT value_json FROM system_state WHERE key = 'circuit_breaker'"
                ).fetchone()
                breaker_state = (
                    dict(json.loads(str(breaker_row["value_json"])))
                    if breaker_row is not None
                    else {"open": False}
                )
                if breaker_state.get("open"):
                    self._append_audit_locked(
                        c,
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
            cursor = c.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by_principal = ?, client_ip = ?,
                    comment = ?, decided_at = ?
                WHERE approval_id = ? AND status = ?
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
            if cursor.rowcount != 1:
                return "conflict", {}

            if decision_choice == "reject":
                c.execute(
                    "UPDATE incidents SET status = ? WHERE incident_id = ?",
                    (IncidentStatus.ESCALATED.value, incident_id),
                )
                self._append_audit_locked(
                    c,
                    incident_id,
                    "APPROVAL_REJECTED",
                    principal,
                    IncidentStatus.AWAITING_APPROVAL.value,
                    IncidentStatus.ESCALATED.value,
                    {"approval_id": approval_id, "comment": comment, "client_ip": client_ip},
                )
                return "rejected", {"approval_id": approval_id, "status": target_status}

            # Approved: transition incident & enqueue single non-retriable EXECUTE job
            dec_row = c.execute(
                "SELECT * FROM remediation_decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            playbook = str(dec_row["playbook"]) if dec_row and dec_row["playbook"] else ""
            c.execute(
                "UPDATE incidents SET status = ? WHERE incident_id = ?",
                (IncidentStatus.EXECUTING.value, incident_id),
            )
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            idem_key = f"execute:{decision_id}:{target_host}"
            c.execute(
                """
                INSERT OR IGNORE INTO job_queue(
                    job_id, idempotency_key, incident_id, job_type, payload_json,
                    status, attempts, max_attempts, available_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, ?)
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
                c,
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
        now_iso = _iso(_utc_now())
        expired_incidents: list[str] = []
        with self.write_transaction() as c:
            rows = c.execute(
                """
                SELECT approval_id, incident_id
                FROM approvals
                WHERE status = ? AND expires_at <= ?
                """,
                (ApprovalStatus.PENDING_APPROVAL.value, now_iso),
            ).fetchall()
            for r in rows:
                apr_id = str(r["approval_id"])
                inc_id = str(r["incident_id"])
                c.execute(
                    """
                    UPDATE approvals
                    SET status = ?, decided_by_principal = 'system:ttl_sweeper', decided_at = ?
                    WHERE approval_id = ? AND status = ?
                    """,
                    (
                        ApprovalStatus.EXPIRED.value,
                        now_iso,
                        apr_id,
                        ApprovalStatus.PENDING_APPROVAL.value,
                    ),
                )
                c.execute(
                    """
                    UPDATE incidents SET status = ?
                    WHERE incident_id = ? AND status = ?
                    """,
                    (
                        IncidentStatus.ESCALATED.value,
                        inc_id,
                        IncidentStatus.AWAITING_APPROVAL.value,
                    ),
                )
                self._append_audit_locked(
                    c,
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
        with self._write_lock:
            row = self.conn.execute(
                "SELECT execution_id FROM remediation_executions WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        return row is not None

    def save_execution_result(
        self,
        decision_id: str,
        incident_id: str,
        idempotency_key: str,
        result: ExecutionResult,
        started_at: datetime,
    ) -> None:
        now_iso = _iso(_utc_now())
        excerpt = (result.stdout_excerpt + "\n" + result.stderr_excerpt).strip()[-4000:]
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT OR IGNORE INTO remediation_executions(
                    execution_id, idempotency_key, decision_id, incident_id,
                    adapter, playbook, target_host, dry_run, return_code,
                    status, duration_seconds, output_excerpt, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _iso(started_at),
                    now_iso,
                ),
            )

    def save_verification_result(self, result: VerificationResult) -> None:
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT INTO verification_results(
                    verification_id, execution_id, incident_id, outcome,
                    consecutive_passes, final_probe_state_json, reason, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.verification_id,
                    result.execution_id,
                    result.incident_id,
                    result.outcome.value,
                    result.consecutive_passes,
                    json.dumps(result.final_probe_state),
                    result.reason,
                    _iso(result.verified_at),
                ),
            )

    # ------------------------------------------------------------------ #
    # Safety Counters & Circuit Breaker Queries
    # ------------------------------------------------------------------ #

    def recent_real_executions(self, target_host: str, window_seconds: int) -> list[dict[str, Any]]:
        cutoff = _iso(_utc_now() - timedelta(seconds=window_seconds))
        with self._write_lock:
            rows = self.conn.execute(
                """
                SELECT execution_id, status, started_at
                FROM remediation_executions
                WHERE target_host = ? AND dry_run = 0 AND started_at >= ?
                ORDER BY started_at DESC
                """,
                (target_host, cutoff),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_circuit_breaker_state(self) -> dict[str, Any]:
        with self._write_lock:
            row = self.conn.execute(
                "SELECT value_json FROM system_state WHERE key = 'circuit_breaker'"
            ).fetchone()
        if row is None:
            return {"open": False, "consecutive_failures": 0}
        return dict(json.loads(str(row["value_json"])))

    def record_remediation_outcome_for_breaker(
        self, succeeded: bool, threshold: int
    ) -> dict[str, Any]:
        now_iso = _iso(_utc_now())
        with self.write_transaction() as c:
            row = c.execute(
                "SELECT value_json FROM system_state WHERE key = 'circuit_breaker'"
            ).fetchone()
            state = (
                dict(json.loads(str(row["value_json"])))
                if row
                else {
                    "open": False,
                    "consecutive_failures": 0,
                }
            )
            if succeeded:
                state["consecutive_failures"] = 0
            else:
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if state["consecutive_failures"] >= threshold:
                    state["open"] = True
            c.execute(
                """
                INSERT OR REPLACE INTO system_state(key, value_json, updated_at)
                VALUES ('circuit_breaker', ?, ?)
                """,
                (json.dumps(state), now_iso),
            )
            return state

    def reset_circuit_breaker(self, principal: str) -> dict[str, Any]:
        now_iso = _iso(_utc_now())
        new_state = {"open": False, "consecutive_failures": 0}
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO system_state(key, value_json, updated_at)
                VALUES ('circuit_breaker', ?, ?)
                """,
                (json.dumps(new_state), now_iso),
            )
            self._append_audit_locked(
                c,
                None,
                "CIRCUIT_BREAKER_RESET",
                principal,
                "OPEN",
                "CLOSED",
                new_state,
            )
        return new_state

    # ------------------------------------------------------------------ #
    # Read API & Retention Queries
    # ------------------------------------------------------------------ #

    def list_incidents(
        self, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._write_lock:
            if status:
                rows = self.conn.execute(
                    """
                    SELECT * FROM incidents WHERE status = ?
                    ORDER BY opened_at DESC LIMIT ? OFFSET ?
                    """,
                    (status, limit, offset),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM incidents ORDER BY opened_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_incident_detail(self, incident_id: str) -> dict[str, Any] | None:
        with self._write_lock:
            inc = self.conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if inc is None:
                return None
            return {
                "incident": dict(inc),
                "alert_events": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM alert_events WHERE incident_id = ? ORDER BY id ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "telemetry_snapshots": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM telemetry_snapshots WHERE incident_id = ? ORDER BY id ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "diagnoses": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM diagnoses WHERE incident_id = ? ORDER BY created_at ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "decisions": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM remediation_decisions "
                        "WHERE incident_id = ? ORDER BY created_at ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "approvals": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM approvals WHERE incident_id = ? ORDER BY created_at ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "executions": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM remediation_executions "
                        "WHERE incident_id = ? ORDER BY started_at ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "verifications": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM verification_results "
                        "WHERE incident_id = ? ORDER BY verified_at ASC",
                        (incident_id,),
                    ).fetchall()
                ],
                "audit_events": [
                    dict(r)
                    for r in self.conn.execute(
                        "SELECT * FROM audit_events WHERE incident_id = ? ORDER BY id ASC",
                        (incident_id,),
                    ).fetchall()
                ],
            }

    def get_queue_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in JobStatus}
        with self._write_lock:
            rows = self.conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM job_queue GROUP BY status"
            ).fetchall()
        for r in rows:
            counts[str(r["status"])] = int(r["cnt"])
        return counts

    def get_oldest_pending_job_age_seconds(self) -> float:
        with self._write_lock:
            row = self.conn.execute(
                "SELECT MIN(created_at) AS oldest FROM job_queue WHERE status = ?",
                (JobStatus.PENDING.value,),
            ).fetchone()
        if row is None or not row["oldest"]:
            return 0.0
        oldest_dt = _parse_iso(str(row["oldest"]))
        return max(0.0, (_utc_now() - oldest_dt).total_seconds())

    def get_incident_status_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in IncidentStatus}
        with self._write_lock:
            rows = self.conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM incidents GROUP BY status"
            ).fetchall()
        for r in rows:
            counts[str(r["status"])] = int(r["cnt"])
        return counts

    def list_approvals(
        self,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        now = _utc_now()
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
        with self._write_lock:
            if status:
                rows = self.conn.execute(
                    base_sql + " WHERE a.status = ? ORDER BY a.created_at DESC LIMIT ? OFFSET ?",
                    (status, limit, offset),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    base_sql + " ORDER BY a.created_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["blocked_by_safety"] = bool(item.get("blocked_by_safety"))
            item["is_expired"] = _parse_iso(str(item["expires_at"])) <= now
            results.append(item)
        return results

    def prune_retention(self, incident_days: int, audit_days: int) -> dict[str, int]:
        now = _utc_now()
        now_iso = _iso(now)
        inc_cutoff = _iso(now - timedelta(days=incident_days))
        audit_cutoff = _iso(now - timedelta(days=audit_days))
        with self.write_transaction() as c:
            cur_inc = c.execute(
                """
                DELETE FROM incidents
                WHERE status IN ('RESOLVED', 'ESCALATED', 'RECOVERED') AND last_seen_at < ?
                """,
                (inc_cutoff,),
            )
            deleted_incidents = cur_inc.rowcount
            last_pruned = c.execute(
                """
                SELECT id, event_hash FROM audit_events
                WHERE created_at < ?
                ORDER BY id DESC LIMIT 1
                """,
                (audit_cutoff,),
            ).fetchone()
            deleted_audits = 0
            if last_pruned is not None:
                c.execute(
                    """
                    INSERT OR REPLACE INTO system_state(key, value_json, updated_at)
                    VALUES ('audit_chain_anchor', ?, ?)
                    """,
                    (json.dumps({"hash": str(last_pruned["event_hash"])}), now_iso),
                )
                cur_aud = c.execute(
                    "DELETE FROM audit_events WHERE id <= ?",
                    (int(last_pruned["id"]),),
                )
                deleted_audits = cur_aud.rowcount
        with self._write_lock:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        return {"deleted_incidents": deleted_incidents, "deleted_audit_events": deleted_audits}

    def verify_audit_chain(self) -> bool:
        """Verify prev_event_hash linkage and SHA-256 digests across audit_events."""
        with self._write_lock:
            anchor_row = self.conn.execute(
                "SELECT value_json FROM system_state WHERE key = 'audit_chain_anchor'"
            ).fetchone()
            rows = self.conn.execute(
                """
                SELECT incident_id, event_type, actor, from_state, to_state,
                       prev_event_hash, event_hash, details_json, created_at
                FROM audit_events
                ORDER BY id ASC
                """
            ).fetchall()
        expected_prev = (
            str(json.loads(str(anchor_row["value_json"])).get("hash", "0" * 64))
            if anchor_row is not None
            else ("0" * 64)
        )
        for row in rows:
            if str(row["prev_event_hash"]) != expected_prev:
                return False
            details = json.loads(str(row["details_json"]))
            computed = self._compute_audit_hash(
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
        now = _utc_now()
        now_iso = _iso(now)
        payload: dict[str, Any] = {
            "succeeded": succeeded,
            "target": target,
            "actor": actor,
            "timestamp_epoch": now.timestamp(),
            "recorded_at": now_iso,
            "details": details or {},
        }
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO system_state(key, value_json, updated_at)
                VALUES ('last_backup', ?, ?)
                """,
                (json.dumps(payload), now_iso),
            )
            self._append_audit_locked(
                c,
                None,
                "BACKUP_COMPLETED" if succeeded else "BACKUP_FAILED",
                actor,
                None,
                None,
                {"target": target, **(details or {})},
            )
        return payload

    def get_backup_status(self) -> dict[str, Any]:
        with self._write_lock:
            row = self.conn.execute(
                "SELECT value_json FROM system_state WHERE key = 'last_backup'"
            ).fetchone()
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
        now_iso = _iso(_utc_now())
        with self.write_transaction() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO revoked_tokens(
                    token_id, principal, revoked_by, reason, expires_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (token_id, principal, revoked_by, reason, expires_at, now_iso),
            )
            self._append_audit_locked(
                c,
                None,
                "OPERATOR_TOKEN_REVOKED",
                revoked_by,
                None,
                None,
                {"token_id": token_id, "principal": principal, "reason": reason},
            )

    def is_token_revoked(self, token_id: str) -> bool:
        with self._write_lock:
            row = self.conn.execute(
                "SELECT token_id FROM revoked_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
        return row is not None

    def list_revoked_tokens(self) -> list[dict[str, Any]]:
        with self._write_lock:
            rows = self.conn.execute(
                "SELECT token_id, principal, revoked_by, reason, expires_at, revoked_at "
                "FROM revoked_tokens ORDER BY revoked_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]
