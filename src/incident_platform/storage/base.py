"""Shared storage abstractions, records, audit-hash helpers, and store protocol."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from incident_platform.schemas import (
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


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def to_iso(dt: datetime) -> str:
    """Normalize a datetime to canonical UTC ISO-8601 string."""
    return dt.astimezone(UTC).isoformat()


def parse_iso(raw: str) -> datetime:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    dt = datetime.fromisoformat(raw)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def compute_audit_hash(
    incident_id: str | None,
    event_type: str,
    actor: str,
    from_state: str | None,
    to_state: str | None,
    details: dict[str, Any],
    created_at: str,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 hash linking an audit record to prev_hash."""
    canonical = json.dumps(
        {
            "incident_id": incident_id,
            "event_type": event_type,
            "actor": actor,
            "from_state": from_state,
            "to_state": to_state,
            "details": details,
            "created_at": created_at,
            "prev": prev_hash,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_approval_context_hash(
    incident_id: str,
    decision_id: str,
    requested_action: str,
    target_host: str,
    playbook: str,
    decision_reason: str,
) -> str:
    """Bind an approval request cryptographically to immutable decision parameters."""
    canonical = json.dumps(
        {
            "incident_id": incident_id,
            "decision_id": decision_id,
            "requested_action": requested_action,
            "target_host": target_host,
            "playbook": playbook,
            "decision_reason": decision_reason,
        },
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class JobRecord:
    """Claimed durable job payload passed to worker processors."""

    job_id: str
    idempotency_key: str
    incident_id: str
    job_type: JobType
    payload: dict[str, Any]
    status: JobStatus
    attempts: int
    max_attempts: int
    worker_lease_id: str | None


@runtime_checkable
class IncidentStore(Protocol):
    """Backend-agnostic durable store interface shared by SQLite and PostgreSQL."""

    backend_name: str

    def initialize(self) -> None: ...
    def close(self) -> None: ...
    async def run_write(self, fn: Any, *args: Any, **kwargs: Any) -> Any: ...
    async def run_read(self, fn: Any, *args: Any, **kwargs: Any) -> Any: ...
    def check_health(self) -> bool: ...
    def get_db_size_bytes(self) -> int: ...

    def ingest_firing_alert(
        self, alert: NormalizedAlert, correlation_window_seconds: int
    ) -> tuple[str, str, bool]: ...
    def resolve_matching_incident(self, alert: NormalizedAlert) -> tuple[str | None, list[str]]: ...

    def enqueue_job(
        self,
        incident_id: str,
        job_type: JobType,
        idempotency_key: str,
        payload: dict[str, Any] | None = None,
        max_attempts: int | None = None,
    ) -> str | None: ...
    def claim_next_job(self, worker_lease_id: str, lease_seconds: int) -> JobRecord | None: ...
    def complete_job(self, job_id: str) -> None: ...
    def renew_job_lease(self, job_id: str, worker_lease_id: str, lease_seconds: int) -> bool: ...
    def fail_or_requeue_job(
        self, job_id: str, error_message: str, backoff_base_seconds: float = 5.0
    ) -> JobStatus: ...
    def recover_abandoned_jobs(self, force_all_in_progress: bool = False) -> list[str]: ...
    def release_worker_leases(self, worker_lease_prefix: str) -> list[str]: ...

    def update_incident_status(
        self,
        incident_id: str,
        new_status: IncidentStatus,
        actor: str = "worker",
        details: dict[str, Any] | None = None,
    ) -> None: ...
    def save_telemetry_snapshot(self, bundle: TelemetryBundle) -> None: ...
    def save_diagnosis(self, incident_id: str, diagnosis: DiagnosisOutput) -> str: ...
    def save_decision(self, decision: RemediationDecision) -> None: ...
    def create_approval(self, decision: RemediationDecision, ttl_seconds: int) -> str: ...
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
    ) -> tuple[str, dict[str, Any]]: ...
    def expire_overdue_approvals(self) -> list[str]: ...

    def has_execution_idempotency_key(self, idempotency_key: str) -> bool: ...
    def save_execution_result(
        self,
        decision_id: str,
        incident_id: str,
        idempotency_key: str,
        result: ExecutionResult,
        started_at: datetime,
    ) -> None: ...
    def save_verification_result(self, result: VerificationResult) -> None: ...
    def recent_real_executions(
        self, target_host: str, window_seconds: int
    ) -> list[dict[str, Any]]: ...

    def get_circuit_breaker_state(self) -> dict[str, Any]: ...
    def record_remediation_outcome_for_breaker(
        self, succeeded: bool, threshold: int
    ) -> dict[str, Any]: ...
    def reset_circuit_breaker(self, principal: str) -> dict[str, Any]: ...

    def list_incidents(
        self, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]: ...
    def get_incident_detail(self, incident_id: str) -> dict[str, Any] | None: ...
    def get_queue_counts(self) -> dict[str, int]: ...
    def get_oldest_pending_job_age_seconds(self) -> float: ...
    def get_incident_status_counts(self) -> dict[str, int]: ...
    def list_approvals(
        self, status: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[dict[str, Any]]: ...

    def prune_retention(self, incident_days: int, audit_days: int) -> dict[str, int]: ...
    def verify_audit_chain(self) -> bool: ...
    def record_audit_event(
        self,
        incident_id: str | None,
        event_type: str,
        actor: str,
        from_state: str | None = None,
        to_state: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None: ...

    def record_backup_status(
        self,
        succeeded: bool,
        target: str,
        actor: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    def get_backup_status(self) -> dict[str, Any]: ...

    def revoke_token(
        self,
        token_id: str,
        principal: str,
        revoked_by: str,
        reason: str = "operator_revoked",
        expires_at: str | None = None,
    ) -> None: ...
    def is_token_revoked(self, token_id: str) -> bool: ...
    def list_revoked_tokens(self) -> list[dict[str, Any]]: ...
