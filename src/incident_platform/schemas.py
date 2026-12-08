"""Canonical Pydantic domain schemas and state enumerations."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class AlertStatus(str, Enum):
    FIRING = "firing"
    RESOLVED = "resolved"


class IncidentStatus(str, Enum):
    DETECTED = "DETECTED"
    DEDUPLICATED = "DEDUPLICATED"
    INVESTIGATING = "INVESTIGATING"
    DECIDING = "DECIDING"
    SUPPRESSED_NO_ACTION = "SUPPRESSED_NO_ACTION"
    DRY_RUN_LOGGED = "DRY_RUN_LOGGED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTING = "EXECUTING"
    REMEDIATION_FAILED = "REMEDIATION_FAILED"
    VERIFYING = "VERIFYING"
    RECOVERED = "RECOVERED"
    PARTIAL_RECOVERY = "PARTIAL_RECOVERY"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    ESCALATED = "ESCALATED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    RESOLVED = "RESOLVED"


TERMINAL_INCIDENT_STATES = frozenset({IncidentStatus.RESOLVED, IncidentStatus.ESCALATED})


class JobType(str, Enum):
    INVESTIGATE = "INVESTIGATE"
    EXECUTE = "EXECUTE"
    VERIFY = "VERIFY"


class JobStatus(str, Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    DEAD_LETTER = "DEAD_LETTER"


class CollectionStatus(str, Enum):
    OK = "OK"
    EMPTY = "EMPTY"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_CONFIGURED = "NOT_CONFIGURED"


class ActionType(str, Enum):
    RESTART_NGINX = "RESTART_NGINX"
    RESTART_NODE_EXPORTER = "RESTART_NODE_EXPORTER"
    RESTART_ALL_SERVICES = "RESTART_ALL_SERVICES"
    NO_ACTION = "NO_ACTION"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"


class ExecutionMode(str, Enum):
    AUTO_EXECUTE = "AUTO_EXECUTE"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    DRY_RUN = "DRY_RUN"
    SUPPRESSED = "SUPPRESSED"


class ApprovalStatus(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"


class VerificationOutcome(str, Enum):
    VERIFIED_RECOVERED = "VERIFIED_RECOVERED"
    PARTIAL_RECOVERY = "PARTIAL_RECOVERY"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    UNKNOWN_TELEMETRY = "UNKNOWN_TELEMETRY"


class AlertmanagerAlertItem(BaseModel):
    """Single alert item within an Alertmanager webhook batch."""

    status: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None
    endsAt: str | None = None
    fingerprint: str | None = None


class AlertmanagerWebhookPayload(BaseModel):
    """Alertmanager v4 webhook JSON payload."""

    status: str = "firing"
    alerts: list[AlertmanagerAlertItem] = Field(default_factory=list)
    groupLabels: dict[str, str] = Field(default_factory=dict)
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)

    @field_validator("status")
    @classmethod
    def _normalize_status(cls, value: str) -> str:
        norm = value.strip().lower()
        return norm if norm in ("firing", "resolved") else "firing"


def parse_timestamp_safe(raw: str | None) -> tuple[datetime, bool]:
    """Parse ISO-8601 timestamp safely; return (utc_datetime, was_malformed)."""
    if not raw or not raw.strip():
        return datetime.now(UTC), False
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC), False
    except ValueError:
        return datetime.now(UTC), True


class NormalizedAlert(BaseModel):
    """Normalized internal representation of one Alertmanager alert item."""

    alertname: str
    service: str
    instance: str
    severity: Literal["critical", "warning", "info"]
    status: AlertStatus
    fingerprint: str
    dedup_key: str
    labels: dict[str, str]
    annotations: dict[str, str]
    starts_at: datetime
    ends_at: datetime | None = None
    timestamp_malformed: bool = False


class TimePoint(BaseModel):
    timestamp: float
    value: float


class MetricPoint(BaseModel):
    name: str
    value: float | None = None
    series: list[TimePoint] = Field(default_factory=list)
    status: CollectionStatus
    is_unknown: bool
    error: str | None = None


class LogEntry(BaseModel):
    timestamp: float
    line: str
    labels: dict[str, str] = Field(default_factory=dict)


class LogSnapshot(BaseModel):
    status: CollectionStatus
    entries: list[LogEntry] = Field(default_factory=list)
    error_count: int = 0
    most_frequent_error: str = ""
    error: str | None = None


class TelemetryBundle(BaseModel):
    incident_id: str
    service: str
    instance: str
    profile_name: str
    prom_status: CollectionStatus
    loki_status: CollectionStatus
    metrics: dict[str, MetricPoint] = Field(default_factory=dict)
    logs: LogSnapshot
    peak_error_rate: float | None = None
    avg_request_rate: float | None = None
    service_healthy_before_alert: bool | None = None
    unavailable_signals: list[str] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DiagnosisOutput(BaseModel):
    status: Literal["OK", "LLM_UNAVAILABLE", "PARSE_FALLBACK", "DISABLED"]
    model_name: str
    root_cause: str
    confidence: Literal["high", "medium", "low"]
    evidence_grounded: bool
    confirmed_evidence: list[str] = Field(default_factory=list)
    unavailable_signals: list[str] = Field(default_factory=list)
    inferred_hypothesis: str
    suggested_investigation: str
    potential_remediation: str
    severity_assessment: str
    latency_seconds: float = 0.0


class DQNShadowScore(BaseModel):
    available: bool
    action_id: int | None = None
    action_label: str | None = None
    q_values: dict[str, float] | None = None
    confidence_margin: float | None = None
    model_sha256: str | None = None
    mode: Literal["disabled", "shadow"] = "disabled"
    reason: str | None = None


class RemediationDecision(BaseModel):
    decision_id: str
    incident_id: str
    policy_action: ActionType
    execution_mode: ExecutionMode
    target_host: str | None = None
    playbook: str | None = None
    reason: str
    blocked_by_safety: bool
    requires_approval: bool
    dqn_shadow: DQNShadowScore | None = None


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    incident_id: str
    decision_id: str
    requested_action: ActionType
    target_host: str
    comment: str = Field(default="", max_length=500)


class ExecutionRequest(BaseModel):
    execution_id: str
    idempotency_key: str
    decision_id: str
    incident_id: str
    action: ActionType
    playbook: str
    target_host: str
    dry_run: bool = True


class ExecutionResult(BaseModel):
    execution_id: str
    adapter: Literal["dry_run", "ansible"]
    playbook: str
    target_host: str
    dry_run: bool
    success: bool
    return_code: int | None = None
    status: Literal["SUCCEEDED", "FAILED", "TIMED_OUT"]
    duration_seconds: float
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""


class VerificationResult(BaseModel):
    verification_id: str
    execution_id: str
    incident_id: str
    outcome: VerificationOutcome
    consecutive_passes: int
    polls_attempted: int
    final_probe_state: dict[str, Any] = Field(default_factory=dict)
    reason: str = ""
    verified_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
