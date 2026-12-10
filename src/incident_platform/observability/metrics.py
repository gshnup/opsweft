"""Prometheus self-instrumentation metrics for OpsWeft platform and worker SLOs."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from incident_platform.schemas import IncidentStatus, JobStatus

if TYPE_CHECKING:
    from incident_platform.storage.base import IncidentStore

WEBHOOKS_RECEIVED = Counter(
    "incident_webhooks_received_total",
    "Total Alertmanager webhook alerts processed by outcome",
    ["outcome"],
)
WEBHOOK_ACK_LATENCY = Histogram(
    "incident_webhook_ack_latency_seconds",
    "Time taken to validate, durably persist, and acknowledge incoming webhook requests",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)
INCIDENTS_OPENED = Counter(
    "incident_opened_total",
    "Total distinct incidents opened",
    ["service", "severity"],
)
INVESTIGATIONS_TOTAL = Counter(
    "incident_investigations_total",
    "Total incident investigations completed",
    ["llm_status", "confidence"],
)
LLM_DURATION_SECONDS = Histogram(
    "incident_llm_duration_seconds",
    "Duration of AI investigation provider calls",
    buckets=(0.1, 0.5, 1.0, 5.0, 15.0, 30.0, 60.0, 120.0, 240.0, 360.0, 600.0),
)
REMEDIATION_DECISIONS = Counter(
    "incident_remediation_decisions_total",
    "Policy engine decisions by action and execution mode",
    ["action", "mode"],
)
REMEDIATION_EXECUTIONS = Counter(
    "incident_remediation_executions_total",
    "Remediation executions by adapter, action, and outcome",
    ["adapter", "action", "outcome"],
)
VERIFICATION_OUTCOMES = Counter(
    "incident_verification_outcomes_total",
    "Post-remediation health verification outcomes",
    ["outcome"],
)
JOB_QUEUE_DEPTH = Gauge(
    "incident_job_queue_depth",
    "Current jobs in durable job queue by status",
    ["status"],
)
JOB_QUEUE_OLDEST_PENDING_AGE_SECONDS = Gauge(
    "incident_job_queue_oldest_pending_age_seconds",
    "Age in seconds of the oldest pending job awaiting worker execution",
)
JOB_RETRIES_TOTAL = Counter(
    "incident_job_retries_total",
    "Total worker job retry requeues after transient errors or expired leases",
    ["job_type"],
)
JOB_DEAD_LETTERS_TOTAL = Counter(
    "incident_job_dead_letters_total",
    "Total worker jobs moved to DEAD_LETTER terminal queue state",
    ["job_type"],
)
CIRCUIT_BREAKER_OPEN = Gauge(
    "incident_circuit_breaker_open",
    "1 if global remediation circuit breaker is open, else 0",
)
ACTIVE_INCIDENTS = Gauge(
    "incident_active_count",
    "Current incidents in durable store by lifecycle status",
    ["status"],
)
DB_UP = Gauge(
    "incident_db_up",
    "1 if the configured persistence backend passes health check, else 0",
)
DB_SIZE_BYTES = Gauge(
    "incident_db_size_bytes",
    "Observed footprint in bytes of the active persistence database",
)
AUDIT_CHAIN_VALID = Gauge(
    "incident_audit_chain_valid",
    "1 if cryptographic SHA-256 audit hash-chain passes verification, else 0",
)
LAST_BACKUP_TIMESTAMP_SECONDS = Gauge(
    "incident_last_backup_timestamp_seconds",
    "Unix epoch timestamp of the most recent recorded database backup",
)
LAST_BACKUP_SUCCESS = Gauge(
    "incident_last_backup_success",
    "1 if most recent recorded database backup succeeded, else 0",
)
DEPENDENCY_UP = Gauge(
    "incident_dependency_up",
    "Availability status (1=up, 0=unavailable) of external runtime dependencies",
    ["dependency"],
)
DEPENDENCY_LATENCY_SECONDS = Histogram(
    "incident_dependency_latency_seconds",
    "Observed latency in seconds of dependency health/query calls",
    ["dependency"],
    buckets=(0.005, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0, 60.0),
)
WORKER_HEARTBEAT_TIMESTAMP_SECONDS = Gauge(
    "incident_worker_heartbeat_timestamp_seconds",
    "Unix timestamp of the latest worker pool heartbeat cycle",
)
SLACK_DELIVERIES_TOTAL = Counter(
    "incident_slack_deliveries_total",
    "Total Slack notification outcomes by delivery mode",
    ["mode"],
)


def sync_store_metrics(store: IncidentStore) -> None:
    """Refresh Prometheus gauge series directly from authoritative store state."""
    t0 = time.perf_counter()
    healthy = store.check_health()
    DEPENDENCY_LATENCY_SECONDS.labels(dependency="database").observe(time.perf_counter() - t0)
    DEPENDENCY_UP.labels(dependency="database").set(1 if healthy else 0)
    DB_UP.set(1 if healthy else 0)
    if not healthy:
        return

    DB_SIZE_BYTES.set(store.get_db_size_bytes())
    JOB_QUEUE_OLDEST_PENDING_AGE_SECONDS.set(store.get_oldest_pending_job_age_seconds())

    for status_name, val in store.get_queue_counts().items():
        JOB_QUEUE_DEPTH.labels(status=status_name).set(val)
    for st in JobStatus:
        if st.value not in JOB_QUEUE_DEPTH._metrics:  # pragma: no cover - initialized above
            JOB_QUEUE_DEPTH.labels(status=st.value).set(0)

    inc_counts = store.get_incident_status_counts()
    for inc_status in IncidentStatus:
        ACTIVE_INCIDENTS.labels(status=inc_status.value).set(inc_counts.get(inc_status.value, 0))

    breaker = store.get_circuit_breaker_state()
    CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
    AUDIT_CHAIN_VALID.set(1 if store.verify_audit_chain() else 0)

    backup = store.get_backup_status()
    LAST_BACKUP_SUCCESS.set(1 if backup.get("succeeded") else 0)
    LAST_BACKUP_TIMESTAMP_SECONDS.set(float(backup.get("timestamp_epoch") or 0.0))


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Return latest Prometheus text exposition payload and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST
