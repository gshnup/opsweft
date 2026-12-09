"""Prometheus self-instrumentation metrics for the incident platform."""

from __future__ import annotations

from typing import TYPE_CHECKING

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from incident_platform.schemas import IncidentStatus, JobStatus

if TYPE_CHECKING:
    from incident_platform.storage.sqlite import SQLiteStore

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
    "Current jobs in SQLite durable job queue by status",
    ["status"],
)
CIRCUIT_BREAKER_OPEN = Gauge(
    "incident_circuit_breaker_open",
    "1 if global remediation circuit breaker is open, else 0",
)
ACTIVE_INCIDENTS = Gauge(
    "incident_active_count",
    "Current incidents in SQLite store by lifecycle status",
    ["status"],
)


def sync_store_metrics(store: SQLiteStore) -> None:
    """Refresh Prometheus gauge series directly from authoritative SQLite state."""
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


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Return latest Prometheus text exposition payload and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST
