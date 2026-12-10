"""Alertmanager payload normalization and SQLite-backed correlation service."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from incident_platform.observability.metrics import INCIDENTS_OPENED, WEBHOOKS_RECEIVED
from incident_platform.schemas import (
    AlertmanagerAlertItem,
    AlertmanagerWebhookPayload,
    AlertStatus,
    NormalizedAlert,
    parse_timestamp_safe,
)
from incident_platform.storage.base import IncidentStore


def _normalize_severity(raw: str | None) -> str:
    val = (raw or "warning").strip().lower()
    if val in ("critical", "warning", "info"):
        return val
    return "warning"


def normalize_alert_item(
    item: AlertmanagerAlertItem,
    payload: AlertmanagerWebhookPayload,
) -> NormalizedAlert:
    """Normalize a single Alertmanager alert merging commonLabels/commonAnnotations."""
    merged_labels = {**payload.commonLabels, **item.labels}
    merged_annotations = {**payload.commonAnnotations, **item.annotations}

    raw_status = (item.status or payload.status or "firing").strip().lower()
    alert_status = AlertStatus.RESOLVED if raw_status == "resolved" else AlertStatus.FIRING

    alertname = merged_labels.get("alertname", "UnknownAlert").strip() or "UnknownAlert"
    service = (
        merged_labels.get("service")
        or merged_labels.get("job")
        or merged_labels.get("app")
        or "unknown"
    ).strip() or "unknown"
    instance = (
        merged_labels.get("instance")
        or merged_labels.get("pod")
        or merged_labels.get("target")
        or "global"
    ).strip() or "global"
    severity = _normalize_severity(merged_labels.get("severity"))

    starts_at, malformed = parse_timestamp_safe(item.startsAt)
    ends_at = None
    if item.endsAt:
        parsed_end, _ = parse_timestamp_safe(item.endsAt)
        ends_at = parsed_end

    fingerprint = (item.fingerprint or "").strip()
    if not fingerprint:
        canonical = json.dumps(merged_labels, sort_keys=True)
        fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    dedup_raw = f"{alertname}::{service}::{instance}"
    dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()[:16]

    return NormalizedAlert(
        alertname=alertname,
        service=service,
        instance=instance,
        severity=severity,  # type: ignore[arg-type]
        status=alert_status,
        fingerprint=fingerprint,
        dedup_key=dedup_key,
        labels=merged_labels,
        annotations=merged_annotations,
        starts_at=starts_at,
        ends_at=ends_at,
        timestamp_malformed=malformed,
    )


@dataclass
class BatchIngestionSummary:
    accepted: list[dict[str, str]] = field(default_factory=list)
    deduplicated: list[dict[str, str]] = field(default_factory=list)
    resolved: list[dict[str, object]] = field(default_factory=list)
    ignored: list[dict[str, str]] = field(default_factory=list)


class CorrelationService:
    """Normalizes incoming Alertmanager batches and updates durable persistence state."""

    def __init__(self, store: IncidentStore, correlation_window_seconds: int = 300) -> None:
        self.store = store
        self.correlation_window_seconds = correlation_window_seconds

    def ingest_batch_sync(self, payload: AlertmanagerWebhookPayload) -> BatchIngestionSummary:
        """Process every alert item inside an Alertmanager webhook synchronously in SQLite."""
        summary = BatchIngestionSummary()
        if not payload.alerts:
            WEBHOOKS_RECEIVED.labels(outcome="ignored").inc()
            summary.ignored.append({"reason": "empty_alert_list"})
            return summary

        for item in payload.alerts:
            alert = normalize_alert_item(item, payload)
            if alert.status == AlertStatus.RESOLVED:
                inc_id, cancelled = self.store.resolve_matching_incident(alert)
                if inc_id:
                    WEBHOOKS_RECEIVED.labels(outcome="resolved").inc()
                    summary.resolved.append(
                        {
                            "incident_id": inc_id,
                            "alertname": alert.alertname,
                            "service": alert.service,
                            "instance": alert.instance,
                            "severity": alert.severity,
                            "cancelled_approvals": cancelled,
                        }
                    )
                else:
                    WEBHOOKS_RECEIVED.labels(outcome="ignored").inc()
                    summary.ignored.append(
                        {
                            "reason": "no_active_incident_for_resolved_alert",
                            "alertname": alert.alertname,
                        }
                    )
                continue

            inc_id, outcome, job_enqueued = self.store.ingest_firing_alert(
                alert, self.correlation_window_seconds
            )
            WEBHOOKS_RECEIVED.labels(outcome=outcome).inc()
            if outcome == "accepted":
                INCIDENTS_OPENED.labels(service=alert.service, severity=alert.severity).inc()
                summary.accepted.append(
                    {
                        "incident_id": inc_id,
                        "alertname": alert.alertname,
                        "service": alert.service,
                        "instance": alert.instance,
                    }
                )
            else:
                summary.deduplicated.append(
                    {
                        "incident_id": inc_id,
                        "alertname": alert.alertname,
                        "service": alert.service,
                        "instance": alert.instance,
                    }
                )
        return summary
