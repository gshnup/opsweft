"""Unit tests for secret redaction logging and Alertmanager correlation."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from incident_platform.correlation.service import CorrelationService
from incident_platform.observability.logging import JsonFormatter, SecretRedactionFilter
from incident_platform.schemas import AlertmanagerWebhookPayload, IncidentStatus
from incident_platform.storage.sqlite import SQLiteStore


def test_secret_redaction_filter_masks_slack_and_bearer_secrets() -> None:
    record = logging.LogRecord(
        name="incident_platform.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="POST https://hooks.slack.com/services/T11111/B22222/SECRETTOKEN Bearer my-secret-jwt",
        args=(),
        exc_info=None,
    )
    record.extra_fields = {
        "webhook_url": "https://hooks.slack.com/services/T11111/B22222/SECRETTOKEN",
        "nested": {"authorization": "Bearer abc123", "safe": "ok"},
    }
    SecretRedactionFilter().filter(record)
    formatted = JsonFormatter().format(record)
    parsed = json.loads(formatted)

    assert "SECRETTOKEN" not in formatted
    assert "my-secret-jwt" not in formatted
    assert "abc123" not in formatted
    assert parsed["webhook_url"] == "[REDACTED]"
    assert parsed["nested"]["authorization"] == "[REDACTED]"
    assert parsed["nested"]["safe"] == "ok"


def test_correlation_handles_multi_alert_empty_malformed_and_resolved(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "corr.db")
    store.initialize()
    try:
        svc = CorrelationService(store, correlation_window_seconds=300)

        empty_summary = svc.ingest_batch_sync(AlertmanagerWebhookPayload(alerts=[]))
        assert len(empty_summary.ignored) == 1
        assert empty_summary.accepted == []

        batch = AlertmanagerWebhookPayload(
            status="firing",
            alerts=[
                {
                    "labels": {
                        "alertname": "PaymentServiceHighErrorRate",
                        "service": "paymentservice",
                        "instance": "pod-1",
                        "severity": "critical",
                    },
                    "startsAt": "not-a-timestamp",
                },
                {
                    "labels": {
                        "alertname": "WebHttpProbeFailed",
                        "job": "blackbox-http",
                        "instance": "http://192.168.56.11/",
                    }
                },
            ],
        )
        summary = svc.ingest_batch_sync(batch)
        assert len(summary.accepted) == 2

        # Duplicate delivery suppresses instead of opening new incidents
        dup = svc.ingest_batch_sync(batch)
        assert len(dup.deduplicated) == 2
        assert dup.accepted == []

        # Resolve first alert only
        res_summary = svc.ingest_batch_sync(
            AlertmanagerWebhookPayload(
                status="resolved",
                alerts=[
                    {
                        "labels": {
                            "alertname": "PaymentServiceHighErrorRate",
                            "service": "paymentservice",
                            "instance": "pod-1",
                        }
                    }
                ],
            )
        )
        assert len(res_summary.resolved) == 1
        inc_id = summary.accepted[0]["incident_id"]
        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.RESOLVED.value
    finally:
        store.close()
