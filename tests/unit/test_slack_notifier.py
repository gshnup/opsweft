"""Unit and pipeline tests for secret-safe Slack Block Kit reporting, retries, and redaction."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.diagnosis.llm import MockInvestigator
from incident_platform.main import create_app
from incident_platform.observability.logging import SecretRedactionFilter
from incident_platform.reporting.slack import (
    NotificationEventType,
    SlackNotifier,
    build_slack_blocks,
)
from incident_platform.schemas import ExecutionRequest, ExecutionResult
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator


async def test_slack_disabled_records_console_fallback() -> None:
    notifier = SlackNotifier(enabled=False, webhook_url="")
    res = await notifier.notify(
        event_type="INCIDENT_OPENED",
        incident_id="inc-100",
        alertname="PaymentServiceHighErrorRate",
        service="paymentservice",
        instance="pod-1",
        severity="critical",
    )
    assert res.delivered is False
    assert res.mode == "console_fallback"
    assert res.attempts == 0
    assert len(notifier.fallback_events) == 1


async def test_slack_live_delivery_retry_rate_limit_timeout_and_invalid_webhook(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_url = "https://hooks.slack.com/services/T000/B000/SECRET_TEST_TOKEN_XYZ"
    captured_payloads: list[bytes] = []

    def ok_slack(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(request.content)
        return httpx.Response(200, text="ok")

    notifier = SlackNotifier(
        enabled=True,
        webhook_url=secret_url,
        transport=httpx.MockTransport(ok_slack),
    )
    res = await notifier.notify(
        event_type="INCIDENT_RESOLVED",
        incident_id="inc-101",
        alertname="WebHttpProbeFailed",
        service="linux-host",
        instance="web",
        severity="critical",
    )
    assert res.delivered is True
    assert res.mode == "live_slack"
    assert res.status_code == 200
    assert res.attempts == 1
    assert len(captured_payloads) == 1

    # Invalid webhook (404) fails fast without retrying
    invalid_calls = 0

    def not_found_slack(request: httpx.Request) -> httpx.Response:
        nonlocal invalid_calls
        invalid_calls += 1
        return httpx.Response(404, text="no_service")

    invalid_notifier = SlackNotifier(
        enabled=True,
        webhook_url=secret_url,
        max_retries=2,
        retry_backoff_seconds=0.01,
        transport=httpx.MockTransport(not_found_slack),
    )
    invalid_res = await invalid_notifier.notify(
        event_type="INCIDENT_OPENED",
        incident_id="inc-404",
        alertname="WebHttpProbeFailed",
        service="linux-host",
        instance="web",
        severity="warning",
    )
    assert invalid_res.delivered is False
    assert invalid_res.mode == "http_error"
    assert invalid_res.status_code == 404
    assert invalid_res.attempts == 1
    assert invalid_calls == 1

    # Rate limit (429 Retry-After) + 503 transient failure -> retries and succeeds on 3rd attempt
    rl_calls = 0

    def rate_limited_then_ok(request: httpx.Request) -> httpx.Response:
        nonlocal rl_calls
        rl_calls += 1
        if rl_calls == 1:
            return httpx.Response(429, headers={"Retry-After": "0.01"}, text="rate_limited")
        if rl_calls == 2:
            return httpx.Response(503, text="upstream unavailable")
        return httpx.Response(200, text="ok")

    retry_notifier = SlackNotifier(
        enabled=True,
        webhook_url=secret_url,
        max_retries=2,
        retry_backoff_seconds=0.01,
        transport=httpx.MockTransport(rate_limited_then_ok),
    )
    retry_res = await retry_notifier.notify(
        event_type="APPROVAL_REQUESTED",
        incident_id="inc-429",
        alertname="WebHttpProbeFailed",
        service="linux-host",
        instance="web",
        severity="critical",
        approval_id="apr-123",
    )
    assert retry_res.delivered is True
    assert retry_res.attempts == 3
    assert rl_calls == 3

    # Timeout retries and redacts secret URL from logs and result
    slack_logger = logging.getLogger("incident_platform.reporting.slack")
    slack_logger.addFilter(SecretRedactionFilter())
    caplog.set_level(logging.WARNING, logger="incident_platform.reporting.slack")

    def timeout_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timeout calling {secret_url}")

    timeout_notifier = SlackNotifier(
        enabled=True,
        webhook_url=secret_url,
        max_retries=1,
        retry_backoff_seconds=0.01,
        transport=httpx.MockTransport(timeout_transport),
    )
    to_res = await timeout_notifier.notify(
        event_type="INCIDENT_ESCALATED",
        incident_id="inc-to",
        alertname="WebHttpProbeFailed",
        service="linux-host",
        instance="web",
        severity="critical",
    )
    assert to_res.delivered is False
    assert to_res.mode == "http_error"
    assert to_res.attempts == 2
    assert to_res.error == "ReadTimeout"
    assert "SECRET_TEST_TOKEN_XYZ" not in caplog.text
    assert "SECRET_TEST_TOKEN_XYZ" not in str(to_res)


def test_slack_all_lifecycle_events_emitted_through_application(tmp_path: Path) -> None:
    events: list[NotificationEventType] = [
        "INCIDENT_OPENED",
        "INVESTIGATION_COMPLETED",
        "APPROVAL_REQUESTED",
        "REMEDIATION_COMPLETED",
        "VERIFICATION_FAILED",
        "INCIDENT_RESOLVED",
        "INCIDENT_ESCALATED",
    ]
    for ev in events:
        blocks = build_slack_blocks(ev, "inc-x", "AlertX", "linux-host", "web", "critical")
        assert blocks[0]["type"] == "header"

    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")

    delivered_events: list[tuple[str, dict[str, object]]] = []

    def slack_sink(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        header_txt = body["blocks"][0]["text"]["text"]
        delivered_events.append((header_txt, body))
        return httpx.Response(200, text="ok")

    probe_val = {"v": "0"}

    def prom_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("query", "")
        val = probe_val["v"] if "probe_success" in q else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    class _RecordingExec:
        async def execute(self, request: ExecutionRequest) -> ExecutionResult:
            return ExecutionResult(
                execution_id=request.execution_id,
                adapter="ansible",
                playbook=request.playbook,
                target_host=request.target_host,
                dry_run=False,
                success=True,
                return_code=0,
                status="SUCCEEDED",
                duration_seconds=0.01,
            )

    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "slack_app.db",
        WEBHOOK_AUTH_TOKEN="wh-tok",
        OPERATOR_TOKENS_JSON='{"op-tok":"alice"}',
        ANSIBLE_INVENTORY_PATH=inv,
        DRY_RUN=False,
        AUTO_REMEDIATE=False,
        COOLDOWN_SECONDS=0,
        LLM_PROVIDER="mock",
        WORKER_POLL_INTERVAL_SECONDS=0.02,
    )
    app = create_app(cfg)
    prom = PrometheusClient("http://prom.test", transport=httpx.MockTransport(prom_handler))
    notifier = SlackNotifier(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T111/B222/LOCALTEST",
        transport=httpx.MockTransport(slack_sink),
    )
    app.state.custom_processor = IncidentOrchestrator(
        settings=cfg,
        store=app.state.store,
        profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
        prom_client=prom,
        loki_client=LokiClient(""),
        investigator=MockInvestigator(),
        executor=_RecordingExec(),  # type: ignore[arg-type]
        verifier=HealthVerifier(
            prom,
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=0.05,
            required_consecutive_passes=2,
        ),
        notifier=notifier,
    )

    wh = {"Authorization": "Bearer wh-tok"}
    op = {"Authorization": "Bearer op-tok"}
    with TestClient(app) as client:
        # Flow 1: Opened -> Investigated -> Approval -> Verification failed -> Escalated
        r1 = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={
                "status": "firing",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "WebHttpProbeFailed",
                            "service": "linux-host",
                            "instance": "web",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        assert r1.status_code == 202
        inc_id = r1.json()["accepted"][0]["incident_id"]

        deadline = time.time() + 3.0
        detail: dict[str, object] = {}
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
            if detail["incident"]["status"] == "AWAITING_APPROVAL":  # type: ignore[index]
                break
            time.sleep(0.02)
        apr = detail["approvals"][0]  # type: ignore[index]

        # Approve while probe stays 0 -> triggers VERIFICATION_FAILED + INCIDENT_ESCALATED
        client.post(
            f"/api/v1/approvals/{apr['approval_id']}/decision",
            headers=op,
            json={
                "decision": "approve",
                "incident_id": inc_id,
                "decision_id": apr["decision_id"],
                "requested_action": apr["requested_action"],
                "target_host": apr["target_host"],
                "comment": "Verify failure notification",
            },
        )
        deadline = time.time() + 3.0
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
            if detail["incident"]["status"] == "ESCALATED":  # type: ignore[index]
                break
            time.sleep(0.02)

        # Flow 2: Recovered incident + resolved webhook triggers completion & resolution
        probe_val["v"] = "0"
        r2 = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={
                "status": "firing",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "WebHttpProbeRecovered",
                            "service": "linux-host",
                            "instance": "web",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        inc2 = r2.json()["accepted"][0]["incident_id"]
        deadline = time.time() + 3.0
        while time.time() < deadline:
            d2 = client.get(f"/api/v1/incidents/{inc2}", headers=op).json()
            if d2["incident"]["status"] == "AWAITING_APPROVAL":
                break
            time.sleep(0.02)
        apr2 = d2["approvals"][0]
        probe_val["v"] = "1"
        client.post(
            f"/api/v1/approvals/{apr2['approval_id']}/decision",
            headers=op,
            json={
                "decision": "approve",
                "incident_id": inc2,
                "decision_id": apr2["decision_id"],
                "requested_action": apr2["requested_action"],
                "target_host": apr2["target_host"],
                "comment": "Recover",
            },
        )
        deadline = time.time() + 3.0
        while time.time() < deadline:
            d2 = client.get(f"/api/v1/incidents/{inc2}", headers=op).json()
            if d2["incident"]["status"] == "RECOVERED":
                break
            time.sleep(0.02)

        r_res = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={
                "status": "resolved",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "WebHttpProbeRecovered",
                            "service": "linux-host",
                            "instance": "web",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        assert r_res.status_code == 202

    headers_sent = {hdr for hdr, _ in delivered_events}
    assert "INCIDENT DETECTED" in headers_sent
    assert "INVESTIGATION COMPLETED" in headers_sent
    assert "HUMAN APPROVAL REQUIRED" in headers_sent
    assert "RECOVERY VERIFICATION FAILED" in headers_sent
    assert "INCIDENT ESCALATED (MANUAL ACTION NEEDED)" in headers_sent
    assert "REMEDIATION & VERIFICATION COMPLETED" in headers_sent
    assert "INCIDENT RESOLVED" in headers_sent
