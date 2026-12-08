"""Unit tests for secret-safe Slack notification reporting and fallback mode."""

from __future__ import annotations

import httpx

from incident_platform.reporting.slack import SlackNotifier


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
    assert len(notifier.fallback_events) == 1


async def test_slack_live_delivery_and_error_safety() -> None:
    captured_payloads: list[bytes] = []

    def ok_slack(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(request.content)
        return httpx.Response(200, text="ok")

    notifier = SlackNotifier(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T000/B000/DUMMYSECRET",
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
    assert len(captured_payloads) == 1

    # Non-fatal failure when Slack returns 500
    fail_notifier = SlackNotifier(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T000/B000/DUMMYSECRET",
        transport=httpx.MockTransport(lambda r: httpx.Response(500, text="error")),
    )
    fail_res = await fail_notifier.notify(
        event_type="INCIDENT_ESCALATED",
        incident_id="inc-102",
        alertname="WebHttpProbeFailed",
        service="linux-host",
        instance="web",
        severity="critical",
    )
    assert fail_res.delivered is False
    assert fail_res.mode == "http_error"
