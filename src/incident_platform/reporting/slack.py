"""Secret-safe Slack Block Kit notifier with disabled-credential fallback."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from incident_platform.observability.logging import log_event, redact_secrets
from incident_platform.observability.metrics import SLACK_DELIVERIES_TOTAL
from incident_platform.schemas import (
    DiagnosisOutput,
    ExecutionResult,
    RemediationDecision,
    TelemetryBundle,
    VerificationResult,
)

logger = logging.getLogger("incident_platform.reporting.slack")

NotificationEventType = Literal[
    "INCIDENT_OPENED",
    "INVESTIGATION_COMPLETED",
    "APPROVAL_REQUESTED",
    "REMEDIATION_COMPLETED",
    "REMEDIATION_FAILED",
    "VERIFICATION_FAILED",
    "INCIDENT_RESOLVED",
    "INCIDENT_ESCALATED",
]

CONFIDENCE_BADGE = {
    "high": "[HIGH]",
    "medium": "[MEDIUM]",
    "low": "[LOW]",
}


@dataclass
class NotificationResult:
    delivered: bool
    mode: Literal["live_slack", "console_fallback", "http_error"]
    event_type: NotificationEventType
    status_code: int | None = None
    attempts: int = 0
    error: str | None = None


def build_slack_blocks(
    event_type: NotificationEventType,
    incident_id: str,
    alertname: str,
    service: str,
    instance: str,
    severity: str,
    bundle: TelemetryBundle | None = None,
    diagnosis: DiagnosisOutput | None = None,
    decision: RemediationDecision | None = None,
    approval_id: str | None = None,
    execution: ExecutionResult | None = None,
    verification: VerificationResult | None = None,
    note: str = "",
) -> list[dict[str, Any]]:
    """Build structured Slack Block Kit payload without exposing sensitive values."""
    header_map = {
        "INCIDENT_OPENED": "INCIDENT DETECTED",
        "INVESTIGATION_COMPLETED": "INVESTIGATION COMPLETED",
        "APPROVAL_REQUESTED": "HUMAN APPROVAL REQUIRED",
        "REMEDIATION_COMPLETED": "REMEDIATION & VERIFICATION COMPLETED",
        "REMEDIATION_FAILED": "REMEDIATION FAILED",
        "VERIFICATION_FAILED": "RECOVERY VERIFICATION FAILED",
        "INCIDENT_RESOLVED": "INCIDENT RESOLVED",
        "INCIDENT_ESCALATED": "INCIDENT ESCALATED (MANUAL ACTION NEEDED)",
    }

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header_map[event_type]}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Incident ID*\n`{incident_id}`"},
                {"type": "mrkdwn", "text": f"*Alert*\n{alertname}"},
                {"type": "mrkdwn", "text": f"*Service / Instance*\n`{service}` / `{instance}`"},
                {"type": "mrkdwn", "text": f"*Severity*\n`{severity.upper()}`"},
            ],
        },
    ]

    if diagnosis is not None:
        badge = CONFIDENCE_BADGE.get(diagnosis.confidence, "[LOW]")
        evidence_lines = (
            "\n".join(f"- {item}" for item in diagnosis.confirmed_evidence)
            if diagnosis.confirmed_evidence
            else "None confirmed"
        )
        missing_lines = (
            "\n".join(f"- {item}" for item in diagnosis.unavailable_signals)
            if diagnosis.unavailable_signals
            else "None"
        )
        blocks.extend(
            [
                {"type": "divider"},
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*AI ROOT CAUSE ({diagnosis.status})* {badge}\n"
                            f"{diagnosis.root_cause}\n\n"
                            f"*Confirmed Evidence*\n{evidence_lines}\n\n"
                            f"*Unavailable Signals*\n{missing_lines}"
                        ),
                    },
                },
            ]
        )

    if decision is not None:
        blocks.extend(
            [
                {"type": "divider"},
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*POLICY DECISION*\n"
                            f"Action: `{decision.policy_action.value}` | "
                            f"Mode: `{decision.execution_mode.value}`\n"
                            f"Reason: `{decision.reason}`"
                        ),
                    },
                },
            ]
        )

    if approval_id:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Approval ID:* `{approval_id}` " "(submit via authenticated operator API)"
                    ),
                },
            }
        )

    if execution is not None:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*EXECUTION ({execution.adapter.upper()})*\n"
                        f"Playbook: `{execution.playbook}` | Target: `{execution.target_host}` | "
                        f"Status: `{execution.status}` (rc={execution.return_code})"
                    ),
                },
            }
        )

    if verification is not None:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*VERIFICATION*\n"
                        f"Outcome: `{verification.outcome.value}` | "
                        f"Consecutive Passes: `{verification.consecutive_passes}`\n"
                        f"{verification.reason}"
                    ),
                },
            }
        )

    if bundle is not None:
        err_rate_str = (
            str(bundle.peak_error_rate) if bundle.peak_error_rate is not None else "UNKNOWN"
        )
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"Prom: {bundle.prom_status.value}"},
                    {"type": "mrkdwn", "text": f"Loki: {bundle.loki_status.value}"},
                    {"type": "mrkdwn", "text": f"Peak error rate: {err_rate_str}"},
                ],
            }
        )

    if note:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": note}]})

    return blocks


class SlackNotifier:
    """Delivers Slack notifications when authorized, else falls back safely to logs."""

    def __init__(
        self,
        enabled: bool = False,
        webhook_url: str = "",
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.enabled = enabled and bool(webhook_url.strip())
        self._webhook_url = webhook_url.strip()
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self.transport = transport
        self.fallback_events: deque[dict[str, Any]] = deque(maxlen=500)
        self.delivery_history: deque[NotificationResult] = deque(maxlen=500)

    def _sanitize_error_text(self, raw: str) -> str:
        masked = raw
        if self._webhook_url:
            masked = masked.replace(self._webhook_url, "[REDACTED_WEBHOOK_URL]")
        return str(redact_secrets(masked))

    @staticmethod
    def _parse_retry_after(header_val: str | None, fallback: float) -> float:
        if not header_val:
            return fallback
        try:
            parsed = float(header_val.strip())
            return max(0.01, min(parsed, 10.0))
        except ValueError:
            return fallback

    async def notify(
        self,
        event_type: NotificationEventType,
        incident_id: str,
        alertname: str,
        service: str,
        instance: str,
        severity: str,
        **kwargs: Any,
    ) -> NotificationResult:
        blocks = build_slack_blocks(
            event_type=event_type,
            incident_id=incident_id,
            alertname=alertname,
            service=service,
            instance=instance,
            severity=severity,
            **kwargs,
        )
        if not self.enabled:
            self.fallback_events.append(
                {
                    "event_type": event_type,
                    "incident_id": incident_id,
                    "blocks": blocks,
                }
            )
            log_event(
                logger,
                "info",
                "Slack live delivery disabled; recorded console notification fallback",
                event_type=event_type,
                incident_id=incident_id,
                alertname=alertname,
            )
            res = NotificationResult(
                delivered=False,
                mode="console_fallback",
                event_type=event_type,
                attempts=0,
            )
            self.delivery_history.append(res)
            SLACK_DELIVERIES_TOTAL.labels(mode=res.mode).inc()
            return res

        total_attempts = 1 + self.max_retries
        last_status: int | None = None
        last_error: str | None = None

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self.transport
        ) as client:
            for attempt in range(1, total_attempts + 1):
                try:
                    resp = await client.post(self._webhook_url, json={"blocks": blocks})
                    last_status = resp.status_code
                    if 200 <= resp.status_code < 300:
                        log_event(
                            logger,
                            "info",
                            "Slack notification delivered",
                            event_type=event_type,
                            incident_id=incident_id,
                            attempts=attempt,
                            status_code=resp.status_code,
                        )
                        res = NotificationResult(
                            delivered=True,
                            mode="live_slack",
                            event_type=event_type,
                            status_code=resp.status_code,
                            attempts=attempt,
                        )
                        self.delivery_history.append(res)
                        SLACK_DELIVERIES_TOTAL.labels(mode=res.mode).inc()
                        return res

                    retryable = resp.status_code == 429 or resp.status_code >= 500
                    last_error = f"HTTP_{resp.status_code}"
                    if not retryable or attempt >= total_attempts:
                        log_event(
                            logger,
                            "error",
                            "Slack notification rejected (non-fatal)",
                            event_type=event_type,
                            incident_id=incident_id,
                            status_code=resp.status_code,
                            attempts=attempt,
                        )
                        res = NotificationResult(
                            delivered=False,
                            mode="http_error",
                            event_type=event_type,
                            status_code=resp.status_code,
                            attempts=attempt,
                            error=last_error,
                        )
                        self.delivery_history.append(res)
                        SLACK_DELIVERIES_TOTAL.labels(mode=res.mode).inc()
                        return res

                    backoff = self.retry_backoff_seconds * (2 ** (attempt - 1))
                    delay = (
                        self._parse_retry_after(resp.headers.get("Retry-After"), backoff)
                        if resp.status_code == 429
                        else backoff
                    )
                    log_event(
                        logger,
                        "warning",
                        "Slack notification transient HTTP response; retrying",
                        event_type=event_type,
                        incident_id=incident_id,
                        status_code=resp.status_code,
                        attempt=attempt,
                        retry_delay_seconds=delay,
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)

                except Exception as exc:  # noqa: BLE001
                    last_error = type(exc).__name__
                    safe_err = self._sanitize_error_text(str(exc))
                    if attempt >= total_attempts:
                        log_event(
                            logger,
                            "error",
                            "Slack notification delivery failed (non-fatal)",
                            event_type=event_type,
                            incident_id=incident_id,
                            attempts=attempt,
                            error=safe_err,
                        )
                        res = NotificationResult(
                            delivered=False,
                            mode="http_error",
                            event_type=event_type,
                            status_code=last_status,
                            attempts=attempt,
                            error=last_error,
                        )
                        self.delivery_history.append(res)
                        SLACK_DELIVERIES_TOTAL.labels(mode=res.mode).inc()
                        return res

                    backoff = self.retry_backoff_seconds * (2 ** (attempt - 1))
                    log_event(
                        logger,
                        "warning",
                        "Slack notification transport error; retrying",
                        event_type=event_type,
                        incident_id=incident_id,
                        attempt=attempt,
                        error=safe_err,
                    )
                    if backoff > 0:
                        await asyncio.sleep(backoff)

        res = NotificationResult(
            delivered=False,
            mode="http_error",
            event_type=event_type,
            status_code=last_status,
            attempts=total_attempts,
            error=last_error or "UnknownError",
        )
        self.delivery_history.append(res)
        SLACK_DELIVERIES_TOTAL.labels(mode=res.mode).inc()
        return res
