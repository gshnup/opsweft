"""Secret-safe Slack Block Kit notifier with disabled-credential fallback."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from incident_platform.observability.logging import log_event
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
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.enabled = enabled and bool(webhook_url.strip())
        self._webhook_url = webhook_url.strip()
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.fallback_events: list[dict[str, Any]] = []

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
            return NotificationResult(
                delivered=False,
                mode="console_fallback",
                event_type=event_type,
            )

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds, transport=self.transport
            ) as client:
                resp = await client.post(self._webhook_url, json={"blocks": blocks})
                resp.raise_for_status()
            log_event(
                logger,
                "info",
                "Slack notification delivered",
                event_type=event_type,
                incident_id=incident_id,
            )
            return NotificationResult(
                delivered=True,
                mode="live_slack",
                event_type=event_type,
            )
        except Exception as exc:  # noqa: BLE001
            # Never expose _webhook_url in logs or raise into incident processing
            log_event(
                logger,
                "error",
                "Slack notification delivery failed (non-fatal)",
                event_type=event_type,
                incident_id=incident_id,
                error=str(exc),
            )
            return NotificationResult(
                delivered=False,
                mode="http_error",
                event_type=event_type,
                error=type(exc).__name__,
            )
