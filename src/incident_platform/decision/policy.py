"""Authoritative deterministic policy engine with UNKNOWN blocking and blast-radius rules."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from incident_platform.collectors.profiles import MetricProfile
from incident_platform.config import Settings
from incident_platform.observability.metrics import REMEDIATION_DECISIONS
from incident_platform.schemas import (
    ActionType,
    CollectionStatus,
    DQNShadowScore,
    ExecutionMode,
    RemediationDecision,
    TelemetryBundle,
)
from incident_platform.storage.base import IncidentStore

ACTION_PLAYBOOKS: dict[ActionType, str | None] = {
    ActionType.RESTART_NGINX: "restart_nginx.yml",
    ActionType.RESTART_NODE_EXPORTER: "restart_node_exporter.yml",
    ActionType.RESTART_ALL_SERVICES: "restart_all_services.yml",
    ActionType.NO_ACTION: None,
    ActionType.ESCALATE_HUMAN: None,
}


@dataclass(frozen=True)
class PolicyInput:
    incident_id: str
    alertname: str
    service: str
    instance: str
    severity: str
    profile: MetricProfile
    bundle: TelemetryBundle


class PolicyEngine:
    """Authoritative rule-based safety and remediation policy evaluator."""

    def __init__(self, settings: Settings, store: IncidentStore) -> None:
        self.settings = settings
        self.store = store

    def evaluate(
        self,
        ctx: PolicyInput,
        dqn_shadow: DQNShadowScore | None = None,
    ) -> RemediationDecision:
        decision_id = f"dec-{uuid.uuid4().hex[:12]}"

        def _make(
            action: ActionType,
            mode: ExecutionMode,
            reason: str,
            blocked: bool,
            requires_approval: bool = False,
            target_host: str | None = None,
        ) -> RemediationDecision:
            REMEDIATION_DECISIONS.labels(action=action.value, mode=mode.value).inc()
            return RemediationDecision(
                decision_id=decision_id,
                incident_id=ctx.incident_id,
                policy_action=action,
                execution_mode=mode,
                target_host=target_host,
                playbook=ACTION_PLAYBOOKS[action],
                reason=reason,
                blocked_by_safety=blocked,
                requires_approval=requires_approval,
                dqn_shadow=dqn_shadow,
            )

        # 1. Global Circuit Breaker Check
        breaker = self.store.get_circuit_breaker_state()
        if breaker.get("open"):
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "BLOCK_CIRCUIT_BREAKER_OPEN",
                blocked=True,
            )

        # 2. Application Profiles (Phase 1/Stage 3 scope: no K8s pod mutation adapter yet)
        if ctx.profile.kind == "application":
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "RULE_APP_INVESTIGATION_ONLY",
                blocked=False,
            )

        # 3. Unknown Telemetry Block (missing Prometheus/Blackbox must never trigger restart)
        target_up = ctx.bundle.metrics.get("target_up")
        http_probe = ctx.bundle.metrics.get("http_probe_success")
        if target_up is None or target_up.is_unknown:
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "BLOCK_UNKNOWN_TELEMETRY_TARGET_UP",
                blocked=True,
            )
        if ctx.profile.target.probe_target and (http_probe is None or http_probe.is_unknown):
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "BLOCK_UNKNOWN_TELEMETRY_HTTP_PROBE",
                blocked=True,
            )

        target_host = ctx.profile.target.ansible_host
        if not target_host:
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "RULE_NO_ANSIBLE_TARGET_MAPPED",
                blocked=True,
            )

        # 4. Determine rule-mapped action from confirmed signals
        up_ok = target_up.status == CollectionStatus.OK and (target_up.value or 0.0) >= 0.5
        probe_ok = (
            True
            if not ctx.profile.target.probe_target
            else (
                http_probe is not None
                and http_probe.status == CollectionStatus.OK
                and (http_probe.value or 0.0) >= 0.5
            )
        )

        alert_lower = ctx.alertname.lower()
        if not up_ok and not probe_ok and ctx.profile.target.probe_target:
            selected_action = ActionType.RESTART_ALL_SERVICES
            reason = "RULE_TARGET_AND_HTTP_DOWN"
            elevated_blast = True
        elif not up_ok:
            selected_action = ActionType.RESTART_NODE_EXPORTER
            reason = "RULE_NODE_EXPORTER_DOWN"
            elevated_blast = False
        elif not probe_ok:
            selected_action = ActionType.RESTART_NGINX
            reason = "RULE_HTTP_PROBE_FAILED"
            elevated_blast = False
        elif "cpu" in alert_lower:
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "RULE_HIGH_CPU_ESCALATE",
                blocked=False,
                target_host=target_host,
            )
        else:
            return _make(
                ActionType.NO_ACTION,
                ExecutionMode.SUPPRESSED,
                "RULE_TARGET_HEALTHY",
                blocked=False,
                target_host=target_host,
            )

        # 5. Cooldown & Per-Target Retry Cap
        recent_cooldown = self.store.recent_real_executions(
            target_host, self.settings.COOLDOWN_SECONDS
        )
        if recent_cooldown:
            return _make(
                ActionType.NO_ACTION,
                ExecutionMode.SUPPRESSED,
                "BLOCK_COOLDOWN_ACTIVE",
                blocked=True,
                target_host=target_host,
            )

        recent_window = self.store.recent_real_executions(
            target_host, self.settings.RETRY_WINDOW_SECONDS
        )
        if len(recent_window) >= self.settings.MAX_RETRIES_PER_WINDOW:
            return _make(
                ActionType.ESCALATE_HUMAN,
                ExecutionMode.SUPPRESSED,
                "BLOCK_MAX_RETRIES_EXCEEDED",
                blocked=True,
                target_host=target_host,
            )

        # 6. Dry-Run / Approval Gate / Auto-Execute
        requires_approval = elevated_blast or (not self.settings.AUTO_REMEDIATE)
        if self.settings.DRY_RUN:
            mode = ExecutionMode.DRY_RUN
        elif requires_approval:
            mode = ExecutionMode.APPROVAL_REQUIRED
        else:
            mode = ExecutionMode.AUTO_EXECUTE

        return _make(
            selected_action,
            mode,
            reason,
            blocked=False,
            requires_approval=requires_approval,
            target_host=target_host,
        )
