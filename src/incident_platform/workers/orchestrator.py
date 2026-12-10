"""End-to-end incident pipeline orchestrator executing durable jobs."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from incident_platform.approval.service import ApprovalService
from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.decision.dqn_scorer import DQNScorer
from incident_platform.decision.features import build_state_vector
from incident_platform.decision.policy import PolicyEngine, PolicyInput
from incident_platform.diagnosis.bundler import ContextBundler
from incident_platform.diagnosis.llm import (
    DisabledInvestigator,
    InvestigationProvider,
    MockInvestigator,
    OllamaInvestigator,
)
from incident_platform.observability.logging import log_event
from incident_platform.observability.metrics import (
    CIRCUIT_BREAKER_OPEN,
    DEPENDENCY_LATENCY_SECONDS,
    DEPENDENCY_UP,
)
from incident_platform.remediation.ansible_executor import AnsibleExecutor
from incident_platform.remediation.executor import (
    DryRunExecutor,
    RemediationExecutor,
    SecurityValidationError,
)
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import (
    ActionType,
    CollectionStatus,
    ExecutionMode,
    ExecutionRequest,
    IncidentStatus,
    JobType,
    VerificationOutcome,
)
from incident_platform.storage.base import IncidentStore, JobRecord
from incident_platform.verification.verifier import HealthVerifier

logger = logging.getLogger("incident_platform.orchestrator")


class IncidentOrchestrator:
    """Executes INVESTIGATE, EXECUTE, and VERIFY jobs from the durable queue."""

    def __init__(
        self,
        settings: Settings,
        store: IncidentStore,
        profiles: ProfileRegistry | None = None,
        prom_client: PrometheusClient | None = None,
        loki_client: LokiClient | None = None,
        investigator: InvestigationProvider | None = None,
        dqn_scorer: DQNScorer | None = None,
        executor: RemediationExecutor | None = None,
        verifier: HealthVerifier | None = None,
        notifier: SlackNotifier | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.profiles = profiles or ProfileRegistry.from_yaml(settings.METRIC_PROFILES_PATH)
        self.prom_client = prom_client or PrometheusClient(
            settings.PROMETHEUS_URL, timeout_seconds=settings.PROMETHEUS_TIMEOUT_SECONDS
        )
        self.loki_client = loki_client or LokiClient(
            settings.LOKI_URL, timeout_seconds=settings.LOKI_TIMEOUT_SECONDS
        )
        if investigator is not None:
            self.investigator = investigator
        elif settings.LLM_PROVIDER == "mock":
            self.investigator = MockInvestigator()
        elif settings.LLM_PROVIDER == "disabled":
            self.investigator = DisabledInvestigator()
        else:
            self.investigator = OllamaInvestigator(
                settings.OLLAMA_URL,
                model=settings.OLLAMA_MODEL,
                timeout_seconds=settings.OLLAMA_TIMEOUT_SECONDS,
            )

        self.dqn_scorer = dqn_scorer or DQNScorer(
            mode=settings.DQN_MODE,
            model_path=settings.AIOPS_MODEL_PATH,
            trusted_sha256=settings.AIOPS_TRUSTED_MODEL_SHA256,
        )
        self.policy = PolicyEngine(settings, store)
        self.approvals = ApprovalService(store, settings)
        self.notifier = notifier or SlackNotifier(
            enabled=settings.live_slack_active,
            webhook_url=settings.SLACK_WEBHOOK_URL.get_secret_value(),
            timeout_seconds=settings.SLACK_TIMEOUT_SECONDS,
        )
        if executor is not None:
            self.executor = executor
        elif settings.DRY_RUN:
            self.executor = DryRunExecutor(
                settings.ANSIBLE_PLAYBOOK_DIR, settings.ANSIBLE_INVENTORY_PATH
            )
        else:
            self.executor = AnsibleExecutor(
                settings.ANSIBLE_PLAYBOOK_DIR,
                settings.ANSIBLE_INVENTORY_PATH,
                timeout_seconds=settings.ANSIBLE_TIMEOUT_SECONDS,
            )

        self.verifier = verifier or HealthVerifier(
            prom_client=self.prom_client,
            stabilization_seconds=float(settings.VERIFICATION_STABILIZATION_SECONDS),
            poll_interval_seconds=float(settings.VERIFICATION_POLL_INTERVAL_SECONDS),
            timeout_seconds=float(settings.VERIFICATION_TIMEOUT_SECONDS),
            required_consecutive_passes=settings.VERIFICATION_REQUIRED_CONSECUTIVE_PASSES,
        )

    async def process_job(self, job: JobRecord) -> None:
        if job.job_type == JobType.INVESTIGATE:
            await self._handle_investigate(job.incident_id)
        elif job.job_type == JobType.EXECUTE:
            await self._handle_execute(job.incident_id, job.payload)
        elif job.job_type == JobType.VERIFY:
            await self._handle_verify(job.incident_id, job.payload)

    async def _handle_investigate(self, incident_id: str) -> None:
        detail = self.store.get_incident_detail(incident_id)
        if detail is None:
            return
        inc = detail["incident"]
        if inc["status"] in (IncidentStatus.RESOLVED.value, IncidentStatus.ESCALATED.value):
            return

        breaker = self.store.get_circuit_breaker_state()
        if breaker.get("open"):
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.ESCALATED,
                "circuit_breaker",
                {"reason": "BLOCK_CIRCUIT_BREAKER_OPEN"},
            )
            await self.notifier.notify(
                event_type="INCIDENT_ESCALATED",
                incident_id=incident_id,
                alertname=str(inc["alertname"]),
                service=str(inc["service"]),
                instance=str(inc["instance"]),
                severity=str(inc["severity"]),
                note="Execution blocked because global circuit breaker is open.",
            )
            return

        alertname = str(inc["alertname"])
        service = str(inc["service"])
        instance = str(inc["instance"])
        severity = str(inc["severity"])

        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            IncidentStatus.INVESTIGATING,
            "orchestrator",
        )
        if inc["status"] == IncidentStatus.DETECTED.value:
            await self.notifier.notify(
                event_type="INCIDENT_OPENED",
                incident_id=incident_id,
                alertname=alertname,
                service=service,
                instance=instance,
                severity=severity,
                note=f"Opened incident for {alertname}; collecting Prometheus and Loki telemetry.",
            )

        profile = self.profiles.resolve(service, instance)

        async def _collect_prom() -> Any:
            import time

            t0 = time.perf_counter()
            res = await self.prom_client.collect_profile(profile)
            DEPENDENCY_LATENCY_SECONDS.labels(dependency="prometheus").observe(
                time.perf_counter() - t0
            )
            prom_ok = any(pt.status != CollectionStatus.UNAVAILABLE for pt in res.values())
            DEPENDENCY_UP.labels(dependency="prometheus").set(1 if (not res or prom_ok) else 0)
            return res

        async def _collect_loki() -> Any:
            import time

            t0 = time.perf_counter()
            res = await self.loki_client.collect(profile.logql)
            DEPENDENCY_LATENCY_SECONDS.labels(dependency="loki").observe(time.perf_counter() - t0)
            DEPENDENCY_UP.labels(dependency="loki").set(
                0 if res.status == CollectionStatus.UNAVAILABLE else 1
            )
            return res

        metrics, logs = await asyncio.gather(_collect_prom(), _collect_loki())
        bundle = ContextBundler.build(
            incident_id=incident_id,
            service=service,
            instance=instance,
            profile_name=profile.name,
            metrics=metrics,
            logs=logs,
        )
        await self.store.run_write(self.store.save_telemetry_snapshot, bundle)

        latest_ann = {}
        if detail["alert_events"]:
            latest_ann = json.loads(str(detail["alert_events"][-1]["annotations_json"]))
        alert_meta = {
            "alertname": alertname,
            "severity": severity,
            "summary": latest_ann.get("summary") or latest_ann.get("description") or "",
        }
        diagnosis = await self.investigator.diagnose(alert_meta, bundle)
        DEPENDENCY_LATENCY_SECONDS.labels(dependency="ollama").observe(diagnosis.latency_seconds)
        DEPENDENCY_UP.labels(dependency="ollama").set(
            0 if diagnosis.status == "LLM_UNAVAILABLE" else 1
        )
        await self.store.run_write(self.store.save_diagnosis, incident_id, diagnosis)

        latest_detail = self.store.get_incident_detail(incident_id)
        if latest_detail is None or latest_detail["incident"]["status"] in (
            IncidentStatus.RESOLVED.value,
            IncidentStatus.ESCALATED.value,
            IncidentStatus.RECOVERED.value,
        ):
            return

        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            IncidentStatus.DECIDING,
            "orchestrator",
        )

        target_host = profile.target.ansible_host or instance
        cooldown_active = bool(
            self.store.recent_real_executions(target_host, self.settings.COOLDOWN_SECONDS)
        )
        recent_execs = self.store.recent_real_executions(
            target_host, self.settings.RETRY_WINDOW_SECONDS
        )
        fail_rate = (
            sum(1 for e in recent_execs if e["status"] != "SUCCEEDED") / len(recent_execs)
            if recent_execs
            else 0.0
        )
        state_vec = build_state_vector(
            bundle=bundle,
            active_alert_count=len(detail["alert_events"]),
            cooldown_active=cooldown_active,
            recent_failure_rate=fail_rate,
        )
        dqn_shadow = self.dqn_scorer.score(state_vec)

        decision = self.policy.evaluate(
            PolicyInput(
                incident_id=incident_id,
                alertname=alertname,
                service=service,
                instance=instance,
                severity=severity,
                profile=profile,
                bundle=bundle,
            ),
            dqn_shadow=dqn_shadow,
        )
        await self.store.run_write(self.store.save_decision, decision)

        await self.notifier.notify(
            event_type="INVESTIGATION_COMPLETED",
            incident_id=incident_id,
            alertname=alertname,
            service=service,
            instance=instance,
            severity=severity,
            bundle=bundle,
            diagnosis=diagnosis,
            decision=decision,
        )

        if decision.execution_mode == ExecutionMode.SUPPRESSED:
            latest_before_sup = self.store.get_incident_detail(incident_id)
            if latest_before_sup is None or latest_before_sup["incident"]["status"] in (
                IncidentStatus.RESOLVED.value,
                IncidentStatus.ESCALATED.value,
            ):
                return
            next_state = (
                IncidentStatus.ESCALATED
                if (
                    decision.policy_action == ActionType.ESCALATE_HUMAN
                    or decision.blocked_by_safety
                )
                else IncidentStatus.SUPPRESSED_NO_ACTION
            )
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                next_state,
                "policy_engine",
                {"reason": decision.reason},
            )
            if next_state == IncidentStatus.ESCALATED:
                await self.notifier.notify(
                    event_type="INCIDENT_ESCALATED",
                    incident_id=incident_id,
                    alertname=alertname,
                    service=service,
                    instance=instance,
                    severity=severity,
                    decision=decision,
                    note=f"Escalated: {decision.reason}",
                )
            return

        if decision.execution_mode == ExecutionMode.DRY_RUN:
            latest_before_dry = self.store.get_incident_detail(incident_id)
            if latest_before_dry is None or latest_before_dry["incident"]["status"] in (
                IncidentStatus.RESOLVED.value,
                IncidentStatus.ESCALATED.value,
            ):
                return
            exec_req = ExecutionRequest(
                execution_id=f"exec-{uuid.uuid4().hex[:12]}",
                idempotency_key=f"dryrun:{decision.decision_id}:{decision.target_host}",
                decision_id=decision.decision_id,
                incident_id=incident_id,
                action=decision.policy_action,
                playbook=decision.playbook or "",
                target_host=decision.target_host or "",
                dry_run=True,
            )
            started_at = datetime.now(UTC)
            try:
                dry_res = await DryRunExecutor(
                    self.settings.ANSIBLE_PLAYBOOK_DIR, self.settings.ANSIBLE_INVENTORY_PATH
                ).execute(exec_req)
            except SecurityValidationError as exc:
                await self.store.run_write(
                    self.store.update_incident_status,
                    incident_id,
                    IncidentStatus.ESCALATED,
                    "dry_run_executor",
                    {"security_validation_error": str(exc)},
                )
                return
            await self.store.run_write(
                self.store.save_execution_result,
                decision.decision_id,
                incident_id,
                exec_req.idempotency_key,
                dry_res,
                started_at,
            )
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.DRY_RUN_LOGGED,
                "dry_run_executor",
                {"execution_id": dry_res.execution_id, "playbook": dry_res.playbook},
            )
            await self.notifier.notify(
                event_type="REMEDIATION_COMPLETED",
                incident_id=incident_id,
                alertname=alertname,
                service=service,
                instance=instance,
                severity=severity,
                execution=dry_res,
                note="[DRY_RUN] Simulated execution only; no host mutation performed.",
            )
            return

        if decision.execution_mode == ExecutionMode.APPROVAL_REQUIRED:
            apr_id = await self.approvals.request_approval(decision)
            if not apr_id:
                return
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.AWAITING_APPROVAL,
                "policy_engine",
                {"approval_id": apr_id},
            )
            await self.notifier.notify(
                event_type="APPROVAL_REQUESTED",
                incident_id=incident_id,
                alertname=alertname,
                service=service,
                instance=instance,
                severity=severity,
                decision=decision,
                approval_id=apr_id,
            )
            return

        # AUTO_EXECUTE
        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            IncidentStatus.EXECUTING,
            "policy_engine",
            {"decision_id": decision.decision_id},
        )
        await self.store.run_write(
            self.store.enqueue_job,
            incident_id,
            JobType.EXECUTE,
            f"execute:{decision.decision_id}:{decision.target_host}",
            {
                "incident_id": incident_id,
                "decision_id": decision.decision_id,
                "action": decision.policy_action.value,
                "playbook": decision.playbook or "",
                "target_host": decision.target_host or "",
            },
        )

    async def _handle_execute(self, incident_id: str, payload: dict[str, Any]) -> None:
        detail = self.store.get_incident_detail(incident_id)
        if detail is None:
            return
        inc = detail["incident"]
        if inc["status"] in (IncidentStatus.RESOLVED.value, IncidentStatus.ESCALATED.value):
            return

        breaker = self.store.get_circuit_breaker_state()
        if breaker.get("open"):
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.ESCALATED,
                "circuit_breaker",
                {"reason": "BLOCK_CIRCUIT_BREAKER_OPEN"},
            )
            await self.notifier.notify(
                event_type="INCIDENT_ESCALATED",
                incident_id=incident_id,
                alertname=str(inc["alertname"]),
                service=str(inc["service"]),
                instance=str(inc["instance"]),
                severity=str(inc["severity"]),
                note="Execution blocked because global circuit breaker is open.",
            )
            return

        decision_id = str(payload["decision_id"])
        action = ActionType(str(payload["action"]))
        playbook = str(payload["playbook"])
        target_host = str(payload["target_host"])
        idem_key = f"execute:{decision_id}:{target_host}"

        if self.store.has_execution_idempotency_key(idem_key):
            log_event(
                logger,
                "warning",
                "Skipped duplicate execution for idempotency key",
                idempotency_key=idem_key,
            )
            return

        exec_req = ExecutionRequest(
            execution_id=f"exec-{uuid.uuid4().hex[:12]}",
            idempotency_key=idem_key,
            decision_id=decision_id,
            incident_id=incident_id,
            action=action,
            playbook=playbook,
            target_host=target_host,
            dry_run=self.settings.DRY_RUN,
        )
        started_at = datetime.now(UTC)
        res = await self.executor.execute(exec_req)
        await self.store.run_write(
            self.store.save_execution_result,
            decision_id,
            incident_id,
            idem_key,
            res,
            started_at,
        )

        post_exec_detail = self.store.get_incident_detail(incident_id)
        if post_exec_detail is None or post_exec_detail["incident"]["status"] in (
            IncidentStatus.RESOLVED.value,
            IncidentStatus.ESCALATED.value,
        ):
            return

        if not res.success:
            breaker = await self.store.run_write(
                self.store.record_remediation_outcome_for_breaker,
                False,
                self.settings.CIRCUIT_BREAKER_THRESHOLD,
            )
            CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.REMEDIATION_FAILED,
                "remediation_executor",
                {"execution_id": res.execution_id, "return_code": res.return_code},
            )
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.ESCALATED,
                "remediation_executor",
                {"reason": "remediation_execution_failed"},
            )
            await self.notifier.notify(
                event_type="REMEDIATION_FAILED",
                incident_id=incident_id,
                alertname=str(inc["alertname"]),
                service=str(inc["service"]),
                instance=str(inc["instance"]),
                severity=str(inc["severity"]),
                execution=res,
            )
            return

        if res.dry_run:
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.DRY_RUN_LOGGED,
                "dry_run_executor",
                {"execution_id": res.execution_id},
            )
            return

        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            IncidentStatus.VERIFYING,
            "remediation_executor",
            {"execution_id": res.execution_id},
        )
        await self.store.run_write(
            self.store.enqueue_job,
            incident_id,
            JobType.VERIFY,
            f"verify:{res.execution_id}",
            {"execution_id": res.execution_id},
        )

    async def _handle_verify(self, incident_id: str, payload: dict[str, Any]) -> None:
        detail = self.store.get_incident_detail(incident_id)
        if detail is None:
            return
        inc = detail["incident"]
        if inc["status"] in (IncidentStatus.RESOLVED.value, IncidentStatus.ESCALATED.value):
            return

        execution_id = str(payload["execution_id"])
        profile = self.profiles.resolve(str(inc["service"]), str(inc["instance"]))
        ver_res = await self.verifier.verify(incident_id, execution_id, profile)
        await self.store.run_write(self.store.save_verification_result, ver_res)

        post_ver_detail = self.store.get_incident_detail(incident_id)
        if post_ver_detail is None or post_ver_detail["incident"]["status"] in (
            IncidentStatus.RESOLVED.value,
            IncidentStatus.ESCALATED.value,
        ):
            return

        if ver_res.outcome == VerificationOutcome.VERIFIED_RECOVERED:
            breaker = await self.store.run_write(
                self.store.record_remediation_outcome_for_breaker,
                True,
                self.settings.CIRCUIT_BREAKER_THRESHOLD,
            )
            CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
            await self.store.run_write(
                self.store.update_incident_status,
                incident_id,
                IncidentStatus.RECOVERED,
                "health_verifier",
                {"verification_id": ver_res.verification_id},
            )
            await self.notifier.notify(
                event_type="REMEDIATION_COMPLETED",
                incident_id=incident_id,
                alertname=str(inc["alertname"]),
                service=str(inc["service"]),
                instance=str(inc["instance"]),
                severity=str(inc["severity"]),
                verification=ver_res,
            )
            return

        breaker = await self.store.run_write(
            self.store.record_remediation_outcome_for_breaker,
            False,
            self.settings.CIRCUIT_BREAKER_THRESHOLD,
        )
        CIRCUIT_BREAKER_OPEN.set(1 if breaker.get("open") else 0)
        intermediate = (
            IncidentStatus.PARTIAL_RECOVERY
            if ver_res.outcome == VerificationOutcome.PARTIAL_RECOVERY
            else IncidentStatus.VERIFICATION_FAILED
        )
        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            intermediate,
            "health_verifier",
            {"verification_id": ver_res.verification_id, "outcome": ver_res.outcome.value},
        )
        await self.store.run_write(
            self.store.update_incident_status,
            incident_id,
            IncidentStatus.ESCALATED,
            "health_verifier",
            {"reason": ver_res.reason},
        )
        await self.notifier.notify(
            event_type="VERIFICATION_FAILED",
            incident_id=incident_id,
            alertname=str(inc["alertname"]),
            service=str(inc["service"]),
            instance=str(inc["instance"]),
            severity=str(inc["severity"]),
            verification=ver_res,
            note=f"Recovery verification failed: {ver_res.reason}",
        )
        await self.notifier.notify(
            event_type="INCIDENT_ESCALATED",
            incident_id=incident_id,
            alertname=str(inc["alertname"]),
            service=str(inc["service"]),
            instance=str(inc["instance"]),
            severity=str(inc["severity"]),
            verification=ver_res,
            note=f"Escalated after verification failure: {ver_res.reason}",
        )
