"""Regression tests verifying Phase 6 Pass C P1/P2 defect fixes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.decision.policy import PolicyEngine, PolicyInput
from incident_platform.diagnosis.bundler import ContextBundler
from incident_platform.diagnosis.llm import MockInvestigator
from incident_platform.ingestion.rate_limiter import SlidingWindowRateLimiter
from incident_platform.remediation.ansible_executor import AnsibleExecutor
from incident_platform.remediation.executor import DryRunExecutor, SecurityValidationError
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    CollectionStatus,
    ExecutionMode,
    ExecutionRequest,
    IncidentStatus,
    JobType,
    NormalizedAlert,
    RemediationDecision,
)
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator


def _alert(name: str = "WebHttpProbeFailed", instance: str = "web") -> NormalizedAlert:
    return NormalizedAlert(
        alertname=name,
        service="linux-host",
        instance=instance,
        severity="critical",
        status=AlertStatus.FIRING,
        fingerprint=f"fp-{name}-{instance}",
        dedup_key=f"dk-{name}-{instance}",
        labels={"alertname": name},
        annotations={},
        starts_at=datetime.now(UTC),
    )


async def test_p1_01_mock_web_target_profile_allows_dry_run_and_recovery(tmp_path: Path) -> None:
    reg = ProfileRegistry.from_yaml(Path("config/metric_profiles.yaml"))
    prof = reg.resolve("linux-host", "http://mock-web-target/")
    assert prof.target.ansible_host == "mock-web-target"
    assert prof.promql["target_up"] == 'min(up{job="blackbox-http"})'
    assert "node_cpu_seconds_total" not in prof.promql

    probe_val = {"v": "0"}

    def prom_handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        val = probe_val["v"] if "probe_success" in q else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    prom = PrometheusClient("http://prom.test", transport=httpx.MockTransport(prom_handler))
    metrics = await prom.collect_profile(prof)
    loki_snap = await LokiClient("").collect('{service="paymentservice"}')
    assert loki_snap.status == CollectionStatus.NOT_CONFIGURED

    bundle = ContextBundler.build(
        incident_id="inc-mw",
        service="linux-host",
        instance="http://mock-web-target/",
        profile_name=prof.name,
        metrics=metrics,
        logs=loki_snap,
    )
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "mw.db",
        DRY_RUN=True,
        ANSIBLE_INVENTORY_PATH=Path("config/compose_inventory.ini"),
    )
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        dec = PolicyEngine(cfg, store).evaluate(
            PolicyInput(
                incident_id="inc-mw",
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="http://mock-web-target/",
                severity="critical",
                profile=prof,
                bundle=bundle,
            )
        )
        assert dec.policy_action == ActionType.RESTART_NGINX
        assert dec.execution_mode == ExecutionMode.DRY_RUN
        assert dec.blocked_by_safety is False

        dry_res = await DryRunExecutor(
            cfg.ANSIBLE_PLAYBOOK_DIR, cfg.ANSIBLE_INVENTORY_PATH
        ).execute(
            ExecutionRequest(
                execution_id="ex-mw",
                idempotency_key="mw:1",
                decision_id=dec.decision_id,
                incident_id="inc-mw",
                action=dec.policy_action,
                playbook=dec.playbook or "",
                target_host=dec.target_host or "",
                dry_run=True,
            )
        )
        assert dry_res.success is True

        probe_val["v"] = "1"
        ver = await HealthVerifier(
            prom,
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=2.0,
            required_consecutive_passes=2,
        ).verify("inc-mw", "ex-mw", prof)
        assert ver.outcome.value == "VERIFIED_RECOVERED"
    finally:
        store.close()


def test_p1_02_sqlite_concurrent_readers_and_writers_safe(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "conc.db")
    store.initialize()
    errors: list[str] = []

    def writer(idx: int) -> None:
        try:
            store.ingest_firing_alert(_alert(f"Alert{idx}", f"host-{idx % 5}"), 300)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"w:{type(exc).__name__}:{exc}")

    def reader() -> None:
        try:
            for _ in range(25):
                rows = store.list_incidents(limit=10)
                if rows:
                    store.get_incident_detail(str(rows[0]["incident_id"]))
                store.get_queue_counts()
                store.get_circuit_breaker_state()
                store.verify_audit_chain()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"r:{type(exc).__name__}:{exc}")

    try:
        with ThreadPoolExecutor(max_workers=10) as ex:
            futs = [ex.submit(writer, i) for i in range(40)] + [ex.submit(reader) for _ in range(5)]
            for f in futs:
                f.result()
        assert errors == []
    finally:
        store.close()


async def test_p1_03_empty_or_missing_inventory_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.ini"
    empty = tmp_path / "empty.ini"
    empty.write_text("[web]\n", encoding="utf-8")
    pb_dir = Path("src/incident_platform/remediation/playbooks")
    req = ExecutionRequest(
        execution_id="e1",
        idempotency_key="k1",
        decision_id="d1",
        incident_id="i1",
        action=ActionType.RESTART_NGINX,
        playbook="restart_nginx.yml",
        target_host="web",
        dry_run=True,
    )

    for bad_inv in (missing, empty):
        with pytest.raises(SecurityValidationError, match="No allowlisted target hosts"):
            await DryRunExecutor(pb_dir, bad_inv).execute(req)
        with pytest.raises((SecurityValidationError, ValueError)):
            await AnsibleExecutor(pb_dir, bad_inv).execute(
                req.model_copy(update={"dry_run": False})
            )


async def test_p1_04_concurrent_resolved_prevents_orphan_approval_and_execute(
    tmp_path: Path,
) -> None:
    inv = tmp_path / "inv.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "race.db",
        DRY_RUN=False,
        AUTO_REMEDIATE=False,
        LLM_PROVIDER="mock",
        ANSIBLE_INVENTORY_PATH=inv,
    )
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        alert = _alert("WebHttpProbeFailed", "web")
        inc_id, _, _ = store.ingest_firing_alert(alert, 300)

        def prom_resolves_mid_flight(req: httpx.Request) -> httpx.Response:
            resolved_alert = alert.model_copy(update={"status": AlertStatus.RESOLVED})
            store.resolve_matching_incident(resolved_alert)
            q = req.url.params.get("query", "")
            val = "0" if "probe_success" in q else "1"
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
            )

        orch = IncidentOrchestrator(
            settings=cfg,
            store=store,
            profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
            prom_client=PrometheusClient(
                "http://prom.test", transport=httpx.MockTransport(prom_resolves_mid_flight)
            ),
            loki_client=LokiClient(""),
            investigator=MockInvestigator(),
            notifier=SlackNotifier(enabled=False),
        )
        await orch._handle_investigate(inc_id)
        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.RESOLVED.value
        assert detail["approvals"] == []

        dec = RemediationDecision(
            decision_id="dec-late",
            incident_id=inc_id,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.APPROVAL_REQUIRED,
            target_host="web",
            playbook="restart_nginx.yml",
            reason="late",
            blocked_by_safety=False,
            requires_approval=True,
        )
        store.save_decision(dec)
        assert store.create_approval(dec, 900) == ""
        assert store.enqueue_job(inc_id, JobType.EXECUTE, "exec:late:web", {}) is None
    finally:
        store.close()


def test_p1_05_and_p2_04_recovered_reopens_and_prune_preserves_chain(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "rec_prune.db")
    store.initialize()
    try:
        a = _alert("WebHttpProbeFailed", "web")
        inc1, out1, _ = store.ingest_firing_alert(a, 300)
        assert out1 == "accepted"
        store.update_incident_status(inc1, IncidentStatus.RECOVERED, "verifier")

        # Subsequent firing regression must open a new incident rather than silent dedup
        inc2, out2, job2 = store.ingest_firing_alert(a, 300)
        assert out2 == "accepted"
        assert inc2 != inc1
        assert job2 is True

        # Mark both terminal and prune old incident + early audit prefix
        store.update_incident_status(inc2, IncidentStatus.RESOLVED, "alertmanager")
        old_iso = (datetime.now(UTC) - timedelta(days=100)).isoformat()
        with store.write_transaction() as c:
            c.execute(
                "UPDATE incidents SET last_seen_at = ? WHERE incident_id = ?", (old_iso, inc1)
            )
            c.execute("UPDATE audit_events SET created_at = ? WHERE id <= 2", (old_iso,))
        pruned = store.prune_retention(incident_days=30, audit_days=90)
        assert pruned["deleted_incidents"] >= 1
        assert pruned["deleted_audit_events"] == 2
        assert store.verify_audit_chain() is True
    finally:
        store.close()


def test_p2_03_rate_limiter_evicts_idle_keys() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=0.05)
    for idx in range(1005):
        assert limiter.allow(f"10.0.{idx // 255}.{idx % 255}") is True
    import time

    time.sleep(0.08)
    assert limiter.allow("10.99.99.99") is True
    assert len(limiter._buckets) == 1


def test_phase7_swept_expired_approval_returns_expired_not_conflict(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "exp.db")
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert("WebHttpProbeFailed", "web"), 300)
        dec = RemediationDecision(
            decision_id="dec-exp",
            incident_id=inc_id,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.APPROVAL_REQUIRED,
            target_host="web",
            playbook="restart_nginx.yml",
            reason="RULE_HTTP_PROBE_FAILED",
            blocked_by_safety=False,
            requires_approval=True,
        )
        store.save_decision(dec)
        apr_id = store.create_approval(dec, ttl_seconds=-1)
        expired_inc_ids = store.expire_overdue_approvals()
        assert inc_id in expired_inc_ids

        code, payload = store.decide_approval(
            apr_id,
            "approve",
            inc_id,
            dec.decision_id,
            dec.policy_action.value,
            "web",
            "alice",
            "127.0.0.1",
            "late approval",
        )
        assert code == "expired"
        assert payload["status"] == "EXPIRED"
    finally:
        store.close()
