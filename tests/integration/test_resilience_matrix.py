"""Phase 8 operational resilience tests: crashes, retries, DB loss, timeouts, and restarts."""

from __future__ import annotations

import os
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.diagnosis.bundler import ContextBundler
from incident_platform.diagnosis.llm import MockInvestigator
from incident_platform.main import create_app
from incident_platform.remediation.executor import DryRunExecutor
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    CollectionStatus,
    IncidentStatus,
    JobStatus,
    JobType,
    NormalizedAlert,
)
from incident_platform.storage.postgres import PostgresStore
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator

TEST_PG_DSN = os.environ.get("OPSWEFT_TEST_DATABASE_URL", "").strip()


def _alert(tag: str, *, instance: str = "web", service: str = "linux-host") -> NormalizedAlert:
    return NormalizedAlert(
        alertname="WebHttpProbeFailed",
        service=service,
        instance=instance,
        severity="critical",
        status=AlertStatus.FIRING,
        fingerprint=f"fp-res-{tag}",
        dedup_key=f"dk-res-{tag}",
        labels={"alertname": "WebHttpProbeFailed", "service": service, "instance": instance},
        annotations={},
        starts_at=datetime.now(UTC),
    )


def test_queue_backlog_retries_and_dead_letter_bounds(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "retry_dlq.db", max_attempts=3)
    store.initialize()
    try:
        inc_id, outcome, enq = store.ingest_firing_alert(_alert("q-0", instance="h0"), 300)
        assert outcome == "accepted" and enq is True
        assert store.get_oldest_pending_job_age_seconds() >= 0.0

        # Force the job through max_attempts=3 failures -> DEAD_LETTER
        j1 = store.claim_next_job("worker-retry", 60)
        assert j1 is not None
        store.fail_or_requeue_job(j1.job_id, "transient error 1", backoff_base_seconds=0.0)
        j1_retry2 = store.claim_next_job("worker-retry", 60)
        assert j1_retry2 is not None and j1_retry2.job_id == j1.job_id
        store.fail_or_requeue_job(j1.job_id, "transient error 2", backoff_base_seconds=0.0)
        j1_retry3 = store.claim_next_job("worker-retry", 60)
        assert j1_retry3 is not None and j1_retry3.job_id == j1.job_id
        final_status = store.fail_or_requeue_job(
            j1.job_id, "permanent error", backoff_base_seconds=0.0
        )
        assert final_status == JobStatus.DEAD_LETTER

        # Enqueue additional backlog items -> reflected accurately alongside DLQ item
        for idx in range(1, 5):
            _, out, added = store.ingest_firing_alert(_alert(f"q-{idx}", instance=f"h{idx}"), 300)
            assert out == "accepted" and added is True

        counts = store.get_queue_counts()
        assert counts[JobStatus.DEAD_LETTER.value] == 1
        assert counts[JobStatus.PENDING.value] == 4
        assert store.get_oldest_pending_job_age_seconds() >= 0.0
    finally:
        store.close()


def test_sqlite_transaction_rollback_on_connection_loss_leaves_no_orphans(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "tx_loss.db")
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert("txloss"), 300)
        with (
            pytest.raises(sqlite3.OperationalError, match="disk I/O lost"),
            store.write_transaction() as conn,
        ):
            now_iso = datetime.now(UTC).isoformat()
            conn.execute(
                "INSERT INTO alert_events (incident_id, status, fingerprint, labels_json, "
                "annotations_json, starts_at, received_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inc_id, "firing", "fp-txloss", "{}", "{}", now_iso, now_iso),
            )
            raise sqlite3.OperationalError("simulated disk I/O lost")

        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert len(detail["alert_events"]) == 1  # only the initial committed alert event remains
        assert store.verify_audit_chain() is True
    finally:
        store.close()


@pytest.mark.skipif(not TEST_PG_DSN, reason="Set OPSWEFT_TEST_DATABASE_URL for Postgres tests")
def test_postgres_connection_loss_mid_transaction_rolls_back_cleanly() -> None:
    store = PostgresStore(TEST_PG_DSN)
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert(f"pg-tx-{time.time_ns()}"), 300)
        before_detail = store.get_incident_detail(inc_id)
        assert before_detail is not None
        before_events = len(before_detail["alert_events"])

        with (
            pytest.raises(psycopg.OperationalError, match="connection lost"),
            store.pool.connection() as conn,
            conn.transaction(),
            conn.cursor() as cur,
        ):
            now_iso = datetime.now(UTC).isoformat()
            cur.execute(
                "INSERT INTO alert_events (incident_id, status, fingerprint, labels_json, "
                "annotations_json, starts_at, received_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (inc_id, "firing", "fp-pg-tx", "{}", "{}", now_iso, now_iso),
            )
            raise psycopg.OperationalError("simulated connection lost mid-tx")

        after_detail = store.get_incident_detail(inc_id)
        assert after_detail is not None
        assert len(after_detail["alert_events"]) == before_events
        assert store.verify_audit_chain() is True
    finally:
        store.close()


async def test_telemetry_timeouts_fail_closed_without_crashing(tmp_path: Path) -> None:
    def prom_timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("prometheus timed out", request=req)

    def loki_timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("loki timed out", request=req)

    prom = PrometheusClient("http://prom", transport=httpx.MockTransport(prom_timeout))
    loki = LokiClient("http://loki", transport=httpx.MockTransport(loki_timeout))
    registry = ProfileRegistry.from_yaml(
        Path("config/metric_profiles.yaml")
        if Path("config/metric_profiles.yaml").exists()
        else Path(__file__).resolve().parents[2] / "config" / "metric_profiles.yaml"
    )
    profile = registry.resolve("paymentservice", "paymentservice:8000")
    metrics = await prom.collect_profile(profile)
    logs = await loki.collect(profile.logql)
    bundle = ContextBundler.build(
        incident_id="inc-timeout",
        service="paymentservice",
        instance="paymentservice:8000",
        profile_name=profile.name,
        metrics=metrics,
        logs=logs,
    )
    assert len(metrics) > 0
    assert all(
        pt.status == CollectionStatus.UNAVAILABLE and pt.is_unknown for pt in metrics.values()
    )
    assert logs.status == CollectionStatus.UNAVAILABLE
    assert bundle.peak_error_rate is None
    assert bundle.service_healthy_before_alert is None
    assert any(s.startswith("metric:") and ":UNAVAILABLE" in s for s in bundle.unavailable_signals)
    assert any(s.startswith("logs:UNAVAILABLE") for s in bundle.unavailable_signals)


def test_app_restart_reclaims_stale_worker_lease_and_resolves_cleanly(tmp_path: Path) -> None:
    db_path = tmp_path / "restart.db"
    inv = tmp_path / "inv.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=db_path,
        ANSIBLE_INVENTORY_PATH=inv,
        WEBHOOK_AUTH_TOKEN="wh-restart-tok",
        OPERATOR_TOKENS_JSON='{"op-restart-tok":{"principal":"ops-restart","role":"operator"}}',
        PROMETHEUS_URL="http://prom-mock",
        DRY_RUN=False,
        AUTO_REMEDIATE=False,
    )
    # Seed a crashed-worker expired lease before App #2 boots
    seed_store = SQLiteStore(db_path)
    seed_store.initialize()
    inc_id, outcome, _ = seed_store.ingest_firing_alert(_alert("AppRestart"), 300)
    assert outcome == "accepted"
    job = seed_store.claim_next_job("dead-worker-pod-0", lease_seconds=5)
    assert job is not None
    # Backdate lease_expires_at cleanly via store transaction so it appears expired
    expired_ts = (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
    with seed_store.write_transaction() as conn:
        conn.execute(
            "UPDATE job_queue SET lease_expires_at = ? WHERE job_id = ?", (expired_ts, job.job_id)
        )
    seed_store.close()

    healed = False

    def prom_ok(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        val = ("1" if healed else "0") if "probe_success" in q else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    class _HealingRestartExecutor:
        async def execute(self, request: Any) -> Any:
            nonlocal healed
            from incident_platform.schemas import ExecutionResult

            healed = True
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

    app = create_app(settings=cfg)
    app.state.custom_processor = IncidentOrchestrator(
        settings=cfg,
        store=app.state.store,
        profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
        prom_client=PrometheusClient("http://prom", transport=httpx.MockTransport(prom_ok)),
        loki_client=LokiClient(""),
        investigator=MockInvestigator(),
        executor=_HealingRestartExecutor(),  # type: ignore[arg-type]
        verifier=HealthVerifier(
            PrometheusClient("http://prom", transport=httpx.MockTransport(prom_ok)),
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=1.0,
            required_consecutive_passes=2,
        ),
        notifier=SlackNotifier(enabled=False),
    )

    with TestClient(app) as client:
        op_headers = {"Authorization": "Bearer op-restart-tok"}
        deadline = time.time() + 5.0
        detail: dict[str, Any] = {}
        while time.time() < deadline:
            r = client.get(f"/api/v1/incidents/{inc_id}", headers=op_headers)
            assert r.status_code == 200, r.text
            detail = r.json()
            if detail["incident"]["status"] == IncidentStatus.AWAITING_APPROVAL.value:
                break
            time.sleep(0.05)
        assert detail["incident"]["status"] == IncidentStatus.AWAITING_APPROVAL.value

        apr = detail["approvals"][0]
        dec_resp = client.post(
            f"/api/v1/approvals/{apr['approval_id']}/decision",
            headers=op_headers,
            json={
                "decision": "approve",
                "incident_id": inc_id,
                "decision_id": apr["decision_id"],
                "requested_action": ActionType.RESTART_NGINX.value,
                "target_host": "web",
                "comment": "Approve reclaimed job after app restart",
            },
        )
        assert dec_resp.status_code == 200, dec_resp.text

        deadline = time.time() + 5.0
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op_headers).json()
            if detail["incident"]["status"] == IncidentStatus.RECOVERED.value:
                break
            time.sleep(0.05)
        assert detail["incident"]["status"] == IncidentStatus.RECOVERED.value
        assert app.state.store.verify_audit_chain() is True


async def test_ansible_ssh_unreachable_escalates_and_trips_breaker(tmp_path: Path) -> None:
    inv = tmp_path / "inv.ini"
    inv.write_text("[web]\nweb ansible_host=10.255.255.1\n", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "ssh_fail.db",
        DRY_RUN=False,
        CIRCUIT_BREAKER_THRESHOLD=1,
        ANSIBLE_INVENTORY_PATH=inv,
    )
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert("SshUnreachable"), 300)

        class _SshUnreachableExecutor:
            async def execute(self, request: Any) -> Any:
                from incident_platform.schemas import ExecutionResult

                return ExecutionResult(
                    execution_id=request.execution_id,
                    adapter="ansible",
                    playbook=request.playbook,
                    target_host=request.target_host,
                    dry_run=False,
                    success=False,
                    return_code=4,
                    status="FAILED",
                    stderr_excerpt=(
                        'UNREACHABLE! => {"msg": "Failed to connect to the host via ssh"}'
                    ),
                    duration_seconds=0.05,
                )

        prom = PrometheusClient(
            "http://prom",
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"status": "success", "data": {"result": []}})
            ),
        )
        orch = IncidentOrchestrator(
            settings=cfg,
            store=store,
            profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
            prom_client=prom,
            loki_client=LokiClient(""),
            investigator=MockInvestigator(),
            executor=_SshUnreachableExecutor(),  # type: ignore[arg-type]
            verifier=HealthVerifier(prom, stabilization_seconds=0, poll_interval_seconds=0),
            notifier=SlackNotifier(enabled=False),
        )
        from incident_platform.schemas import ExecutionMode, RemediationDecision

        dec = RemediationDecision(
            decision_id="dec-ssh-fail",
            incident_id=inc_id,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.AUTO_EXECUTE,
            target_host="web",
            playbook="restart_nginx.yml",
            reason="RULE_HTTP_PROBE_FAILED",
            blocked_by_safety=False,
            requires_approval=False,
        )
        store.save_decision(dec)
        store.update_incident_status(inc_id, IncidentStatus.EXECUTING, "policy")
        await orch._handle_execute(
            inc_id,
            {
                "decision_id": dec.decision_id,
                "action": ActionType.RESTART_NGINX.value,
                "playbook": "restart_nginx.yml",
                "target_host": "web",
            },
        )
        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.ESCALATED.value
        assert store.get_circuit_breaker_state()["open"] is True
        assert store.verify_audit_chain() is True
    finally:
        store.close()


async def test_concurrent_resolution_during_investigation_prevents_stale_mutation(
    tmp_path: Path,
) -> None:
    cfg = Settings(_env_file=None, APP_ENV="test", SQLITE_DB_PATH=tmp_path / "resolve_race.db")
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        a = _alert("ResolveRace")
        inc_id, _, _ = store.ingest_firing_alert(a, 300)
        # Operator/Alertmanager resolves the incident while investigation is pending/running
        resolved_inc, _ = store.resolve_matching_incident(
            NormalizedAlert(
                alertname=a.alertname,
                service=a.service,
                instance=a.instance,
                severity=a.severity,
                status=AlertStatus.RESOLVED,
                fingerprint=a.fingerprint,
                dedup_key=a.dedup_key,
                labels=a.labels,
                annotations={},
                starts_at=a.starts_at,
                ends_at=datetime.now(UTC),
            )
        )
        assert resolved_inc == inc_id
        prom = PrometheusClient(
            "http://prom",
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"status": "success", "data": {"result": []}})
            ),
        )
        orch = IncidentOrchestrator(
            settings=cfg,
            store=store,
            profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
            prom_client=prom,
            loki_client=LokiClient(""),
            investigator=MockInvestigator(),
            executor=DryRunExecutor(cfg.ANSIBLE_PLAYBOOK_DIR, tmp_path / "inv.ini"),
            verifier=HealthVerifier(prom, stabilization_seconds=0, poll_interval_seconds=0),
            notifier=SlackNotifier(enabled=False),
        )
        await orch.process_job(
            type(
                "J",
                (),
                {
                    "job_id": 1,
                    "incident_id": inc_id,
                    "job_type": JobType.INVESTIGATE,
                    "payload": {},
                },
            )()  # type: ignore[arg-type]
        )
        detail = store.get_incident_detail(inc_id)
        assert detail is not None
        assert detail["incident"]["status"] == IncidentStatus.RESOLVED.value
        assert len(detail["approvals"]) == 0
        assert store.verify_audit_chain() is True
    finally:
        store.close()
