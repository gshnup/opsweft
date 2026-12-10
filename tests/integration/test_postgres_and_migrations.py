"""Real PostgreSQL backend integration, concurrency, migration, and backup/restore tests."""

from __future__ import annotations

import os
import threading
import time
from datetime import UTC, datetime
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
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    ExecutionRequest,
    ExecutionResult,
    IncidentStatus,
    JobStatus,
    NormalizedAlert,
)
from incident_platform.storage.backup import create_postgres_backup, restore_postgres_backup
from incident_platform.storage.migrations import (
    get_postgres_applied_migrations,
    rollback_postgres_migration,
)
from incident_platform.storage.postgres import PostgresStore
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator

TEST_PG_DSN = os.environ.get("OPSWEFT_TEST_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not TEST_PG_DSN,
    reason="Set OPSWEFT_TEST_DATABASE_URL to run live PostgreSQL integration tests",
)


def _reset_pg_tables(store: PostgresStore) -> None:
    with store.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "TRUNCATE job_queue, audit_events, verification_results, "
            "remediation_executions, approvals, remediation_decisions, "
            "diagnoses, telemetry_snapshots, alert_events, incidents, "
            "revoked_tokens, system_state RESTART IDENTITY CASCADE"
        )
    store.initialize()


def _mk_alert(tag: str, instance: str = "web") -> NormalizedAlert:
    return NormalizedAlert(
        alertname=f"PgAlert_{tag}",
        service="linux-host",
        instance=instance,
        severity="critical",
        status=AlertStatus.FIRING,
        fingerprint=f"fp-{tag}",
        dedup_key=f"dk-{tag}",
        labels={"alertname": f"PgAlert_{tag}"},
        annotations={},
        starts_at=datetime.now(UTC),
    )


def test_postgres_migrations_rollback_and_backup_restore(tmp_path: Path) -> None:
    store = PostgresStore(TEST_PG_DSN)
    store.initialize()
    try:
        _reset_pg_tables(store)
        with store.pool.connection() as conn:
            assert get_postgres_applied_migrations(conn) == ["001", "002"]

        inc_id, outcome, enqueued = store.ingest_firing_alert(_mk_alert("BackupTest"), 300)
        assert outcome == "accepted"
        assert enqueued is True

        backup_file = tmp_path / "pg_backup.json.gz"
        art = create_postgres_backup(store, backup_file, actor="pg-test")
        assert art.artifact_path.exists()
        assert art.manifest_path.exists()
        assert art.audit_chain_valid is True

        # Destroy data via TRUNCATE then restore cleanly from archive
        with store.pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            cur.execute("TRUNCATE incidents CASCADE")
        assert store.get_incident_detail(inc_id) is None

        restore_res = restore_postgres_backup(backup_file, TEST_PG_DSN, expected_sha256=art.sha256)
        assert restore_res["healthy"] is True
        assert restore_res["audit_chain_valid"] is True

        restored_detail = store.get_incident_detail(inc_id)
        assert restored_detail is not None
        assert restored_detail["incident"]["alertname"] == "PgAlert_BackupTest"
        assert store.verify_audit_chain() is True

        # Tampered snapshot audit hash-chain fails pre-TRUNCATE and preserves live data
        import gzip
        import json as _json

        live_id, live_outcome, _ = store.ingest_firing_alert(
            _mk_alert("LivePreserve", instance="web-preserve"), 300
        )
        assert live_outcome == "accepted"
        with gzip.open(backup_file, "rb") as gz:
            snap = _json.loads(gz.read().decode("utf-8"))
        snap["tables"]["audit_events"][0]["event_hash"] = "0" * 64
        tampered_gz = tmp_path / "pg_tampered_chain.json.gz"
        with gzip.open(tampered_gz, "wb") as gz:
            gz.write(_json.dumps(snap).encode("utf-8"))
        with pytest.raises(ValueError, match="audit hash-chain"):
            restore_postgres_backup(tampered_gz, TEST_PG_DSN)
        preserved = store.get_incident_detail(live_id)
        assert preserved is not None
        assert preserved["incident"]["alertname"] == "PgAlert_LivePreserve"
        assert store.verify_audit_chain() is True

        # Verify ConnectionPool health check & TLS DSN handling (?sslmode=disable for local Docker)
        tls_dsn = (
            f"{TEST_PG_DSN}&sslmode=disable"
            if "?" in TEST_PG_DSN
            else f"{TEST_PG_DSN}?sslmode=disable"
        )
        tls_store = PostgresStore(tls_dsn)
        tls_store.initialize()
        try:
            assert tls_store.check_health() is True
            assert tls_store.pool.check is not None
        finally:
            tls_store.close()

        # Test migration 002 rollback and idempotent re-application
        with store.pool.connection() as conn, conn.transaction():
            rolled = rollback_postgres_migration(conn, "001")
            assert rolled == ["002"]
            assert get_postgres_applied_migrations(conn) == ["001"]
        store.initialize()
        with store.pool.connection() as conn:
            assert get_postgres_applied_migrations(conn) == ["001", "002"]
    finally:
        store.close()


def test_postgres_multi_worker_skip_locked_dedup_and_lease_release() -> None:
    store_a = PostgresStore(TEST_PG_DSN, min_size=2, max_size=5)
    store_b = PostgresStore(TEST_PG_DSN, min_size=2, max_size=5)
    store_a.initialize()
    store_b.initialize()
    try:
        _reset_pg_tables(store_a)

        # Concurrent firing alerts for same dedup key yield 1 accepted, rest deduplicated
        race_results: list[str] = []
        race_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def _race_ingest(idx: int) -> None:
            st = store_a if idx % 2 == 0 else store_b
            barrier.wait()
            _, outcome, _ = st.ingest_firing_alert(_mk_alert("SharedRace", "web-same"), 300)
            with race_lock:
                race_results.append(outcome)

        threads = [threading.Thread(target=_race_ingest, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert race_results.count("accepted") == 1
        assert race_results.count("deduplicated") == 5

        # Complete the race job cleanly before testing 20-job SKIP LOCKED fanout
        j0 = store_a.claim_next_job("cleanup-0", 60)
        assert j0 is not None
        store_a.complete_job(j0.job_id)

        for idx in range(20):
            store_a.ingest_firing_alert(_mk_alert(f"SkipLock_{idx}", f"host-{idx}"), 300)

        claimed_by_a: list[str] = []
        claimed_by_b: list[str] = []

        def _claim_loop(st: PostgresStore, prefix: str, out: list[str]) -> None:
            while True:
                job = st.claim_next_job(f"{prefix}-w", 60)
                if job is None:
                    break
                out.append(job.job_id)

        ta = threading.Thread(target=_claim_loop, args=(store_a, "podA", claimed_by_a))
        tb = threading.Thread(target=_claim_loop, args=(store_b, "podB", claimed_by_b))
        ta.start()
        tb.start()
        ta.join()
        tb.join()

        assert len(claimed_by_a) + len(claimed_by_b) == 20
        assert set(claimed_by_a).isdisjoint(set(claimed_by_b))

        # Graceful lease release recovers IN_PROGRESS jobs for sibling pods immediately
        released = store_a.release_worker_leases("podA-")
        assert len(released) == len(claimed_by_a)
        reclaimed = []
        while (j := store_b.claim_next_job("podB-sweep", 60)) is not None:
            reclaimed.append(j.job_id)
            store_b.complete_job(j.job_id)
        assert set(reclaimed) == set(claimed_by_a)
        for jid in claimed_by_b:
            store_b.complete_job(jid)

        assert store_a.verify_audit_chain() is True
        counts = store_a.get_queue_counts()
        assert counts[JobStatus.COMPLETED.value] == 21
    finally:
        store_a.close()
        store_b.close()


def test_postgres_e2e_app_lifecycle_and_metrics(tmp_path: Path) -> None:
    pre = PostgresStore(TEST_PG_DSN)
    pre.initialize()
    _reset_pg_tables(pre)
    pre.close()

    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")
    healed: list[bool] = []

    def prom_handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        val = "0" if "probe_success" in q and not healed else "1"
        return httpx.Response(
            200,
            json={"status": "success", "data": {"result": [{"value": [1700000000, val]}]}},
        )

    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        STORAGE_BACKEND="postgres",
        DATABASE_URL=TEST_PG_DSN,
        WEBHOOK_AUTH_TOKEN="wh-pg-tok",
        OPERATOR_TOKENS_JSON='{"op-pg-tok":{"principal":"pg-alice","role":"admin"}}',
        LLM_PROVIDER="mock",
        DRY_RUN=False,
        AUTO_REMEDIATE=False,
        WORKER_POLL_INTERVAL_SECONDS=0.05,
        VERIFICATION_STABILIZATION_SECONDS=0.0,
        VERIFICATION_POLL_INTERVAL_SECONDS=0.0,
        VERIFICATION_TIMEOUT_SECONDS=5.0,
        VERIFICATION_REQUIRED_CONSECUTIVE_PASSES=2,
        ANSIBLE_INVENTORY_PATH=inv,
    )
    app = create_app(cfg)

    class _HealingExecutor:
        async def execute(self, request: ExecutionRequest) -> ExecutionResult:
            healed.append(True)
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

    app.state.custom_processor = IncidentOrchestrator(
        settings=cfg,
        store=app.state.store,
        profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
        prom_client=PrometheusClient("http://prom", transport=httpx.MockTransport(prom_handler)),
        loki_client=LokiClient(""),
        investigator=MockInvestigator(),
        executor=_HealingExecutor(),  # type: ignore[arg-type]
        verifier=HealthVerifier(
            PrometheusClient("http://prom", transport=httpx.MockTransport(prom_handler)),
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=5.0,
            required_consecutive_passes=2,
        ),
        notifier=SlackNotifier(enabled=False),
    )

    wh = {"Authorization": "Bearer wh-pg-tok"}
    op = {"Authorization": "Bearer op-pg-tok"}

    with TestClient(app) as client:
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["storage_backend"] == "postgres"

        r = client.post(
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
        assert r.status_code == 202
        inc_id = r.json()["accepted"][0]["incident_id"]

        deadline = time.time() + 5.0
        detail: dict[str, object] = {}
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
            if detail["incident"]["status"] == "AWAITING_APPROVAL":  # type: ignore[index]
                break
            time.sleep(0.05)
        assert detail["incident"]["status"] == "AWAITING_APPROVAL"  # type: ignore[index]

        apr = detail["approvals"][0]  # type: ignore[index]
        dec_resp = client.post(
            f"/api/v1/approvals/{apr['approval_id']}/decision",
            headers=op,
            json={
                "decision": "approve",
                "incident_id": inc_id,
                "decision_id": apr["decision_id"],
                "requested_action": ActionType.RESTART_NGINX.value,
                "target_host": "web",
                "comment": "Approve via Postgres",
            },
        )
        assert dec_resp.status_code == 200

        deadline = time.time() + 5.0
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
            if detail["incident"]["status"] == IncidentStatus.RECOVERED.value:  # type: ignore[index]
                break
            time.sleep(0.05)
        assert detail["incident"]["status"] == IncidentStatus.RECOVERED.value  # type: ignore[index]

        metrics_body = client.get("/metrics").text
        assert "incident_db_up 1.0" in metrics_body
        assert "incident_audit_chain_valid 1.0" in metrics_body
        assert 'incident_dependency_up{dependency="database"} 1.0' in metrics_body
        assert app.state.store.verify_audit_chain() is True

        # Simulated DB outage degrades /readyz -> 503 and recovers cleanly -> 200
        orig_close = app.state.store.close
        pool_ref = app.state.store._pool
        app.state.store._pool = None
        try:
            degraded = client.get("/readyz")
            assert degraded.status_code == 503
            assert degraded.json()["db_ok"] is False
        finally:
            app.state.store._pool = pool_ref
            assert orig_close is not None
        recovered = client.get("/readyz")
        assert recovered.status_code == 200
        assert recovered.json()["db_ok"] is True
