"""Production security, durability, RBAC, token, proxy, CORS, approval binding, and backup tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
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
from incident_platform.observability.logging import redact_secrets
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    ExecutionMode,
    IncidentStatus,
    JobStatus,
    JobType,
    NormalizedAlert,
    RemediationDecision,
)
from incident_platform.security import (
    hash_token_pbkdf2,
    hash_token_sha256,
    parse_trusted_networks,
    resolve_client_ip_and_proto,
)
from incident_platform.storage.backup import create_sqlite_backup, restore_sqlite_backup
from incident_platform.storage.migrations import (
    get_sqlite_applied_migrations,
    rollback_sqlite_migration,
)
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator
from incident_platform.workers.runner import DefaultNoopJobProcessor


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


def test_production_config_requires_postgres_unless_opted_in_and_forbids_test_endpoint() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="DATABASE_URL"):
        Settings(
            _env_file=None,
            APP_ENV="production",
            STORAGE_BACKEND="postgres",
            WEBHOOK_AUTH_TOKEN="wh-prod-123",
            OPERATOR_TOKENS_JSON='{"op-prod-1":"alice"}',
        )

    with pytest.raises(ValidationError, match="STORAGE_BACKEND=postgres"):
        Settings(
            _env_file=None,
            APP_ENV="production",
            STORAGE_BACKEND="sqlite",
            WEBHOOK_AUTH_TOKEN="wh-prod-123",
            OPERATOR_TOKENS_JSON='{"op-prod-1":"alice"}',
        )

    with pytest.raises(ValidationError, match="ENABLE_TEST_ENDPOINT"):
        Settings(
            _env_file=None,
            APP_ENV="production",
            STORAGE_BACKEND="postgres",
            DATABASE_URL="postgresql://user:pass@db:5432/opsweft",
            WEBHOOK_AUTH_TOKEN="wh-prod-123",
            OPERATOR_TOKENS_JSON='{"op-prod-1":"alice"}',
            ENABLE_TEST_ENDPOINT=True,
        )

    ok_prod = Settings(
        _env_file=None,
        APP_ENV="production",
        STORAGE_BACKEND="postgres",
        DATABASE_URL="postgresql://user:pass@db:5432/opsweft",
        WEBHOOK_AUTH_TOKEN=hash_token_sha256("wh-prod-secret"),
        OPERATOR_TOKENS_JSON=(
            f'{{"{hash_token_pbkdf2("adm-secret")}": {{"principal": "carol", "role": "admin"}}}}'
        ),
    )
    assert ok_prod.verify_webhook_token("wh-prod-secret") is True
    assert ok_prod.verify_webhook_token("wrong") is False
    ident = ok_prod.resolve_operator_identity("adm-secret")
    assert ident is not None
    assert ident.principal == "carol"
    assert ident.role == "admin"


def test_rbac_roles_expiry_and_token_revocation_e2e(tmp_path: Path) -> None:
    import json

    past_exp = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    future_exp = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    tokens_cfg = json.dumps(
        {
            hash_token_sha256("viewer-raw"): {
                "principal": "view-bob",
                "role": "viewer",
                "expires_at": future_exp,
            },
            hash_token_pbkdf2("op-raw"): {
                "principal": "op-alice",
                "role": "operator",
                "expires_at": future_exp,
            },
            "admin-raw": {
                "principal": "adm-carol",
                "role": "admin",
                "expires_at": future_exp,
            },
            "expired-raw": {
                "principal": "old-eve",
                "role": "admin",
                "expires_at": past_exp,
            },
        }
    )

    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "rbac.db",
        BACKUP_DIR=tmp_path / "backups",
        WEBHOOK_AUTH_TOKEN=hash_token_sha256("wh-hashed"),
        OPERATOR_TOKENS_JSON=tokens_cfg,
        LLM_PROVIDER="mock",
    )
    app = create_app(cfg)
    app.state.custom_processor = DefaultNoopJobProcessor(app.state.store)

    vh = {"Authorization": "Bearer viewer-raw"}
    oh = {"Authorization": "Bearer op-raw"}
    ah = {"Authorization": "Bearer admin-raw"}
    eh = {"Authorization": "Bearer expired-raw"}

    with TestClient(app) as client:
        # Expired token rejected
        assert client.get("/api/v1/incidents", headers=eh).status_code == 403

        # Viewer: read allowed, mutations denied (403)
        assert client.get("/api/v1/incidents", headers=vh).status_code == 200
        assert client.get("/api/v1/system/audit-verify", headers=vh).status_code == 200
        assert client.post("/api/v1/system/circuit-breaker/reset", headers=vh).status_code == 403
        assert client.post("/api/v1/system/retention/prune", headers=vh).status_code == 403
        assert client.post("/api/v1/system/backup", headers=vh).status_code == 403

        # Operator: breaker reset allowed, admin-only routes denied (403)
        assert client.post("/api/v1/system/circuit-breaker/reset", headers=oh).status_code == 200
        assert client.post("/api/v1/system/retention/prune", headers=oh).status_code == 403
        assert client.post("/api/v1/system/backup", headers=oh).status_code == 403

        # Admin revokes op-raw by raw_token (hashed server-side, never returned raw)
        rev = client.post(
            "/api/v1/system/tokens/revoke",
            headers=ah,
            json={"raw_token": "op-raw", "principal": "op-alice", "reason": "rotated"},
        )
        assert rev.status_code == 200
        assert rev.json()["revoked"] is True

        # Revoked token immediately fails on subsequent calls
        rev_resp = client.get("/api/v1/incidents", headers=oh)
        assert rev_resp.status_code == 403
        assert "revoked" in rev_resp.json()["detail"].lower()

        listed_rev = client.get("/api/v1/system/tokens/revoked", headers=vh)
        assert listed_rev.status_code == 200
        assert listed_rev.json()["count"] == 1
        assert "op-raw" not in listed_rev.text

        # Non-secret active token metadata endpoint (admin only)
        assert client.get("/api/v1/system/tokens/active", headers=vh).status_code == 403
        active_meta = client.get("/api/v1/system/tokens/active", headers=ah)
        assert active_meta.status_code == 200
        assert "op-raw" not in active_meta.text
        assert "viewer-raw" not in active_meta.text

        # Admin backup & retention endpoints work and preserve hash chain
        bk = client.post("/api/v1/system/backup", headers=ah)
        assert bk.status_code == 200
        assert bk.json()["audit_chain_valid"] is True
        pr = client.post(
            "/api/v1/system/retention/prune",
            headers=ah,
            json={"incident_days": 30, "audit_days": 90},
        )
        assert pr.status_code == 200
        assert app.state.store.verify_audit_chain() is True


def test_trusted_proxy_hsts_cors_and_cross_origin_csrf_defense(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "proxy.db",
        WEBHOOK_AUTH_TOKEN="wh-tok",
        OPERATOR_TOKENS_JSON='{"op-tok":"alice"}',
        TRUSTED_PROXIES="10.0.0.0/8",
        CORS_ALLOWED_ORIGINS="https://ops.example.internal",
        LLM_PROVIDER="mock",
    )
    app = create_app(cfg)
    op = {"Authorization": "Bearer op-tok"}
    with TestClient(app, client=("10.0.0.5", 12345)) as client:
        # Cross-origin POST with disallowed Origin header is rejected with 403
        csrf_bad = client.post(
            "/api/v1/system/circuit-breaker/reset",
            headers={**op, "Origin": "https://evil.attacker"},
        )
        assert csrf_bad.status_code == 403

        # Trusted proxy X-Forwarded-Proto: https emits Strict-Transport-Security
        trusted_https = client.get(
            "/console",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "198.51.100.44"},
        )
        assert (
            trusted_https.headers.get("strict-transport-security")
            == "max-age=31536000; includeSubDomains"
        )

        # Allowed CORS origin header on GET and POST works cleanly
        cors_ok = client.get(
            "/api/v1/incidents",
            headers={**op, "Origin": "https://ops.example.internal"},
        )
        assert cors_ok.status_code == 200
        assert cors_ok.headers.get("access-control-allow-origin") == "https://ops.example.internal"

        # Untrusted peer sending spoofed X-Forwarded-Proto: https is ignored
        with TestClient(app, client=("192.0.2.99", 12345)) as untrusted_client:
            r_untrusted = untrusted_client.get("/console", headers={"X-Forwarded-Proto": "https"})
            assert "strict-transport-security" not in r_untrusted.headers

        # ENABLE_HSTS=true enforces HSTS header explicitly
        cfg_hsts = Settings(
            _env_file=None,
            APP_ENV="test",
            SQLITE_DB_PATH=tmp_path / "proxy3.db",
            WEBHOOK_AUTH_TOKEN="wh-tok",
            OPERATOR_TOKENS_JSON='{"op-tok":"alice"}',
            ENABLE_HSTS=True,
            LLM_PROVIDER="mock",
        )
        app3 = create_app(cfg_hsts)
        with TestClient(app3) as c3:
            r_hsts = c3.get("/console")
            assert (
                r_hsts.headers.get("strict-transport-security")
                == "max-age=31536000; includeSubDomains"
            )


def test_approval_context_hash_tamper_and_superseded_decision_rejected(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "ctx_bind.db")
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert("CtxAlert", "web-1"), 300)
        dec1 = RemediationDecision(
            decision_id="dec-1",
            incident_id=inc_id,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.APPROVAL_REQUIRED,
            target_host="web-1",
            playbook="restart_nginx.yml",
            reason="RULE_HTTP_PROBE_FAILED",
            blocked_by_safety=False,
            requires_approval=True,
        )
        store.save_decision(dec1)
        apr1 = store.create_approval(dec1, 900)
        assert apr1

        # Tampering remediation_decisions.reason invalidates context_hash even with matching IDs
        with store.write_transaction() as c:
            c.execute(
                "UPDATE remediation_decisions SET reason = 'TAMPERED_REASON' "
                "WHERE decision_id = ?",
                ("dec-1",),
            )
        code_tamper, _ = store.decide_approval(
            apr1,
            "approve",
            inc_id,
            "dec-1",
            ActionType.RESTART_NGINX.value,
            "web-1",
            "alice",
            "127.0.0.1",
            "tamper test",
        )
        assert code_tamper == "mismatch"

        # Restore dec-1, add newer dec-2 -> dec-1 is superseded and rejected
        with store.write_transaction() as c:
            c.execute(
                "UPDATE remediation_decisions SET reason = 'RULE_HTTP_PROBE_FAILED' "
                "WHERE decision_id = ?",
                ("dec-1",),
            )
        dec2 = RemediationDecision(
            decision_id="dec-2",
            incident_id=inc_id,
            policy_action=ActionType.ESCALATE_HUMAN,
            execution_mode=ExecutionMode.SUPPRESSED,
            target_host=None,
            playbook=None,
            reason="BLOCK_CIRCUIT_BREAKER_OPEN",
            blocked_by_safety=True,
            requires_approval=False,
        )
        store.save_decision(dec2)
        code_stale, _ = store.decide_approval(
            apr1,
            "approve",
            inc_id,
            "dec-1",
            ActionType.RESTART_NGINX.value,
            "web-1",
            "alice",
            "127.0.0.1",
            "stale decision",
        )
        assert code_stale == "mismatch"
    finally:
        store.close()


def test_sqlite_migrations_rollback_and_exercised_backup_restore(tmp_path: Path) -> None:
    db_path = tmp_path / "primary.db"
    store = SQLiteStore(db_path)
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(_alert("BackupAlert", "web-bk"), 300)
        assert get_sqlite_applied_migrations(store.conn) == ["001", "002"]

        backup_dest = tmp_path / "snapshots" / "snap.db"
        art = create_sqlite_backup(store, backup_dest, actor="ops-test")
        assert art.artifact_path.exists()
        assert art.manifest_path.exists()
        assert art.audit_chain_valid is True

        # Tampering backup artifact rejects restore by SHA-256 verification
        tampered = tmp_path / "snapshots" / "tampered.db"
        tampered.write_bytes(backup_dest.read_bytes() + b"corrupt")
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            restore_sqlite_backup(tampered, tmp_path / "should_fail.db", expected_sha256=art.sha256)

        # Clean restore to fresh target preserves incident & audit hash chain
        restored_path = tmp_path / "restored.db"
        res = restore_sqlite_backup(backup_dest, restored_path)
        assert res["healthy"] is True
        assert res["audit_chain_valid"] is True

        restored_store = SQLiteStore(restored_path)
        restored_store.initialize()
        try:
            detail = restored_store.get_incident_detail(inc_id)
            assert detail is not None
            assert detail["incident"]["alertname"] == "BackupAlert"
            assert restored_store.verify_audit_chain() is True

            # Roll back 002 -> verify revoked_tokens dropped -> re-migrate via initialize()
            with restored_store.write_transaction() as c:
                rolled = rollback_sqlite_migration(c, "001")
            assert rolled == ["002"]
            assert get_sqlite_applied_migrations(restored_store.conn) == ["001"]
        finally:
            restored_store.close()

        reupgraded = SQLiteStore(restored_path)
        reupgraded.initialize()
        try:
            assert get_sqlite_applied_migrations(reupgraded.conn) == ["001", "002"]
        finally:
            reupgraded.close()
    finally:
        store.close()


async def test_crashed_execute_worker_release_and_unhealthy_service_escalation(
    tmp_path: Path,
) -> None:
    inv = tmp_path / "inv.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "resil.db",
        DRY_RUN=False,
        VERIFICATION_STABILIZATION_SECONDS=0,
        VERIFICATION_POLL_INTERVAL_SECONDS=0,
        VERIFICATION_TIMEOUT_SECONDS=1,
        VERIFICATION_REQUIRED_CONSECUTIVE_PASSES=2,
        ANSIBLE_INVENTORY_PATH=inv,
    )
    store = SQLiteStore(cfg.SQLITE_DB_PATH, max_attempts=3)
    store.initialize()
    try:
        # 1. Lease release on shutdown: INVESTIGATE -> PENDING, EXECUTE -> DEAD_LETTER + ESCALATED
        inc_inv, _, _ = store.ingest_firing_alert(_alert("ShutdownInv", "web-i"), 300)
        j_inv = store.claim_next_job("pool-xyz-0", 120)
        assert j_inv is not None
        released = store.release_worker_leases("pool-xyz-")
        assert released == [j_inv.job_id]
        reclaimed = store.claim_next_job("pool-new-0", 120)
        assert reclaimed is not None
        assert reclaimed.job_id == j_inv.job_id
        store.complete_job(reclaimed.job_id)

        dec_exec = RemediationDecision(
            decision_id="dec-exec-lease",
            incident_id=inc_inv,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.AUTO_EXECUTE,
            target_host="web",
            playbook="restart_nginx.yml",
            reason="RULE_HTTP_PROBE_FAILED",
            blocked_by_safety=False,
            requires_approval=False,
        )
        store.save_decision(dec_exec)
        j_exec_id = store.enqueue_job(
            inc_inv, JobType.EXECUTE, "exec:dec-exec-lease:web", {"decision_id": "dec-exec-lease"}
        )
        assert j_exec_id is not None
        j_exec = store.claim_next_job("pool-xyz-1", 120)
        assert j_exec is not None
        assert store.release_worker_leases("pool-xyz-") == [j_exec.job_id]
        d_exec = store.get_incident_detail(inc_inv)
        assert d_exec is not None
        assert d_exec["incident"]["status"] == IncidentStatus.ESCALATED.value
        assert store.get_queue_counts()[JobStatus.DEAD_LETTER.value] == 1

        # 2. Remediation command succeeds (rc=0) yet target stays unhealthy -> ESCALATED
        inc_unhealthy, _, _ = store.ingest_firing_alert(_alert("WebHttpProbeFailed", "web"), 300)

        def prom_always_failing_probe(req: httpx.Request) -> httpx.Response:
            q = req.url.params.get("query", "")
            val = "0" if "probe_success" in q else "1"
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
            )

        class _ZeroRcExecutor:
            async def execute(self, request):  # type: ignore[no-untyped-def]
                from incident_platform.schemas import ExecutionResult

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

        prom = PrometheusClient(
            "http://prom", transport=httpx.MockTransport(prom_always_failing_probe)
        )
        orch = IncidentOrchestrator(
            settings=cfg,
            store=store,
            profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
            prom_client=prom,
            loki_client=LokiClient(""),
            investigator=MockInvestigator(),
            executor=_ZeroRcExecutor(),  # type: ignore[arg-type]
            verifier=HealthVerifier(
                prom,
                stabilization_seconds=0.0,
                poll_interval_seconds=0.0,
                timeout_seconds=0.02,
                required_consecutive_passes=2,
            ),
            notifier=SlackNotifier(enabled=False),
        )
        dec_unhealthy = RemediationDecision(
            decision_id="dec-unhealthy",
            incident_id=inc_unhealthy,
            policy_action=ActionType.RESTART_NGINX,
            execution_mode=ExecutionMode.AUTO_EXECUTE,
            target_host="web",
            playbook="restart_nginx.yml",
            reason="RULE_HTTP_PROBE_FAILED",
            blocked_by_safety=False,
            requires_approval=False,
        )
        store.save_decision(dec_unhealthy)
        store.update_incident_status(inc_unhealthy, IncidentStatus.EXECUTING, "decision_policy")
        await orch._handle_execute(
            inc_unhealthy,
            {
                "decision_id": dec_unhealthy.decision_id,
                "action": ActionType.RESTART_NGINX.value,
                "playbook": "restart_nginx.yml",
                "target_host": "web",
            },
        )
        mid_detail = store.get_incident_detail(inc_unhealthy)
        assert mid_detail is not None and len(mid_detail["executions"]) == 1
        exec_id = str(mid_detail["executions"][0]["execution_id"])
        await orch._handle_verify(inc_unhealthy, {"execution_id": exec_id})
        d_unhealthy = store.get_incident_detail(inc_unhealthy)
        assert d_unhealthy is not None
        assert d_unhealthy["incident"]["status"] == IncidentStatus.ESCALATED.value
        assert store.verify_audit_chain() is True
    finally:
        store.close()


def test_secret_redaction_covers_postgres_dsn_hashes_and_xff_malformed_stop() -> None:
    dsn = (
        "postgresql://opsweft_admin:VerySecretRdsPass123!@rds.internal:5432/opsweft?sslmode=require"
    )
    h_sha = hash_token_sha256("raw-wh-secret")
    h_pbkdf = hash_token_pbkdf2("raw-op-secret")
    redacted = redact_secrets(f"connect failed {dsn} auth={h_sha} spec={h_pbkdf}")
    assert "VerySecretRdsPass123!" not in redacted
    assert "postgresql://opsweft_admin:[REDACTED]@rds.internal:5432" in redacted
    assert h_sha not in redacted
    assert h_pbkdf not in redacted
    assert "[REDACTED_TOKEN_HASH]" in redacted

    trusted = parse_trusted_networks("10.0.0.0/8")
    ip, proto = resolve_client_ip_and_proto(
        "10.0.0.9", "198.51.100.9, bad_token_hop", "https", trusted
    )
    assert ip == "10.0.0.9"
    assert proto == "https"


def test_sqlite_tampered_restore_preserves_existing_database(tmp_path: Path) -> None:
    import sqlite3

    live_db = tmp_path / "live.db"
    live_store = SQLiteStore(live_db)
    live_store.initialize()
    inc_live, _, _ = live_store.ingest_firing_alert(_alert("LiveKeep", "web-1"), 300)
    live_store.close()

    # Build a corrupted snapshot whose audit chain is invalid
    bad_bak = tmp_path / "bad_audit.db"
    bad_store = SQLiteStore(bad_bak)
    bad_store.initialize()
    bad_store.ingest_firing_alert(_alert("BadCopy", "web-2"), 300)
    bad_store.close()
    raw_conn = sqlite3.connect(str(bad_bak))
    raw_conn.execute("UPDATE audit_events SET event_hash = 'deadbeef'")
    raw_conn.commit()
    raw_conn.close()

    with pytest.raises(RuntimeError, match="audit-chain"):
        restore_sqlite_backup(bad_bak, live_db)

    with pytest.raises(ValueError, match="SHA-256"):
        restore_sqlite_backup(bad_bak, live_db, expected_sha256="")

    # Live database remained completely intact after failed restore
    verify_live = SQLiteStore(live_db)
    verify_live.initialize()
    try:
        assert verify_live.get_incident_detail(inc_live) is not None
        assert verify_live.verify_audit_chain() is True
    finally:
        verify_live.close()
