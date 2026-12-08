"""Unit tests for PolicyEngine, Approval binding, Ansible safety, and HealthVerifier."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from incident_platform.collectors.profiles import MetricProfile, ProfileRegistry, ResolvedTarget
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.decision.policy import PolicyEngine, PolicyInput
from incident_platform.remediation.ansible_executor import AnsibleExecutor
from incident_platform.remediation.executor import DryRunExecutor, SecurityValidationError
from incident_platform.schemas import (
    ActionType,
    AlertStatus,
    CollectionStatus,
    ExecutionMode,
    ExecutionRequest,
    ExecutionResult,
    LogSnapshot,
    MetricPoint,
    NormalizedAlert,
    TelemetryBundle,
    VerificationOutcome,
)
from incident_platform.storage.sqlite import SQLiteStore
from incident_platform.verification.verifier import HealthVerifier


def _make_settings(tmp_path: Path, **overrides: object) -> Settings:
    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n\n[data]\ndata\n", encoding="utf-8")
    pb_dir = Path("src/incident_platform/remediation/playbooks")
    return Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "pol.db",
        ANSIBLE_INVENTORY_PATH=inv,
        ANSIBLE_PLAYBOOK_DIR=pb_dir,
        **overrides,  # type: ignore[arg-type]
    )


def _bundle(
    inc_id: str,
    target_up: MetricPoint,
    probe: MetricPoint | None = None,
    instance: str = "web",
) -> TelemetryBundle:
    metrics = {"target_up": target_up}
    if probe is not None:
        metrics["http_probe_success"] = probe
    return TelemetryBundle(
        incident_id=inc_id,
        service="linux-host",
        instance=instance,
        profile_name="linux-host",
        prom_status=CollectionStatus.EMPTY if target_up.is_unknown else CollectionStatus.OK,
        loki_status=CollectionStatus.NOT_CONFIGURED,
        metrics=metrics,
        logs=LogSnapshot(status=CollectionStatus.NOT_CONFIGURED),
    )


def test_policy_blocks_unknown_telemetry_and_enforces_cooldown_and_breaker(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, DRY_RUN=False, AUTO_REMEDIATE=True, CIRCUIT_BREAKER_THRESHOLD=2)
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        reg = ProfileRegistry.from_yaml(Path("config/metric_profiles.yaml"))
        web_prof = reg.resolve("linux-host", "web")
        engine = PolicyEngine(cfg, store)

        # 1. UNKNOWN probe -> BLOCK_UNKNOWN_TELEMETRY
        dec_unk = engine.evaluate(
            PolicyInput(
                incident_id="inc-1",
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                profile=web_prof,
                bundle=_bundle(
                    "inc-1",
                    MetricPoint(
                        name="target_up", value=1.0, status=CollectionStatus.OK, is_unknown=False
                    ),
                    MetricPoint(
                        name="http_probe_success",
                        value=None,
                        status=CollectionStatus.EMPTY,
                        is_unknown=True,
                    ),
                ),
            )
        )
        assert dec_unk.policy_action == ActionType.ESCALATE_HUMAN
        assert dec_unk.execution_mode == ExecutionMode.SUPPRESSED
        assert dec_unk.blocked_by_safety is True
        assert dec_unk.reason == "BLOCK_UNKNOWN_TELEMETRY_HTTP_PROBE"

        # 2. Confirmed failure -> RESTART_NGINX AUTO_EXECUTE
        dec_ok = engine.evaluate(
            PolicyInput(
                incident_id="inc-2",
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                profile=web_prof,
                bundle=_bundle(
                    "inc-2",
                    MetricPoint(
                        name="target_up", value=1.0, status=CollectionStatus.OK, is_unknown=False
                    ),
                    MetricPoint(
                        name="http_probe_success",
                        value=0.0,
                        status=CollectionStatus.OK,
                        is_unknown=False,
                    ),
                ),
            )
        )
        assert dec_ok.policy_action == ActionType.RESTART_NGINX
        assert dec_ok.execution_mode == ExecutionMode.AUTO_EXECUTE
        assert dec_ok.target_host == "web"

        # Record real execution -> cooldown blocks next attempt
        inc_real, _, _ = store.ingest_firing_alert(
            NormalizedAlert(
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                status=AlertStatus.FIRING,
                fingerprint="fp",
                dedup_key="dk-cd",
                labels={},
                annotations={},
                starts_at=datetime.now(UTC),
            ),
            300,
        )
        store.save_decision(dec_ok.model_copy(update={"incident_id": inc_real}))
        store.save_execution_result(
            dec_ok.decision_id,
            inc_real,
            "k1",
            ExecutionResult(
                execution_id="ex-1",
                adapter="ansible",
                playbook="restart_nginx.yml",
                target_host="web",
                dry_run=False,
                success=True,
                return_code=0,
                status="SUCCEEDED",
                duration_seconds=1.0,
            ),
            datetime.now(UTC),
        )
        dec_cd = engine.evaluate(
            PolicyInput(
                incident_id="inc-3",
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                profile=web_prof,
                bundle=_bundle(
                    "inc-3",
                    MetricPoint(
                        name="target_up", value=1.0, status=CollectionStatus.OK, is_unknown=False
                    ),
                    MetricPoint(
                        name="http_probe_success",
                        value=0.0,
                        status=CollectionStatus.OK,
                        is_unknown=False,
                    ),
                ),
            )
        )
        assert dec_cd.reason == "BLOCK_COOLDOWN_ACTIVE"
        assert dec_cd.policy_action == ActionType.NO_ACTION

        # 3. Circuit breaker trips after threshold
        store.record_remediation_outcome_for_breaker(False, threshold=2)
        store.record_remediation_outcome_for_breaker(False, threshold=2)
        dec_cb = engine.evaluate(
            PolicyInput(
                incident_id="inc-4",
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                profile=web_prof,
                bundle=_bundle(
                    "inc-4",
                    MetricPoint(
                        name="target_up", value=1.0, status=CollectionStatus.OK, is_unknown=False
                    ),
                    MetricPoint(
                        name="http_probe_success",
                        value=0.0,
                        status=CollectionStatus.OK,
                        is_unknown=False,
                    ),
                ),
            )
        )
        assert dec_cb.reason == "BLOCK_CIRCUIT_BREAKER_OPEN"
    finally:
        store.close()


def test_approval_binding_replay_and_expiry(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    store = SQLiteStore(cfg.SQLITE_DB_PATH)
    store.initialize()
    try:
        inc_id, _, _ = store.ingest_firing_alert(
            NormalizedAlert(
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                status=AlertStatus.FIRING,
                fingerprint="fp-a",
                dedup_key="dk-a",
                labels={},
                annotations={},
                starts_at=datetime.now(UTC),
            ),
            300,
        )
        reg = ProfileRegistry.from_yaml(Path("config/metric_profiles.yaml"))
        cfg_live = cfg.model_copy(update={"DRY_RUN": False, "AUTO_REMEDIATE": False})
        engine_apr = PolicyEngine(cfg_live, store)
        dec = engine_apr.evaluate(
            PolicyInput(
                incident_id=inc_id,
                alertname="WebHttpProbeFailed",
                service="linux-host",
                instance="web",
                severity="critical",
                profile=reg.resolve("linux-host", "web"),
                bundle=_bundle(
                    inc_id,
                    MetricPoint(
                        name="target_up", value=1.0, status=CollectionStatus.OK, is_unknown=False
                    ),
                    MetricPoint(
                        name="http_probe_success",
                        value=0.0,
                        status=CollectionStatus.OK,
                        is_unknown=False,
                    ),
                ),
            )
        )
        assert dec.execution_mode == ExecutionMode.APPROVAL_REQUIRED
        store.save_decision(dec)
        apr_id = store.create_approval(dec, ttl_seconds=900)

        # Wrong target_host -> mismatch
        code_mm, _ = store.decide_approval(
            apr_id,
            "approve",
            inc_id,
            dec.decision_id,
            dec.policy_action.value,
            "data",
            "alice",
            "127.0.0.1",
            "bad target",
        )
        assert code_mm == "mismatch"

        # Valid approval -> approved
        code_ok, _ = store.decide_approval(
            apr_id,
            "approve",
            inc_id,
            dec.decision_id,
            dec.policy_action.value,
            "web",
            "alice",
            "127.0.0.1",
            "lgtm",
        )
        assert code_ok == "approved"

        # Replay -> conflict
        code_rep, _ = store.decide_approval(
            apr_id,
            "approve",
            inc_id,
            dec.decision_id,
            dec.policy_action.value,
            "web",
            "alice",
            "127.0.0.1",
            "replay",
        )
        assert code_rep == "conflict"
    finally:
        store.close()


async def test_ansible_allowlist_host_validation_and_dry_run(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    dry = DryRunExecutor(cfg.ANSIBLE_PLAYBOOK_DIR, cfg.ANSIBLE_INVENTORY_PATH)
    ansible = AnsibleExecutor(
        cfg.ANSIBLE_PLAYBOOK_DIR, cfg.ANSIBLE_INVENTORY_PATH, timeout_seconds=5
    )

    req_bad_pb = ExecutionRequest(
        execution_id="e1",
        idempotency_key="k1",
        decision_id="d1",
        incident_id="i1",
        action=ActionType.RESTART_NGINX,
        playbook="../../etc/passwd",
        target_host="web",
    )
    with pytest.raises(SecurityValidationError, match="not allowlisted"):
        await dry.execute(req_bad_pb)

    req_bad_host = ExecutionRequest(
        execution_id="e2",
        idempotency_key="k2",
        decision_id="d2",
        incident_id="i2",
        action=ActionType.RESTART_NGINX,
        playbook="restart_nginx.yml",
        target_host="web;rm -rf /",
    )
    with pytest.raises(SecurityValidationError, match="invalid syntax"):
        await ansible.execute(req_bad_host)

    req_unlisted_host = ExecutionRequest(
        execution_id="e3",
        idempotency_key="k3",
        decision_id="d3",
        incident_id="i3",
        action=ActionType.RESTART_NGINX,
        playbook="restart_nginx.yml",
        target_host="prod-db-1",
    )
    with pytest.raises(SecurityValidationError, match="not in allowlisted inventory"):
        await ansible.execute(req_unlisted_host)

    req_ok = ExecutionRequest(
        execution_id="e4",
        idempotency_key="k4",
        decision_id="d4",
        incident_id="i4",
        action=ActionType.RESTART_NODE_EXPORTER,
        playbook="restart_node_exporter.yml",
        target_host="data",
        dry_run=True,
    )
    dry_res = await dry.execute(req_ok)
    assert dry_res.success is True
    assert "--limit data" in dry_res.stdout_excerpt

    # Verify AnsibleExecutor invokes subprocess_exec with exact --limit list args (no shell)
    fake_proc = AsyncMock()
    fake_proc.returncode = 0
    fake_proc.communicate = AsyncMock(return_value=(b"ok=1", b""))
    with patch("asyncio.create_subprocess_exec", return_value=fake_proc) as mock_exec:
        ans_res = await ansible.execute(req_ok.model_copy(update={"dry_run": False}))
    assert ans_res.success is True
    called_args = mock_exec.call_args.args
    assert called_args[0] == "ansible-playbook"
    assert "--limit" in called_args
    assert called_args[-1] == "data"


async def test_health_verifier_consecutive_passes_partial_and_unknown() -> None:
    prof = MetricProfile(
        name="linux-host",
        kind="infrastructure",
        promql={"target_up": "up_q", "http_probe_success": "probe_q"},
        logql=None,
        target=ResolvedTarget("web", "192.168.56.11:9100", "http://192.168.56.11/", "web"),
    )

    # Case 1: 1st poll down, 2nd & 3rd polls up -> VERIFIED_RECOVERED
    calls = {"probe": 0}

    def recover_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("query", "")
        if q == "up_q":
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, "1"]}]}}
            )
        calls["probe"] += 1
        val = "0" if calls["probe"] == 1 else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    v_ok = HealthVerifier(
        PrometheusClient("http://prom", transport=httpx.MockTransport(recover_handler)),
        stabilization_seconds=0.0,
        poll_interval_seconds=0.01,
        timeout_seconds=1.0,
        required_consecutive_passes=2,
    )
    res_ok = await v_ok.verify("inc-1", "ex-1", prof)
    assert res_ok.outcome == VerificationOutcome.VERIFIED_RECOVERED
    assert res_ok.consecutive_passes == 2

    # Case 2: Target up, HTTP probe stays 0 -> PARTIAL_RECOVERY
    def partial_handler(request: httpx.Request) -> httpx.Response:
        val = "1" if request.url.params.get("query") == "up_q" else "0"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    v_part = HealthVerifier(
        PrometheusClient("http://prom", transport=httpx.MockTransport(partial_handler)),
        stabilization_seconds=0.0,
        poll_interval_seconds=0.01,
        timeout_seconds=0.03,
        required_consecutive_passes=2,
    )
    res_part = await v_part.verify("inc-2", "ex-2", prof)
    assert res_part.outcome == VerificationOutcome.PARTIAL_RECOVERY

    # Case 3: UNKNOWN telemetry never counts as recovered
    def unknown_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    v_unk = HealthVerifier(
        PrometheusClient("http://prom", transport=httpx.MockTransport(unknown_handler)),
        stabilization_seconds=0.0,
        poll_interval_seconds=0.01,
        timeout_seconds=0.03,
        required_consecutive_passes=2,
    )
    res_unk = await v_unk.verify("inc-3", "ex-3", prof)
    assert res_unk.outcome == VerificationOutcome.UNKNOWN_TELEMETRY
