"""HTTP integration tests for operator approval API, replay/binding defense, and admin routes."""

from __future__ import annotations

import time
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.diagnosis.llm import MockInvestigator
from incident_platform.main import create_app
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import ExecutionRequest, ExecutionResult
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator


class _RecordingExecutor:
    def __init__(self, on_execute_hook: list[bool]) -> None:
        self.calls: list[ExecutionRequest] = []
        self._healed_flag = on_execute_hook

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls.append(request)
        self._healed_flag.append(True)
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
            stdout_excerpt="ok=1 changed=1",
            stderr_excerpt="",
        )


def test_http_approval_end_to_end_replay_binding_and_metrics(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n\n[data]\ndata\n", encoding="utf-8")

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
        SQLITE_DB_PATH=tmp_path / "approval_e2e.db",
        WEBHOOK_AUTH_TOKEN="wh-tok",
        OPERATOR_TOKENS_JSON='{"op-tok":"alice"}',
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
    executor = _RecordingExecutor(healed)
    app.state.custom_processor = IncidentOrchestrator(
        settings=cfg,
        store=app.state.store,
        profiles=ProfileRegistry.from_yaml(cfg.METRIC_PROFILES_PATH),
        prom_client=PrometheusClient(
            "http://prom.test",
            transport=httpx.MockTransport(prom_handler),
        ),
        loki_client=LokiClient(base_url=""),
        investigator=MockInvestigator(),
        executor=executor,  # type: ignore[arg-type]
        verifier=HealthVerifier(
            PrometheusClient("http://prom.test", transport=httpx.MockTransport(prom_handler)),
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=5.0,
            required_consecutive_passes=2,
        ),
        notifier=SlackNotifier(enabled=False),
    )
    wh = {"Authorization": "Bearer wh-tok"}
    op = {"Authorization": "Bearer op-tok"}

    with TestClient(app) as client:
        # 422 malformed webhook rejected cleanly
        bad_resp = client.post("/api/v1/alerts/webhook", headers=wh, content="{not-json")
        assert bad_resp.status_code == 422

        # 404 test/simulate when ENABLE_TEST_ENDPOINT=false
        sim_off = client.post(
            "/api/v1/test/simulate",
            headers=op,
            json={"status": "firing", "alerts": []},
        )
        assert sim_off.status_code == 404

        t0 = time.perf_counter()
        res = client.post(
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
        assert res.status_code == 202
        assert (time.perf_counter() - t0) < 1.0
        inc_id = res.json()["accepted"][0]["incident_id"]

        # Wait for AWAITING_APPROVAL
        detail: dict[str, object] = {}
        deadline = time.time() + 5.0
        while time.time() < deadline:
            r_inc = client.get(f"/api/v1/incidents/{inc_id}", headers=op)
            assert r_inc.status_code == 200
            detail = r_inc.json()
            if detail["incident"]["status"] == "AWAITING_APPROVAL":  # type: ignore[index]
                break
            time.sleep(0.05)
        assert detail["incident"]["status"] == "AWAITING_APPROVAL"  # type: ignore[index]

        # Pagination list & 404 missing lookup
        listed = client.get(
            "/api/v1/incidents?status=AWAITING_APPROVAL&limit=10&offset=0", headers=op
        )
        assert listed.status_code == 200
        assert listed.json()["count"] == 1
        assert client.get("/api/v1/incidents/missing-id", headers=op).status_code == 404

        approval = detail["approvals"][0]  # type: ignore[index]
        approval_id = approval["approval_id"]
        bound_payload = {
            "decision": "approve",
            "incident_id": inc_id,
            "decision_id": approval["decision_id"],
            "requested_action": approval["requested_action"],
            "target_host": approval["target_host"],
            "comment": "Approved by on-call engineer",
        }

        # Wrong approval ID -> 404; mismatched binding -> 422
        assert (
            client.post(
                "/api/v1/approvals/no-such-id/decision", headers=op, json=bound_payload
            ).status_code
            == 404
        )
        mismatched = dict(bound_payload, target_host="data")
        assert (
            client.post(
                f"/api/v1/approvals/{approval_id}/decision", headers=op, json=mismatched
            ).status_code
            == 422
        )

        # Valid approval -> 200 and full execution + verification to RECOVERED
        ok_resp = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            headers=op,
            json=bound_payload,
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["status"] == "APPROVED"
        assert "job_id" in ok_resp.json()

        # Replay of decided approval -> 409 Conflict
        replay_resp = client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            headers=op,
            json=bound_payload,
        )
        assert replay_resp.status_code == 409

        deadline = time.time() + 5.0
        while time.time() < deadline:
            final_detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
            if final_detail["incident"]["status"] == "RECOVERED":
                break
            time.sleep(0.05)

        assert final_detail["incident"]["status"] == "RECOVERED"
        assert final_detail["approvals"][0]["decided_by_principal"] == "alice"
        assert len(executor.calls) == 1
        assert executor.calls[0].playbook == "restart_nginx.yml"
        assert final_detail["verifications"][0]["outcome"] == "VERIFIED_RECOVERED"
        assert final_detail["verifications"][0]["consecutive_passes"] == 2
        assert app.state.store.verify_audit_chain() is True

        # Circuit breaker reset endpoint
        reset_resp = client.post("/api/v1/system/circuit-breaker/reset", headers=op)
        assert reset_resp.status_code == 200
        assert reset_resp.json()["circuit_breaker"]["open"] is False

        # Prometheus exposition metrics populated
        prom_text = client.get("/metrics").text
        assert "incident_remediation_executions_total" in prom_text
        assert "incident_verification_outcomes_total" in prom_text

        # Tampering audit_events breaks cryptographic hash chain check
        with app.state.store.write_transaction() as conn:
            conn.execute("UPDATE audit_events SET actor = 'tampered' WHERE id = 1")
        assert app.state.store.verify_audit_chain() is False


def test_test_simulate_endpoint_when_enabled(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "sim.db",
        WEBHOOK_AUTH_TOKEN="wh-tok",
        OPERATOR_TOKENS_JSON='{"op-tok":"alice"}',
        ENABLE_TEST_ENDPOINT=True,
        LLM_PROVIDER="mock",
    )
    app = create_app(cfg)
    op = {"Authorization": "Bearer op-tok"}
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/test/simulate",
            headers=op,
            json={
                "status": "firing",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "PaymentServiceHighErrorRate",
                            "service": "paymentservice",
                            "instance": "paymentservice:8000",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        assert r.status_code == 202
        body = r.json()
        assert body["triggered_by"] == "alice"
        assert len(body["accepted"]) == 1
