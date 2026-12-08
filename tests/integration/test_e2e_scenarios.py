"""End-to-end integration tests validating all 10 mandated incident scenarios."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from incident_platform.collectors.loki import LokiClient
from incident_platform.collectors.profiles import ProfileRegistry
from incident_platform.collectors.prometheus import PrometheusClient
from incident_platform.config import Settings
from incident_platform.diagnosis.llm import MockInvestigator, OllamaInvestigator
from incident_platform.main import create_app
from incident_platform.remediation.executor import RemediationExecutor
from incident_platform.reporting.slack import SlackNotifier
from incident_platform.schemas import ExecutionRequest, ExecutionResult
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator


class FakeAnsibleExecutor(RemediationExecutor):
    """Test-only executor capturing invocations without running real SSH."""

    def __init__(self, should_succeed: bool = True, return_code: int = 0) -> None:
        self.should_succeed = should_succeed
        self.return_code = return_code
        self.calls: list[ExecutionRequest] = []

    async def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls.append(request)
        return ExecutionResult(
            execution_id=request.execution_id,
            adapter="ansible",
            playbook=request.playbook,
            target_host=request.target_host,
            dry_run=False,
            success=self.should_succeed,
            return_code=self.return_code,
            status="SUCCEEDED" if self.should_succeed else "FAILED",
            duration_seconds=0.01,
            stdout_excerpt="ok=1" if self.should_succeed else "",
            stderr_excerpt="" if self.should_succeed else "unreachable",
        )


def _setup_app(
    tmp_path: Path,
    prom_handler: Callable[[httpx.Request], httpx.Response],
    loki_handler: Callable[[httpx.Request], httpx.Response] | None = None,
    ollama_handler: Callable[[httpx.Request], httpx.Response] | None = None,
    executor: RemediationExecutor | None = None,
    dry_run: bool = False,
    auto_remediate: bool = True,
) -> tuple[object, IncidentOrchestrator, dict[str, str], dict[str, str]]:
    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n\n[data]\ndata\n", encoding="utf-8")
    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "e2e.db",
        WEBHOOK_AUTH_TOKEN="wh-tok",
        OPERATOR_TOKENS_JSON='{"op-tok":"sre-lead"}',
        ANSIBLE_INVENTORY_PATH=inv,
        ANSIBLE_PLAYBOOK_DIR=Path("src/incident_platform/remediation/playbooks"),
        DRY_RUN=dry_run,
        AUTO_REMEDIATE=auto_remediate,
        WORKER_POLL_INTERVAL_SECONDS=0.02,
        VERIFICATION_STABILIZATION_SECONDS=0,
        VERIFICATION_POLL_INTERVAL_SECONDS=0,
        VERIFICATION_TIMEOUT_SECONDS=1,
        VERIFICATION_REQUIRED_CONSECUTIVE_PASSES=2,
    )
    app = create_app(cfg)
    prom = PrometheusClient("http://prom.test", transport=httpx.MockTransport(prom_handler))
    loki = (
        LokiClient("http://loki.test", transport=httpx.MockTransport(loki_handler))
        if loki_handler
        else LokiClient(
            "http://loki.test",
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"data": {"result": []}})
            ),
        )
    )
    inv_prov = (
        OllamaInvestigator("http://ollama.test", transport=httpx.MockTransport(ollama_handler))
        if ollama_handler
        else MockInvestigator()
    )
    verifier = HealthVerifier(
        prom_client=prom,
        stabilization_seconds=0.0,
        poll_interval_seconds=0.01,
        timeout_seconds=0.05,
        required_consecutive_passes=2,
    )
    orch = IncidentOrchestrator(
        settings=cfg,
        store=app.state.store,  # type: ignore[attr-defined]
        profiles=ProfileRegistry.from_yaml(Path("config/metric_profiles.yaml")),
        prom_client=prom,
        loki_client=loki,
        investigator=inv_prov,
        executor=executor,
        verifier=verifier,
        notifier=SlackNotifier(enabled=False),
    )
    app.state.custom_processor = orch  # type: ignore[attr-defined]
    return app, orch, {"Authorization": "Bearer wh-tok"}, {"Authorization": "Bearer op-tok"}


def _wait_for_status(
    client: TestClient, inc_id: str, op_headers: dict[str, str], expected: set[str]
) -> dict[str, object]:
    deadline = time.time() + 3.0
    last: dict[str, object] = {}
    while time.time() < deadline:
        resp = client.get(f"/api/v1/incidents/{inc_id}", headers=op_headers)
        assert resp.status_code == 200
        last = resp.json()
        if last["incident"]["status"] in expected:  # type: ignore[index]
            return last
        time.sleep(0.02)
    raise AssertionError(
        f"Incident {inc_id} stayed at {last.get('incident', {}).get('status')}; expected {expected}"
    )  # type: ignore[union-attr]


def test_scenario_1_application_error_spike_grounded(tmp_path: Path) -> None:
    def prom_ok(req: httpx.Request) -> httpx.Response:
        if "query_range" in req.url.path:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "result": [{"values": [[1, "0.0"], [2, "0.0"], [3, "0.0"], [4, "0.75"]]}]
                    },
                },
            )
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [4, "1.0"]}]}}
        )

    def loki_ok(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {
                            "stream": {"service": "paymentservice"},
                            "values": [["1700000000000000000", "ERROR upstream payment timeout"]],
                        }
                    ]
                }
            },
        )

    app, _, wh, op = _setup_app(tmp_path, prom_ok, loki_ok)
    with TestClient(app) as client:  # type: ignore[arg-type]
        r = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={
                "status": "firing",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "PaymentServiceHighErrorRate",
                            "service": "paymentservice",
                            "instance": "pod-1",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        assert r.status_code == 202
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"ESCALATED"})
        assert detail["telemetry_snapshots"][0]["peak_error_rate"] == 0.75
        assert detail["diagnoses"][0]["evidence_grounded"] == 1
        assert detail["decisions"][0]["policy_action"] == "ESCALATE_HUMAN"


def test_scenario_2_and_8_nginx_outage_auto_remediate_and_verified_recovery(tmp_path: Path) -> None:
    exec_calls = 0

    def prom_dynamic(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        if "up{" in q:
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, "1"]}]}}
            )
        if "probe_success" in q:
            val = "1" if exec_calls > 0 else "0"
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
            )
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, "20"]}]}}
        )

    class CountingExec(FakeAnsibleExecutor):
        async def execute(self, request: ExecutionRequest) -> ExecutionResult:
            nonlocal exec_calls
            exec_calls += 1
            return await super().execute(request)

    fake_exec = CountingExec(should_succeed=True, return_code=0)
    app, _, wh, op = _setup_app(tmp_path, prom_dynamic, executor=fake_exec)
    with TestClient(app) as client:  # type: ignore[arg-type]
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
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"RECOVERED"})
        assert detail["executions"][0]["playbook"] == "restart_nginx.yml"
        assert detail["executions"][0]["target_host"] == "web"
        assert detail["verifications"][0]["outcome"] == "VERIFIED_RECOVERED"


def test_scenario_3_data_node_exporter_down_isolated(tmp_path: Path) -> None:
    calls = 0

    def prom_data(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        if "up{" in q:
            val = "1" if calls > 0 else "0"
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
            )
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, "15"]}]}}
        )

    class DataExec(FakeAnsibleExecutor):
        async def execute(self, request: ExecutionRequest) -> ExecutionResult:
            nonlocal calls
            calls += 1
            return await super().execute(request)

    fake_exec = DataExec()
    app, _, wh, op = _setup_app(tmp_path, prom_data, executor=fake_exec)
    with TestClient(app) as client:  # type: ignore[arg-type]
        r = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={
                "status": "firing",
                "alerts": [
                    {
                        "labels": {
                            "alertname": "DataNodeExporterDown",
                            "service": "linux-host",
                            "instance": "192.168.56.12:9100",
                            "severity": "critical",
                        }
                    }
                ],
            },
        )
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"RECOVERED"})
        assert detail["executions"][0]["playbook"] == "restart_node_exporter.yml"
        assert detail["executions"][0]["target_host"] == "data"


def test_scenario_4_prometheus_unavailable_blocks_restart(tmp_path: Path) -> None:
    def prom_down(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("prometheus unreachable")

    fake_exec = FakeAnsibleExecutor()
    app, _, wh, op = _setup_app(tmp_path, prom_down, executor=fake_exec)
    with TestClient(app) as client:  # type: ignore[arg-type]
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
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"ESCALATED"})
        assert len(fake_exec.calls) == 0
        assert detail["decisions"][0]["reason"].startswith("BLOCK_UNKNOWN_TELEMETRY")


def test_scenario_5_llm_unavailable_does_not_block_pipeline(tmp_path: Path) -> None:
    def prom_ok(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        if "probe_success" in q:
            return httpx.Response(
                200, json={"status": "success", "data": {"result": [{"value": [1, "0"]}]}}
            )
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, "1"]}]}}
        )

    def ollama_fail(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("ollama timeout")

    app, _, wh, op = _setup_app(tmp_path, prom_ok, ollama_handler=ollama_fail, dry_run=True)
    with TestClient(app) as client:  # type: ignore[arg-type]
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
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"DRY_RUN_LOGGED"})
        assert detail["diagnoses"][0]["provider_status"] == "LLM_UNAVAILABLE"
        assert detail["diagnoses"][0]["confidence"] == "low"
        assert detail["executions"][0]["dry_run"] == 1


def test_scenario_6_ansible_execution_failure_escalates(tmp_path: Path) -> None:
    def prom_bad_probe(req: httpx.Request) -> httpx.Response:
        val = "0" if "probe_success" in req.url.params.get("query", "") else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    fake_exec = FakeAnsibleExecutor(should_succeed=False, return_code=2)
    app, _, wh, op = _setup_app(tmp_path, prom_bad_probe, executor=fake_exec)
    with TestClient(app) as client:  # type: ignore[arg-type]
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
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"ESCALATED"})
        assert detail["executions"][0]["status"] == "FAILED"
        assert detail["verifications"] == []


def test_scenario_7_ansible_zero_but_verification_fails(tmp_path: Path) -> None:
    def prom_stuck_bad(req: httpx.Request) -> httpx.Response:
        val = "0" if "probe_success" in req.url.params.get("query", "") else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    fake_exec = FakeAnsibleExecutor(should_succeed=True, return_code=0)
    app, _, wh, op = _setup_app(tmp_path, prom_stuck_bad, executor=fake_exec)
    with TestClient(app) as client:  # type: ignore[arg-type]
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
        inc_id = r.json()["accepted"][0]["incident_id"]
        detail = _wait_for_status(client, inc_id, op, {"ESCALATED"})
        assert detail["executions"][0]["return_code"] == 0
        assert detail["verifications"][0]["outcome"] == "PARTIAL_RECOVERY"


def test_scenario_9_and_10_duplicate_and_resolved_cancels_pending_approval(tmp_path: Path) -> None:
    def prom_bad_probe(req: httpx.Request) -> httpx.Response:
        val = "0" if "probe_success" in req.url.params.get("query", "") else "1"
        return httpx.Response(
            200, json={"status": "success", "data": {"result": [{"value": [1, val]}]}}
        )

    fake_exec = FakeAnsibleExecutor()
    app, _, wh, op = _setup_app(
        tmp_path, prom_bad_probe, executor=fake_exec, dry_run=False, auto_remediate=False
    )
    alert_payload = {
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
    }
    with TestClient(app) as client:  # type: ignore[arg-type]
        r1 = client.post("/api/v1/alerts/webhook", headers=wh, json=alert_payload)
        inc_id = r1.json()["accepted"][0]["incident_id"]
        _wait_for_status(client, inc_id, op, {"AWAITING_APPROVAL"})

        # Scenario 9: Duplicate delivery suppressed
        r2 = client.post("/api/v1/alerts/webhook", headers=wh, json=alert_payload)
        assert r2.status_code == 202
        assert len(r2.json()["deduplicated"]) == 1

        # Scenario 10: Resolved alert cancels pending approval cleanly
        r_res = client.post(
            "/api/v1/alerts/webhook",
            headers=wh,
            json={"status": "resolved", "alerts": alert_payload["alerts"]},
        )
        assert r_res.status_code == 202
        assert len(r_res.json()["resolved"][0]["cancelled_approvals"]) == 1
        detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op).json()
        assert detail["incident"]["status"] == "RESOLVED"
        assert detail["approvals"][0]["status"] == "CANCELLED"
        assert len(fake_exec.calls) == 0
