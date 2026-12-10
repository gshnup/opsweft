"""Integration tests for OpsWeft operator console, approval listing, and store-backed gauges."""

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
from incident_platform.verification.verifier import HealthVerifier
from incident_platform.workers.orchestrator import IncidentOrchestrator


def test_operator_console_approvals_overview_and_metrics_sync(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.ini"
    inv.write_text("[web]\nweb\n", encoding="utf-8")

    def prom_handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        val = "0" if "probe_success" in q else "1"
        return httpx.Response(
            200,
            json={"status": "success", "data": {"result": [{"value": [1700000000, val]}]}},
        )

    cfg = Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "console.db",
        WEBHOOK_AUTH_TOKEN="wh-console-tok",
        OPERATOR_TOKENS_JSON='{"op-console-tok":"alice"}',
        LLM_PROVIDER="mock",
        DRY_RUN=False,
        AUTO_REMEDIATE=False,
        WORKER_POLL_INTERVAL_SECONDS=0.05,
        ANSIBLE_INVENTORY_PATH=inv,
    )
    app = create_app(cfg)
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
        verifier=HealthVerifier(
            PrometheusClient("http://prom.test", transport=httpx.MockTransport(prom_handler)),
            stabilization_seconds=0.0,
            poll_interval_seconds=0.0,
            timeout_seconds=1.0,
            required_consecutive_passes=1,
        ),
        notifier=SlackNotifier(enabled=False),
    )

    wh = {"Authorization": "Bearer wh-console-tok"}
    op = {"Authorization": "Bearer op-console-tok"}

    with TestClient(app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert root.json()["product"] == "OpsWeft"
        assert root.json()["console_url"] == "/console"

        html = client.get("/console")
        assert html.status_code == 200
        assert "OpsWeft Operator Console" in html.text
        assert "Content-Security-Policy" in html.headers
        assert "script-src 'self'" in html.headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in html.headers["Content-Security-Policy"]
        assert html.headers.get("Referrer-Policy") == "no-referrer"

        for asset_name, mime_prefix in (
            ("console.css", "text/css"),
            ("console.js", "application/javascript"),
            ("icon.svg", "image/svg+xml"),
        ):
            r_asset = client.get(f"/console/assets/{asset_name}")
            assert r_asset.status_code == 200
            assert r_asset.headers["content-type"].startswith(mime_prefix)
            if asset_name == "console.js":
                assert "provider_status" in r_asset.text
                assert "metrics_json" in r_asset.text
                assert "payload_json" not in r_asset.text

        assert client.get("/console/assets/../../etc/passwd").status_code == 404
        assert client.get("/console/assets/unknown.txt").status_code == 404

        # Unauthenticated access to new operator endpoints fails closed (401)
        assert client.get("/api/v1/approvals").status_code == 401
        assert client.get("/api/v1/system/overview").status_code == 401
        assert client.get("/api/v1/approvals", headers=wh).status_code == 403
        assert client.get("/api/v1/system/overview", headers=wh).status_code == 403

        # Ingest alert driving AWAITING_APPROVAL
        resp = client.post(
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
        assert resp.status_code == 202
        inc_id = resp.json()["accepted"][0]["incident_id"]

        deadline = time.time() + 4.0
        approvals: list[dict[str, object]] = []
        while time.time() < deadline:
            r_apr = client.get("/api/v1/approvals?status=PENDING_APPROVAL", headers=op)
            assert r_apr.status_code == 200
            approvals = r_apr.json()["items"]
            if approvals:
                break
            time.sleep(0.05)

        assert len(approvals) == 1
        assert approvals[0]["incident_id"] == inc_id
        assert approvals[0]["requested_action"] == "RESTART_NGINX"
        assert approvals[0]["target_host"] == "web"
        assert approvals[0]["is_expired"] is False

        ov = client.get("/api/v1/system/overview", headers=op)
        assert ov.status_code == 200
        ov_data = ov.json()
        assert ov_data["product"] == "OpsWeft"
        assert ov_data["health"]["sqlite_ok"] is True
        assert ov_data["health"]["audit_chain_valid"] is True
        assert ov_data["pending_approvals_count"] == 1
        assert ov_data["incident_counts"]["AWAITING_APPROVAL"] == 1

        metrics_text = client.get("/metrics").text
        assert 'incident_active_count{status="AWAITING_APPROVAL"} 1.0' in metrics_text
