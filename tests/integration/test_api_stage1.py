"""Integration tests for FastAPI Stage 1 API, auth scopes, rate limiting, and worker."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from incident_platform.config import Settings
from incident_platform.main import create_app
from incident_platform.workers.runner import DefaultNoopJobProcessor


def _make_settings(tmp_path: Path, rate_limit: int = 60) -> Settings:
    return Settings(
        _env_file=None,
        APP_ENV="test",
        SQLITE_DB_PATH=tmp_path / "api.db",
        WEBHOOK_AUTH_TOKEN="wh-secret-token",
        OPERATOR_TOKENS_JSON='{"op-secret-token":"alice"}',
        RATE_LIMIT_PER_MINUTE=rate_limit,
        WORKER_POLL_INTERVAL_SECONDS=0.05,
        LLM_PROVIDER="mock",
    )


def test_auth_scope_isolation_and_health_endpoints(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["sqlite_ok"] is True
        assert "incident_webhooks_received_total" in client.get("/metrics").text

        # Missing auth -> 401
        assert client.post("/api/v1/alerts/webhook", json={"alerts": []}).status_code == 401
        assert client.get("/api/v1/incidents").status_code == 401

        # Operator token rejected on webhook (403); webhook token rejected on incidents (403)
        assert (
            client.post(
                "/api/v1/alerts/webhook",
                json={"alerts": []},
                headers={"Authorization": "Bearer op-secret-token"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/v1/incidents",
                headers={"Authorization": "Bearer wh-secret-token"},
            ).status_code
            == 403
        )


def test_webhook_durable_202_worker_processing_and_resolution(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    app.state.custom_processor = DefaultNoopJobProcessor(app.state.store)
    wh_headers = {"Authorization": "Bearer wh-secret-token"}
    op_headers = {"Authorization": "Bearer op-secret-token"}

    with TestClient(app) as client:
        payload = {
            "status": "firing",
            "alerts": [
                {
                    "labels": {
                        "alertname": "PaymentServiceHighErrorRate",
                        "service": "paymentservice",
                        "instance": "paymentservice:8000",
                        "severity": "critical",
                    },
                    "annotations": {"summary": "500 rate > 20%"},
                }
            ],
        }
        t0 = time.perf_counter()
        resp = client.post("/api/v1/alerts/webhook", json=payload, headers=wh_headers)
        ack_seconds = time.perf_counter() - t0
        assert resp.status_code == 202
        body = resp.json()
        assert len(body["accepted"]) == 1
        inc_id = body["accepted"][0]["incident_id"]
        assert ack_seconds < 1.0

        # Wait briefly for async worker to advance Stage 1 job
        deadline = time.time() + 2.0
        status_now = ""
        while time.time() < deadline:
            detail = client.get(f"/api/v1/incidents/{inc_id}", headers=op_headers)
            assert detail.status_code == 200
            status_now = detail.json()["incident"]["status"]
            if status_now == "DECIDING":
                break
            time.sleep(0.05)
        assert status_now == "DECIDING"

        # Send resolved alert
        res = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "resolved",
                "alerts": payload["alerts"],
            },
            headers=wh_headers,
        )
        assert res.status_code == 202
        assert res.json()["resolved"][0]["incident_id"] == inc_id
        detail_after = client.get(f"/api/v1/incidents/{inc_id}", headers=op_headers).json()
        assert detail_after["incident"]["status"] == "RESOLVED"


def test_webhook_rate_limit_enforced(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, rate_limit=2))
    wh_headers = {"Authorization": "Bearer wh-secret-token"}
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/v1/alerts/webhook", json={"alerts": []}, headers=wh_headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/alerts/webhook", json={"alerts": []}, headers=wh_headers
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/alerts/webhook", json={"alerts": []}, headers=wh_headers
            ).status_code
            == 429
        )
