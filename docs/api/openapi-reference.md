# OpsWeft HTTP API Reference

FastAPI serves live OpenAPI documentation at `/docs`, `/redoc`, and `/openapi.json` when running locally.

## Endpoints

| Method & Path | Auth Scope | Success Status | Description |
|---|---|---|---|
| `GET /` | Public | `200 OK` | Returns OpsWeft service identity descriptor (`product`, `tagline`, `version`, links to `/console`, `/docs`, `/readyz`, `/metrics`). |
| `GET /console` | Public shell (API calls require Operator Bearer token) | `200 OK` | Serves minimal static CSP-restricted Operator Console HTML; zero incident/secret data is embedded server-side. |
| `GET /console/assets/{name}` | Public static | `200 OK` / `404` | Serves allowlisted console assets (`console.css`, `console.js`, `icon.svg`). |
| `GET /healthz` | Public | `200 OK` | Lightweight container/pod liveness probe (`{"status": "ok"}`). |
| `GET /readyz` | Public | `200 OK` / `503` | Verifies SQLite WAL connectivity, feature flags (`dry_run`, `slack_live`, `dqn_mode`), `circuit_breaker_open`, and queue depths. |
| `GET /metrics` | Public | `200 OK` | Refreshes store-backed gauges and serves Prometheus text exposition (`incident_webhooks_received_total`, `incident_webhook_ack_latency_seconds`, `incident_opened_total`, `incident_active_count`, `incident_investigations_total`, `incident_llm_duration_seconds`, `incident_remediation_decisions_total`, `incident_remediation_executions_total`, `incident_verification_outcomes_total`, `incident_job_queue_depth`, `incident_circuit_breaker_open`). |
| `POST /api/v1/alerts/webhook` | `WEBHOOK_AUTH_TOKEN` | `202` / `200` | Ingests Alertmanager batches (`status`, `alerts[]`), deduplicates, cancels resolved approvals, commits durable jobs, and returns summary lists (`accepted`, `deduplicated`, `resolved`, `ignored`). Rate-limited (`429`) and size-capped (`413`). |
| `GET /api/v1/system/overview` | `OPERATOR_TOKENS_JSON` | `200 OK` | Returns consolidated control-plane health (`sqlite_ok`, `audit_chain_valid`, `circuit_breaker`), runtime safety flags, incident status counts, pending approval count, and worker queue counts. |
| `GET /api/v1/incidents` | `OPERATOR_TOKENS_JSON` | `200 OK` | Lists incidents with optional `status`, `limit` (`1..200`), and `offset` pagination. |
| `GET /api/v1/incidents/{incident_id}` | `OPERATOR_TOKENS_JSON` | `200 OK` / `404` | Returns full incident timeline: `incident`, `alert_events`, `telemetry_snapshots`, `diagnoses`, `decisions`, `approvals`, `executions`, `verifications`, and hash-chained `audit_events`. |
| `GET /api/v1/approvals` | `OPERATOR_TOKENS_JSON` | `200 OK` | Lists approval requests filtered by optional `status` (`PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `EXPIRED`, `CANCELLED`), enriched with incident severity/service and decision reason/playbook. |
| `POST /api/v1/approvals/{approval_id}/decision` | `OPERATOR_TOKENS_JSON` | `200 OK` | Submits single-use bound operator decision (`approve` / `reject`). Requires matching `incident_id`, `decision_id`, `requested_action`, and `target_host` (`422` mismatch, `409` replay, `410` expired, `404` missing). |
| `POST /api/v1/system/circuit-breaker/reset` | `OPERATOR_TOKENS_JSON` | `200 OK` | Resets open global circuit breaker and records principal audit event. |
| `POST /api/v1/test/simulate` | `OPERATOR_TOKENS_JSON` | `202` / `404` | Injects test alert payload when `ENABLE_TEST_ENDPOINT=true`; returns `404` otherwise. |

## Example: Operator Approval Decision Request

```json
{
  "decision": "approve",
  "incident_id": "inc-68b96ab7be11",
  "decision_id": "dec-1a2b3c4d5e6f",
  "requested_action": "RESTART_NGINX",
  "target_host": "web",
  "comment": "Verified probe failure against mock-web-target; approving restart."
}
```
