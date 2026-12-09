# OpsWeft Troubleshooting Guide

*(See also [docs/operations/runbook.md](../operations/runbook.md) for backup, approval, and recovery procedures.)*

## Common Issues & Diagnostics

### 1. Docker Compose refuses to start `grafana`
- **Symptom:** Error mentioning `GF_SECURITY_ADMIN_PASSWORD` is unset or empty.
- **Cause:** `infra/docker-compose.yml` intentionally forbids insecure hardcoded Grafana defaults.
- **Fix:** Add `GF_SECURITY_ADMIN_PASSWORD=<strong-local-password>` to `.env` and invoke Compose with `--env-file .env`.

### 2. Alertmanager fails webhook delivery with HTTP `401` or `403`
- **Cause:** Mismatch between `.secrets/webhook_token` mounted into `alertmanager` and `WEBHOOK_AUTH_TOKEN` loaded by `incident-platform`. Ensure you are NOT sending an operator token from `OPERATOR_TOKENS_JSON` on `/api/v1/alerts/webhook` (which enforces scope isolation -> `403`).
- **Fix:** Verify `.secrets/webhook_token` contains the exact bearer token in `.env` (`WEBHOOK_AUTH_TOKEN`) with no trailing newline mismatch.

### 3. PolicyEngine refuses restart with "telemetry unknown / unavailable"
- **Symptom:** Incident routes to `ESCALATED` (`ESCALATE_HUMAN` / `BLOCK_UNKNOWN_TELEMETRY_*`) when Prometheus shows empty metrics.
- **Cause:** Fail-closed design refuses guessing health from empty Prometheus series (`EMPTY` / `UNAVAILABLE`).
- **Fix:** Check `http://localhost:9090/targets` in Prometheus to verify `paymentservice`, `incident-platform`, and `blackbox-http` targets are `UP`.

### 4. Ollama timeout or offline behavior (`LLM_UNAVAILABLE`)
- **Symptom:** Incident diagnosis shows `status: "LLM_UNAVAILABLE"`, yet deterministic policy and remediation continue normally.
- **Cause:** Either Ollama is unreachable (for example, WSL2 `Ubuntu-22.04` auto-stopped when idle so `127.0.0.1:11434` stopped listening) or CPU-only `mistral:7b` exceeded `OLLAMA_TIMEOUT_SECONDS` (default `60.0s`, whereas CPU inference typically takes `150–240s`).
- **Fix:** Ensure WSL2 Ollama stays awake (`wsl -d Ubuntu-22.04 -- bash -lc "systemctl is-active --quiet ollama && exec sleep infinity"`) or enable `--profile local-llm`, and set `OLLAMA_TIMEOUT_SECONDS=300.0` in `.env` when running CPU-only `mistral:7b`. Deterministic remediation decisions continue unaffected when Ollama is unavailable.

### 5. Grafana dashboard shows "Datasource not found"
- **Fix:** Ensure `infra/grafana/provisioning/datasources/datasources.yaml` defines `uid: Prometheus` and `uid: Loki`, then restart Grafana cleanly or reload provisioning.
