# Security Policy & Operational Guardrails

## 1. Credential Hygiene & Rotation Notice

- This repository contains **zero committed secrets** and excludes `.env`, `.secrets/`, private SSH keys, and SQLite state files via `.gitignore`.
- **Notice on Legacy Baseline Asset:** The legacy baseline repository `korrelate` (`6ae1750`) contains a screenshot (`screenshots/pipeline-execution.png`) exposing an old Slack Incoming Webhook URL. That URL is **strictly excluded** from this platform and must be revoked/rotated externally by the Slack workspace owner. Live Slack delivery defaults to `SLACK_ENABLED=false` (mocked/console-safe logging fallback) until an authorized replacement webhook is supplied via `.env` or secret mounts.

## 2. Authentication & Authorization Boundaries

- **`POST /api/v1/alerts/webhook`:** Requires `Authorization: Bearer <WEBHOOK_AUTH_TOKEN>` verified using constant-time comparison (`hmac.compare_digest`), scoped exclusively to `alerts:ingest`. Uses Alertmanager-native `http_config.authorization`.
- **`POST /api/v1/approvals/{approval_id}/decision` & Circuit-Breaker Reset:** Require a separate operator Bearer token (`OPERATOR_TOKENS_JSON`) mapped server-side to an authenticated `decided_by_principal` (`approvals:decide` scope). Client-supplied actor names are never trusted.
- **Rate Limiting & Payload Bounds:** Sliding-window per-client rate limiting (`60 req/min`) and payload size bounds protect ingestion endpoints.

## 3. Remediation & AI Safety Controls

1. **LLM Advisory Isolation:** Ollama/Mistral 7B only emits advisory `DiagnosisOutput` JSON wrapped around `<telemetry_data>` prompt delimiters and never executes shell commands or playbooks.
2. **`UNKNOWN` Telemetry Blocking:** Missing, empty, or unreachable Prometheus/Blackbox telemetry resolves to explicit `UNKNOWN` and blocks all automatic infrastructure mutations.
3. **Allowlisted Ansible Execution:** Only immutable in-code playbooks and explicit inventory host allowlists can execute via `asyncio.create_subprocess_exec` (`shell=False`), serialized by per-host locks and bound by `DRY_RUN=true` default, cooldowns, retry limits, and a global circuit breaker.
4. **Least Privilege:** Target VM automation uses a dedicated `remediator` account with restricted `sudoers` allowing only `systemctl restart/status` on `nginx` and `prometheus-node-exporter`.
5. **Safe Model Loading:** PyTorch shadow scoring requires a cleanly exported `weights_only=True` artifact verified against an externally provided `AIOPS_TRUSTED_MODEL_SHA256` digest. Never uses `weights_only=False`.

## 4. Reporting a Vulnerability

Please report security issues privately to the repository maintainer before public disclosure. Do not post credentials, webhook URLs, or private keys in issues or pull requests.
