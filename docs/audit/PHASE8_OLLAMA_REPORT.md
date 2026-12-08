# Phase 8 — Integration A: Live Ollama + Mistral 7B via Docker Compose

**Assessment Date:** 2026-12-08
**Classification:** **VERIFIED LIVE**
**Target Repository:** `C:\devops-flagship-audit\incident-platform`

---

## 1. Root Cause Investigation (Phase 7 Failure vs Phase 8 Fix)

Inspecting WSL2 networking, Windows loopback forwarding, and container DNS/routing established the exact root cause of Phase 7's `ConnectError` (`0.018s`) and timeout behavior:

1. **WSL2 Distro Auto-Stop & Loopback Relay Lifecycle:**
   - Inside WSL2 `Ubuntu-22.04`, `ollama.service` (`0.24.0`) runs as `User=ollama` and binds strictly to `127.0.0.1:11434` (`mistral:7b`, `4.37 GB`, `sha256-6577803aa9a0`).
   - Windows WSL2 `localhostForwarding` relays `127.0.0.1:11434` on the Windows host into `Ubuntu-22.04:11434`, and Docker Desktop's `host.docker.internal` resolves inside containers to `192.168.65.254` (Docker Desktop's host loopback proxy).
   - However, WSL2 automatically stops `Ubuntu-22.04` (`State: Stopped`) when no active foreground WSL client handle is held open. During Phase 7, `Ubuntu-22.04` was stopped while Compose ran, so `127.0.0.1:11434` was closed on Windows and Docker containers received immediate `ConnectError` (`0.018s`).
2. **Worker Lease vs CPU Inference Duration:**
   - CPU-only `mistral:7b` (`~4.9 GB` RSS across `18` vCPUs) requires `~152–244s` per investigation.
   - Default `OLLAMA_TIMEOUT_SECONDS=60.0` was shorter than CPU inference latency, and `WORKER_LEASE_SECONDS=180` had no active-job lease heartbeat, risking false lease expiration at `180s` during long CPU inferences.

---

## 2. Implemented Changes

- **Zero-Exposure, Zero-Redownload WSL2 Integration:**
  - Kept WSL2 `ollama.service` bound exclusively to `127.0.0.1:11434` (zero Windows Firewall edits, zero public exposure, zero duplicate model download).
  - Updated `infra/docker-compose.yml` to pass `OLLAMA_TIMEOUT_SECONDS: ${OLLAMA_TIMEOUT_SECONDS:-300.0}` and bound the optional `local-llm` profile container strictly to `127.0.0.1:11434:11434`.
  - Updated `.env.example`, `docs/guides/quickstart-compose.md`, and `docs/guides/troubleshooting.md` with WSL2 keepalive and timeout guidance.
- **Durable Pipeline & Timeout Hardening (`src/incident_platform/`):**
  - `storage/sqlite.py` & `workers/runner.py`: Added `SQLiteStore.renew_job_lease()` and `DurableWorkerPool._renew_lease_loop()` heartbeat renewal while a worker actively processes a job (preserving immediate `Startup recovery` on process kill/restart).
  - `diagnosis/llm.py`: Added granular `httpx.Timeout` (fast `<=10s` connect timeout, full configurable `read` timeout), `"format": "json"` for Ollama `/api/generate`, stray `{` recovery in `_extract_first_json_object()`, and explicit timeout vs unavailability wording while keeping `LLM_UNAVAILABLE` deterministic fallback.
  - `config.py` & `observability/metrics.py`: Validated `OLLAMA_TIMEOUT_SECONDS` (`0 < x <= 1800`) and `WORKER_LEASE_SECONDS` (`15 <= x <= 3600`), and extended `LLM_DURATION_SECONDS` histogram buckets to `600.0s`.
- **Unit Tests Added:**
  - `tests/unit/test_collectors_and_ai.py`: `test_llm_invalid_output_timeout_and_stray_brace_json_recovery` (`PARSE_FALLBACK`, stray brace JSON extraction, `ReadTimeout`).
  - `tests/unit/test_sqlite_queue.py`: `test_job_lease_renewal_only_extends_matching_active_worker`.

---

## 3. Live Verification Evidence (Docker Compose + Real Telemetry + WSL2 Mistral 7B)

| Test | Observed Execution & Result | Classification |
|---|---|---|
| Live container reachability (`incident-platform` -> `host.docker.internal:11434/api/tags`) | Returned `HTTP 200` listing existing `mistral:7b` (`4372824384` bytes) with WSL2 keepalive active | **VERIFIED LIVE** |
| Non-blocking webhook ACK during Mistral inference | `POST /api/v1/alerts/webhook` returned `202 Accepted` in `1.17 ms`; `/readyz` remained `200 OK` (`4.3–24.1 ms`) throughout inference | **VERIFIED LIVE** |
| Live E2E `PaymentServiceHighErrorRate` (`inc-dc81bc4df4b4`) | Alertmanager -> `incident-platform` -> Prometheus (`prom_status=OK`, `peak_error_rate=0.5112`) + Alloy/Loki (`loki_status=OK`, `error_log_count=50`) -> `mistral:7b` (`179.104s`, `provider_status=OK`, `confidence=high`, `evidence_grounded=1`, citing `0.511234` and `'Payment gateway timeout after 30s'`) | **VERIFIED LIVE** |
| Live E2E Active Outage through Decision (`inc-ea64a29f1970`) | Sustained `/crash` outage (`peak_error_rate=0.5786`, `50` Loki logs) -> `mistral:7b` (`152.382s`, `provider_status=OK`, `confidence=high`, `evidence_grounded=1`) -> Policy `ESCALATE_HUMAN` (`SUPPRESSED`, `RULE_APP_INVESTIGATION_ONLY`) -> `ESCALATED` (`COMPLETED: 22`) | **VERIFIED LIVE** |
| Mid-Investigation Container Restart (`inc-3a8a0a9a3ee8`) | `docker compose restart incident-platform` while `IN_PROGRESS=1`; startup logged `Startup recovery swept abandoned in-progress jobs` (`job-5dc237f68a85`), recorded `JOB_RECOVERED_FROM_EXPIRED_LEASE`, re-ran `mistral:7b` (`244.159s`, `provider_status=OK`, `confidence=high`, `evidence_grounded=1`) -> `ESCALATED` | **VERIFIED LIVE** |
| Live Compose Timeout (`OLLAMA_TIMEOUT_SECONDS=0.5`) | Signed webhook -> `provider_status=LLM_UNAVAILABLE`, `confidence=low`, `root_cause="AI investigation timed out after 0.5s (ReadTimeout)..."`, `unavailable_signals=["llm:ReadTimeout"]`, policy completed `RULE_APP_INVESTIGATION_ONLY` | **VERIFIED LIVE** |
| Live Compose Ollama Unavailable (`host.docker.internal:19999`) | Signed webhook -> `provider_status=LLM_UNAVAILABLE`, `confidence=low`, `unavailable_signals=["llm:ConnectError"]`, policy completed `RULE_APP_INVESTIGATION_ONLY` | **VERIFIED LIVE** |
| Invalid Model Output & Evidence Grounding Cap | Verified in `tests/unit/test_collectors_and_ai.py` (`PARSE_FALLBACK` on non-JSON, `confidence="low"` & `evidence_grounded=False` when telemetry empty) | **VERIFIED WITH MOCKS** |
