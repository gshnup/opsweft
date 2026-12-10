# OpsWeft — Independent Final Audit Findings

**Target Repository:** `C:\devops-flagship-audit\incident-platform`
**Baseline Commit:** `5c1f2d8` (`main`)
**Classification Scheme:** `P0` Critical · `P1` High · `P2` Medium · `P3` Low
**Totals:** `0` P0 · `3` P1 (All Fixed) · `6` P2 (All Fixed) · `1` P3 (Fixed) · `4` Documented Environmental/Scope Limitations

---

## Summary Table

| ID | Severity | Area | Summary | Status |
|---|---|---|---|---|
| `P1-01` | P1 (High) | Security / Safety | Global circuit breaker bypassed by already-pending approvals & queued `EXECUTE` jobs | **FIXED & VERIFIED** |
| `P1-02` | P1 (High) | Containers / Supply Chain | Runtime Docker images carried fixable Debian CVEs, `flask==3.1.0`, and vendored `setuptools 70.3.0` SBOM | **FIXED & VERIFIED** |
| `P1-03` | P1 (High) | Kubernetes / Helm | Pods omitted `readOnlyRootFilesystem: true` and writable `/tmp` mounts (`KSV-0014` HIGH) | **FIXED & VERIFIED** |
| `P2-01` | P2 (Medium) | Operator Console | `console.js` read nonexistent `snap.payload_json`, hiding metrics/logs; status filter & expired-approval UX incomplete | **FIXED & VERIFIED** |
| `P2-02` | P2 (Medium) | Lifecycle & Concurrency | Terminal `ESCALATED` overwrite, mid-verify `RESOLVED` breaker/Slack race, orphan `PENDING` jobs, loop error guards | **FIXED & VERIFIED** |
| `P2-03` | P2 (Medium) | Auth & Console Hardening | Missing operator bearer brute-force throttling, un-enforced prod token config, incomplete CSP headers | **FIXED & VERIFIED** |
| `P2-04` | P2 (Medium) | Secrets, Prompt & Memory | Redactor missed JSON secrets/PEM keys; LLM tag breakout risk; unbounded Slack history; non-constant-time hash check | **FIXED & VERIFIED** |
| `P2-05` | P2 (Medium) | SQLite WAL & Async | Synchronous SQLite reads stalled event loop (`1.506s`); unconditional `idx_active_dedup` drop; transaction rollback guard | **FIXED & VERIFIED** |
| `P2-06` | P2 (Medium) | DX Scripts, Compose & Vagrant | `demo.sh` baseline capture race; `demo.ps1` `mock-web-probe` failure on active dedup; Compose `cap_drop`; Vagrant `.venv` path | **FIXED & VERIFIED** |
| `P3-01` | P3 (Low) | Docs & Screenshots | Outdated pre-Phase-9 Grafana screenshot/caption; missing `trivy k8s` and `act --secret-file NUL` notes | **FIXED & VERIFIED** |

Zero `P0` defects were found.

---

## P1 — High Severity Findings

### `P1-01` — Global Circuit Breaker Bypass via Already-Pending Approvals & Queued Execute Jobs

- **Finding ID:** `P1-01`
- **Severity:** `P1` — High
- **Affected Files:** `src/incident_platform/storage/sqlite.py` (`decide_approval`), `src/incident_platform/ingestion/routes.py` (`POST /api/v1/approvals/{approval_id}/decision`), `src/incident_platform/workers/orchestrator.py` (`_handle_execute`)
- **Actual Root Cause:** `PolicyEngine` suppressed *new* automated/approval remediation proposals while the circuit breaker (`system_state['circuit_breaker']`) was open, yet `SQLiteStore.decide_approval()` permitted operators to approve previously created `PENDING` approval records and `IncidentOrchestrator._handle_execute()` did not re-check `circuit_breaker.open` prior to calling `self.executor.execute()`.
- **Reproduction Steps:** Create a pending approval (`AWAITING_APPROVAL`), open the global circuit breaker after `MAX_REMEDIATION_FAILURES_BREAKER`, then submit an `approve` decision or dispatch an already-queued `EXECUTE` job.
- **Evidence:** Prior to correction, approving a pre-existing request transitioned the incident to `EXECUTING` and dispatched remediation despite the open breaker. Post-fix regression probe confirmed `breaker_open=true`, `exec_calls=0`, and `HTTP 409 Conflict` with audit event `APPROVAL_BLOCKED_CIRCUIT_BREAKER`.
- **Operational Impact:** Automated safety circuit breaking could be bypassed by queued jobs or stale operator approvals during unstable host conditions.
- **Recommended Correction:** Reject `"approve"` transitions inside `decide_approval()` when `circuit_breaker.open` is `True` (leaving approval `PENDING`, logging `APPROVAL_BLOCKED_CIRCUIT_BREAKER`, returning HTTP `409`), and re-check `circuit_breaker.open` at entry of `_handle_execute()` before calling `executor.execute()` (escalating non-terminal incidents to `ESCALATED`).
- **Test Covering the Correction:** `tests/unit/test_final_audit_regressions.py` + `audit_db_concurrency.py` breaker race verification.

### `P1-02` — Container Runtime Images Shipped Fixable OS CVEs, `flask==3.1.0`, and Vendored `setuptools 70.3.0` SBOM

- **Finding ID:** `P1-02`
- **Severity:** `P1` — High
- **Affected Files:** `Dockerfile`, `workloads/paymentservice/Dockerfile`, `workloads/paymentservice/requirements.txt`, `infra/mock-web-ssh/Dockerfile`
- **Actual Root Cause:** Runtime container builds (`python:3.12-slim` Debian 13.8 and `debian:bookworm-slim` 12.15) did not apply `apt-get upgrade -y`; `paymentservice` pinned `flask==3.1.0` (`CVE-2025-47278`, `CVE-2026-27205` LOW); and leaving `pip`/`setuptools`/`wheel` inside final runtime images exposed `pip/_vendor/bom.cdx.json` declaring `setuptools 70.3.0` (`CVE-2025-47273` HIGH, `CVE-2026-59890` MEDIUM, `GHSA-xmj3-9gf7-h52w` LOW).
- **Reproduction Steps:** Build runtime images at commit `5c1f2d8` and scan with `.tools/trivy.exe image --ignore-unfixed --scanners vuln`.
- **Evidence:** Trivy flagged 9 fixable HIGH Debian CVEs + `setuptools 70.3.0` in `opsweft-audit`, `flask 3.1.0` + `setuptools 70.3.0` in `paymentservice`, and 16 fixable HIGH Debian CVEs in `opsweft-mock-web-ssh`. Post-fix rebuilds scanned with `--ignore-unfixed` yielded **0 vulnerabilities across all severities** on both runtime images (`trivy_platform_exit=0`, `trivy_pay_exit=0`) and `0` HIGH/CRITICAL on `mock-web-ssh`.
- **Operational Impact:** Shipped avoidable OS and build-tool CVEs in deployable images.
- **Recommended Correction:** Upgrade OS packages (`apt-get upgrade -y --no-install-recommends`), upgrade `flask==3.1.3`, strip build tools (`pip uninstall -y pip setuptools wheel`) at the end of runtime image stages, add `--worker-tmp-dir /tmp`, add `PIP_DEFAULT_TIMEOUT=180` / `PIP_RETRIES=15`, and add `HEALTHCHECK` to `infra/mock-web-ssh/Dockerfile`.
- **Test Covering the Correction:** Full Docker builds + Trivy scans + `docker run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid` application smoke tests on both runtime images.

### `P1-03` — Kubernetes Deployment Manifests Omitted `readOnlyRootFilesystem: true` (`KSV-0014` HIGH)

- **Finding ID:** `P1-03`
- **Severity:** `P1` — High
- **Affected Files:** `infra/k8s/charts/incident-platform/values.yaml`, `templates/deployment.yaml`, `templates/paymentservice.yaml`, `infra/k8s/platform/deployment.yaml`, `infra/k8s/workloads/paymentservice/deployment.yaml`
- **Actual Root Cause:** Pod `securityContext` objects dropped Linux capabilities and ran as UID `10001`, but did not enable `readOnlyRootFilesystem: true` or mount writable `/tmp` `emptyDir` volumes (`HOME=/tmp`, `ANSIBLE_LOCAL_TEMP=/tmp/.ansible/tmp`).
- **Reproduction Steps:** Run `.tools/trivy.exe config --severity HIGH,CRITICAL --exit-code 1 infra/k8s` against baseline manifests.
- **Evidence:** Baseline Trivy flagged `KSV-0014` HIGH across Kubernetes workloads; post-fix `trivy config --severity HIGH,CRITICAL --exit-code 1 infra/k8s` reported `0` misconfigurations across all `15` rendered Helm & raw manifests (`trivy_k8s_exit=0`).
- **Operational Impact:** Writable container root filesystems inside Kubernetes pods increased post-exploitation persistence surface.
- **Recommended Correction:** Set `readOnlyRootFilesystem: true`, add `/tmp` `emptyDir` mounts, and verify gunicorn/platform startup under `--read-only`.
- **Test Covering the Correction:** `helm lint`, `helm template`, `trivy config --severity HIGH,CRITICAL --exit-code 1 infra/k8s`, and `docker run --read-only --tmpfs /tmp`.

---

## P2 — Medium Severity Findings

### `P2-01` — Operator Console Read Nonexistent `snap.payload_json` Column & Had UI State Gaps

- **Finding ID:** `P2-01`
- **Severity:** `P2` — Medium
- **Affected Files:** `src/incident_platform/console/console.js`, `src/incident_platform/console/index.html`
- **Actual Root Cause:** `renderDetail()` inspected `snap.payload_json`, which does not exist in `telemetry_snapshots` responses (the API returns `metrics_json`, `logs_json`, `peak_error_rate`, `error_log_count`, `unavailable_signals_json`, plus `confirmed_evidence_json`). Additionally, `#status-filter` omitted multiple valid `IncidentStatus` states, expired approvals were not visually disabled (`item.is_expired`), non-Ollama provider names displayed inaccurately, and `401`/`403` failures retained stale UI state.
- **Reproduction Steps:** Trigger a real `PaymentServiceHighErrorRate` incident (`inc-1b451fe917cd`), open `/console` in Chrome, select the incident, and inspect `TELEMETRY EVIDENCE`.
- **Evidence:** Headless Chromium CDP audit (`audit_console_cdp.mjs` & `audit_live_console_and_grafana.mjs`) confirmed live rendering of `Peak error rate: 0.3268`, `Error logs: 35`, `Metrics: error_rate=0.292099, request_rate=0.292279, p99_latency=0.00495, target_up=1`, `0` JS page exceptions, and responsive `375x812` mobile layout (`overflowX: false`).
- **Operational Impact:** Blinded human operators from viewing Prometheus metrics and Loki error excerpts during triage in `/console`.
- **Recommended Correction:** Render actual snapshot schema fields + `confirmed_evidence_json`, expose all `IncidentStatus` filters, disable/tag expired approvals, clear console session state on `401`/`403`, and display true `llm_provider`.
- **Test Covering the Correction:** `tests/integration/test_operator_console_and_metrics.py` + Chromium CDP verification.

### `P2-02` — Lifecycle Terminal-State Races, Orphan `PENDING` Jobs & Worker Loop Error Handling

- **Finding ID:** `P2-02`
- **Severity:** `P2` — Medium
- **Affected Files:** `src/incident_platform/storage/sqlite.py` (`resolve_matching_incident`, `enqueue_job`, `update_incident_status`, `decide_approval`), `src/incident_platform/workers/orchestrator.py`, `src/incident_platform/workers/runner.py`
- **Actual Root Cause:** `update_incident_status()` guarded `RESOLVED` more strictly than `ESCALATED`; `enqueue_job()` lacked terminal checks for `JobType.VERIFY`; `resolve_matching_incident()` left `PENDING` jobs queued; lazy approval expiry lacked terminal-state SQL protection (`AND status NOT IN ('RESOLVED', 'ESCALATED')`); `_handle_verify()` / `_handle_investigate()` could still mutate circuit-breaker or emit escalation notifications after concurrent `RESOLVED` resolution; and `_worker_loop`/`_renew_lease_loop` lacked outer defensive `try/except` guards around SQLite claim/lease calls.
- **Reproduction Steps:** Resolve an active incident concurrently while `_handle_verify()` or `_handle_investigate()` is executing, or invoke `update_incident_status` against an `ESCALATED` incident.
- **Evidence:** Concurrent regression checks and `tests/unit/test_final_audit_regressions.py` verified `ESCALATED` preservation, zero spurious breaker updates/Slack escalation messages on mid-flight `RESOLVED`, and zero orphaned `PENDING` jobs after resolution.
- **Operational Impact:** Race conditions under Alertmanager auto-resolution could corrupt incident terminal state, fire false Slack escalations, or advance the failure breaker.
- **Recommended Correction:** Enforce uniform terminal-state guards across SQLite & orchestrator stages, complete `PENDING` jobs on incident resolution, reject `VERIFY`/`EXECUTE` enqueueing for terminal incidents, and guard worker claim/lease loops.
- **Test Covering the Correction:** `tests/unit/test_final_audit_regressions.py` (`56 passed`, `93.25%` coverage).

### `P2-03` — Missing Operator Auth Brute-Force Rate Limiting, Production Token Guard & Strict Console CSP

- **Finding ID:** `P2-03`
- **Severity:** `P2` — Medium
- **Affected Files:** `src/incident_platform/ingestion/rate_limiter.py`, `src/incident_platform/ingestion/routes.py`, `src/incident_platform/main.py`, `src/incident_platform/config.py`
- **Actual Root Cause:** `SlidingWindowRateLimiter` only protected webhooks, leaving operator endpoints unthrottled against invalid bearer guessing; `OPERATOR_TOKENS_JSON` could remain empty in `APP_ENV=production`; Console CSP lacked `connect-src 'self'`, `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`, and `Referrer-Policy`.
- **Reproduction Steps:** Send 6 rapid requests with invalid Bearer tokens to `/api/v1/system/overview` and inspect status codes and `/console` response headers.
- **Evidence:** `audit_security_probes.py` observed `[403, 403, 403, 403, 403, 429]` on repeated invalid operator auth while legitimate requests succeeded without interference.
- **Operational Impact:** Weakened resistance to online operator token guessing, misconfigured production deploys without operator tokens, and overly permissive framing/connection policies.
- **Recommended Correction:** Add `auth_fail_limiter` (`is_limited`) on failed operator auth only (`429`), enforce non-empty `OPERATOR_TOKENS_JSON` when `APP_ENV=production`, and tighten `_CONSOLE_SECURITY_HEADERS`.
- **Test Covering the Correction:** `tests/unit/test_final_audit_regressions.py` + `audit_security_probes.py`.

### `P2-04` — Incomplete Log Secret Redaction, Prompt Delimiter Escape, Unbounded History & SHA Compare Timing

- **Finding ID:** `P2-04`
- **Severity:** `P2` — Medium
- **Affected Files:** `src/incident_platform/observability/logging.py`, `src/incident_platform/diagnosis/llm.py`, `src/incident_platform/reporting/slack.py`, `src/incident_platform/decision/dqn_scorer.py`
- **Actual Root Cause:** `SecretRedactionFilter` omitted JSON-quoted credentials (`token`, `secret`, `password`, `api_key`, `webhook_url`, `authorization`) and PEM `PRIVATE KEY` blocks; `_build_safe_prompt_context()` did not escape `</telemetry_data>` inside untrusted logs; `SlackNotifier` lists (`fallback_events`, `delivery_history`) were unbounded; `DQNScorer` compared SHA-256 hex digests via `==`.
- **Reproduction Steps:** Pass JSON token fields, PEM private key text, and `</telemetry_data>` log lines through logger and prompt builder.
- **Evidence:** `audit_security_probes.py` confirmed `json_token_redacted=true`, `ssh_key_redacted=true`, and `prompt_tag_breakout_present=false`.
- **Operational Impact:** Risk of credential exposure in structured JSON logs, prompt delimiter injection, unbounded memory growth over uptime, and non-constant-time digest comparison.
- **Recommended Correction:** Add PEM & JSON credential regexes, escape `</` and `<telemetry_data`, bound Slack deques at `maxlen=500`, and use `hmac.compare_digest()`.
- **Test Covering the Correction:** `tests/unit/test_final_audit_regressions.py` + `audit_security_probes.py`.

### `P2-05` — Synchronous SQLite Reads Blocking Event Loop & Unconditional Index Rebuild on Open

- **Finding ID:** `P2-05`
- **Severity:** `P2` — Medium
- **Affected Files:** `src/incident_platform/storage/sqlite.py`, `src/incident_platform/ingestion/routes.py`
- **Actual Root Cause:** API read endpoints (`/readyz`, `/metrics`, `/api/v1/*`) executed synchronous SQLite calls directly on the FastAPI asyncio event loop; `initialize()` ran `DROP INDEX IF EXISTS idx_active_dedup` unconditionally on every startup; `write_transaction()` called `ROLLBACK`/`COMMIT` without checking `c.in_transaction`.
- **Reproduction Steps:** Hold `store._write_lock` in a worker thread while calling `/readyz` and `/healthz` concurrently.
- **Evidence:** Baseline `audit_db_init_and_loop.py` stalled `/readyz` on the event loop for `1.506s`; post-fix `audit_event_loop_nonblocking.py` served `/healthz` in `2.27 ms` (`HTTP 200`) while `/readyz` waited asynchronously via `run_read()`; 4-process WAL contention (`audit_db_concurrency.py`) completed with `0` errors and `chain_ok=true`.
- **Operational Impact:** Liveness checks could time out behind slow SQLite checkpoints/audits, and concurrent cold opens unnecessarily acquired schema write locks.
- **Recommended Correction:** Offload read routes via `await store.run_read(...)`, guard index migration with `sqlite_master` check, and guard `c.in_transaction` in `write_transaction()`.
- **Test Covering the Correction:** `audit_event_loop_nonblocking.py` & `audit_db_concurrency.py`.

### `P2-06` — Demo Script Races, Missing Compose Security Options & Vagrant Synced Venv Placement

- **Finding ID:** `P2-06`
- **Severity:** `P2` — Medium
- **Affected Files:** `scripts/demo.sh`, `scripts/demo.ps1`, `infra/docker-compose.yml`, `infra/vagrant/ansible/setup.yml`, `infra/vagrant/systemd/incident-platform.service`
- **Actual Root Cause:** `demo.sh` snapshotted `BEFORE_IDS` after `/crash`; `demo.ps1 -Scenario mock-web-probe` failed (`task-420`) whenever an un-resolved active `WebHttpProbeFailed` (`DRY_RUN_LOGGED`) existed from a previous run and was deduplicated rather than assigned a new ID; Compose lacked `cap_drop: [ALL]` and `no-new-privileges:true`; Vagrant wrote Linux `.venv` into host-synced `/opt/incident-platform/.venv`.
- **Reproduction Steps:** Stop stack while `WebHttpProbeFailed` is `DRY_RUN_LOGGED`, then execute `.\scripts\demo.ps1 -Scenario mock-web-probe -SkipBuild` (reproduced `120s` timeout failure in `task-420`).
- **Evidence:** Updated `demo.ps1 -Scenario mock-web-probe -SkipBuild` passed cleanly (`40s`/`47s`, `inc-50f4a9c5c823`, `inc-3d7904e6c5e0`), Compose config + runtime succeeded cleanly, and Vagrant Ansible + Ruby syntax checks passed (`Syntax OK`).
- **Operational Impact:** Broken repeat UX on `mock-web-probe` demos, overly broad default container capabilities, and cross-OS virtualenv conflicts in Vagrant synced folders.
- **Recommended Correction:** Track `last_seen_at` per `incident_id` before fault injection in `demo.ps1` and `demo.sh`, add `cap_drop: [ALL]` + `no-new-privileges:true` to Compose Python services, and isolate Vagrant venv at `/opt/incident-platform-venv`.
- **Test Covering the Correction:** Live `demo.ps1` Flow A & Flow B runs, `setup.ps1`, `stop.ps1`, `PSParser`, `bash -n`, `docker compose config -q`, `ansible-playbook --syntax-check`.

---

## P3 — Low Severity Findings

### `P3-01` — Outdated Grafana Screenshot/Legend & Local Verification Doc Notes

- **Finding ID:** `P3-01`
- **Severity:** `P3` — Low
- **Affected Files:** `docs/assets/grafana-operations-recovery.png`, `docs/assets/README.md`, `docs/development/developer-guide.md`
- **Actual Root Cause:** `grafana-operations-recovery.png` and its caption reflected pre-Phase-9 panel names instead of the Phase 9 6-panel dashboard in `infra/grafana/provisioning/dashboards/incident-platform.json`; `developer-guide.md` omitted `trivy config ... infra/k8s`, `act --secret-file NUL` on Windows when `.secrets/` directory is present, and `pip-audit`'s `torch+cpu` skip disclosure.
- **Reproduction Steps:** Open `/d/incident-platform-ops` in Grafana alongside `docs/assets/README.md`, and execute `.\.tools\act.exe --dryrun` locally.
- **Evidence:** Genuine Phase 9 Grafana capture (`grafana_live_check.png`) verified all 6 dashboard panel titles match the JSON provisioning file; `audit_docs_links.py` verified `checked_links=66 broken_count=0`.
- **Operational Impact:** Minor visual inconsistency for new readers and local `act` command friction on setups with `.secrets/`.
- **Recommended Correction:** Replace screenshot with verified Phase 9 capture, update `docs/assets/README.md`, and add `trivy`/`act`/`pip-audit` notes to `docs/development/developer-guide.md`.
- **Test Covering the Correction:** Visual verification via `read_file`, `audit_docs_links.py`, and `act --secret-file NUL --dryrun` (`exit=0`).

---

## Documented Environmental & Operational Limitations (Non-Defects)

1. **`L-01` — `pip-audit` Skips Editable Package & Custom PyPI `torch 2.15.0+cpu` Wheel:** Development environment `.venv` optional `[ml]` extras install `torch 2.15.0+cpu` from PyTorch's CPU wheel index, which `pip-audit --skip-editable` skips (`Dependency not found on PyPI`). Runtime containers do not install `torch` unless `[ml]` is explicitly requested and scan `0` fixable CVEs via Trivy.
2. **`L-02` — Fixed `container_name:` Collisions on Detached WSL2 Native `dockerd`:** `infra/docker-compose.yml` sets fixed container names (`prometheus`, `grafana`, `loki`, etc.). Running `./scripts/demo.sh` inside a WSL2 distribution not linked to Docker Desktop (using standalone WSL2 `dockerd` with pre-existing containers of the same name) fails with `Conflict. The container name "/prometheus" is already in use`. Works normally when Docker Desktop WSL2 integration is enabled or on clean Docker daemons (`bash -n`, `setup.sh` verified).
3. **`L-03` — CPU `mistral:7b` Memory Pressure & Inference Latency on 16 GB Host:** On the `15.71 GiB` Windows host (`Intel Core Ultra 5 125H`) sharing RAM across Windows + Docker Desktop + WSL2 (`FREE_MEM_BEFORE_MB=142.7`), cold-loading `mistral:7b` (`4.37 GB` GGUF) exceeded `180s` timeout under paging in one run (`task-517`) and completed in `<136s` in another (`task-513`), exceeding default `OLLAMA_TIMEOUT_SECONDS=60.0`. Also WSL2 Ollama binding only `127.0.0.1:11434` causes Docker containers using `host.docker.internal:11434` to receive `ConnectError`. Both paths degrade deterministically (`LLM_UNAVAILABLE`) without blocking the webhook/worker pipeline.
4. **`L-04` — External Credential / Hypervisor / Cloud-Apply Scope Gates:** Live Slack webhook delivery (`SLACK_ENABLED=false`), AWS `terraform apply` (forbidden; validated via `terraform validate` + 3 `mock_provider` tests), live VirtualBox `vagrant up` (forbidden without Admin approval), live GitHub push/remote Actions runners, and live `kind` cluster apply during this final audit remain outside automated unauthenticated local execution and are classified strictly in `FINAL_QUALITY_REPORT.md`.
