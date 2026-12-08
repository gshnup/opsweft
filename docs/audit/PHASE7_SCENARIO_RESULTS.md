# Phase 7 — Real Incident Scenarios & Approval Safety Results

**Execution Date:** 2026-12-08
**Environment:** Live Docker Compose (`infra/docker-compose.yml` for A–E under `DRY_RUN=true`; isolated opt-in `infra/docker-compose.ansible-test.yml` for F–I, approval expiry, and Step 9 under `DRY_RUN=false`, `AUTO_REMEDIATE=false`).
**Default Posture Restored Post-Test:** `infra/docker-compose.yml` running with `DRY_RUN=true` (`/readyz` verified `dry_run: true`, `sqlite_ok: true`, `queue_counts.COMPLETED: 20`).

---

## Scenario Summary Table

| Scenario | Classification | Incident ID | Final Status | Execution / Verification Summary |
|---|---|---|---|---|
| **A: Paymentservice Failure** | **VERIFIED LIVE** | `inc-37b9bbedaa15` | `ESCALATED` | `48` `/crash` 500s -> Prometheus `97.14%` -> Alertmanager webhook -> `prom_status="OK"` (`0.3527`), `loki_status="OK"` (`50` error logs via Alloy) -> `RULE_APP_INVESTIGATION_ONLY` |
| **B: Nginx Failure (`DRY_RUN=true`)** | **VERIFIED LIVE** | `inc-f3a69f2457c9` | `DRY_RUN_LOGGED` -> `RESOLVED` | `mock-web-target` stopped -> Blackbox `0` -> Prometheus + Alertmanager webhook -> `RESTART_NGINX` (`DRY_RUN`) -> `DryRunExecutor` `SUCCEEDED` -> restarted container -> Alertmanager `resolved` |
| **C: Prometheus Unavailable** | **VERIFIED LIVE** | `inc-fda62da4fba9` | `ESCALATED` | `prometheus` stopped -> signed webhook -> `prom_status="UNAVAILABLE"` -> `BLOCK_UNKNOWN_TELEMETRY_TARGET_UP` (`blocked_by_safety=1`, `0` executions) |
| **D: Ollama Unavailable** | **VERIFIED LIVE** | `inc-37b9bbedaa15` (and A–I) | Pipeline continued | Compose container `host.docker.internal:11434` refused connection -> `provider_status="LLM_UNAVAILABLE"`, `confidence="low"` -> deterministic policy completed cleanly |
| **E: Duplicate Alert** | **VERIFIED LIVE** | `inc-f3a69f2457c9` | `DRY_RUN_LOGGED` | Identical firing webhook while active returned `202` `deduplicated` (`accepted: []`); queue counts unchanged (`COMPLETED: 2 -> 2`); `ALERT_DEDUPLICATED` audited |
| **F: Resolved During Pending Approval** | **VERIFIED LIVE** | `inc-e32b95d93237` | `RESOLVED` | Pending approval `apr-f9915b8ef229` cancelled (`CANCELLED`, `system:alertmanager_resolved`) upon `resolved` webhook; `0` Ansible executions |
| **G: Ansible Execution Failure** | **VERIFIED LIVE** | `inc-0141066bf120` | `ESCALATED` | Real Alertmanager `WebHttpProbeFailed` -> `sshd` stopped on `mock-web-target` -> approved -> real `ansible-playbook` `rc=4` (`FAILED`, `UNREACHABLE`) -> `REMEDIATION_FAILED` -> `ESCALATED`, breaker `consecutive_failures=1` |
| **H: Ansible `rc=0` + Failed Health Probe** | **VERIFIED LIVE** | `inc-5fad7b3e1922` | `ESCALATED` | Approved `apr-3ba231d6fad1` -> real `ansible-playbook` `rc=0` (`SUCCEEDED`, `ok=3 changed=1`) -> `nginx` stopped during 3s stabilization -> `HealthVerifier` recorded `PARTIAL_RECOVERY` (`ESCALATED`, NOT `RECOVERED`) |
| **I: Full Recovery + Approval Safety** | **VERIFIED LIVE** | `inc-f90afe4948d0` | `RECOVERED` -> `RESOLVED` | `nginx` stopped -> Prometheus `WebHttpProbeFailed` -> Alertmanager -> `401`/`403`/`404`/`422`/`200`/`409` checks -> real Ansible SSH (`ok=3 changed=1`, `1.78s`) -> `HealthVerifier` 2-pass `VERIFIED_RECOVERED` -> `RECOVERED` -> Alertmanager `resolved` -> `RESOLVED`; `verify_audit_chain() == True` |

---

## Detailed Per-Scenario Records (Live Infrastructure)

### SCENARIO A & D — Paymentservice Failure + Ollama Unavailable (**VERIFIED LIVE**)
- **Trigger:** Sent `48` sequential `GET http://127.0.0.1:8088/crash` requests (`paymentservice`).
- **Actual Telemetry:**
  - Prometheus alert `PaymentServiceHighErrorRate` (`state="firing"`, `value=0.9714`).
  - `incident-platform` collected `prom_status="OK"` (`error_rate=0.352719`, `request_rate=0.362261`, `p99_latency=0.00495`, `target_up=1.0`) and `loki_status="OK"` (`error_log_count=50` JSON logs `"Payment gateway timeout after 30s"` shipped by Grafana Alloy).
  - Ollama `http://host.docker.internal:11434/api/generate` refused connection (`0.018s`) -> `provider_status="LLM_UNAVAILABLE"`, `confidence="low"`, `unavailable_signals=["llm:ConnectError"]`.
- **Incident ID:** `inc-37b9bbedaa15`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> ESCALATED`
- **Decision:** `ESCALATE_HUMAN`, `execution_mode="SUPPRESSED"`, `reason="RULE_APP_INVESTIGATION_ONLY"`, `blocked_by_safety=0`.
- **Approval / Execution / Verification:** None (`[]`, `[]`, `[]`).
- **Final Status:** `ESCALATED` (subsequently cleared `paymentservice` via `/pay` requests until Prometheus alert became `inactive`).

### SCENARIO B — Nginx Failure in Default Compose Stack (`DRY_RUN=true`) (**VERIFIED LIVE**)
- **Trigger:** `docker compose --env-file .env -f infra/docker-compose.yml stop mock-web-target`.
- **Actual Telemetry:** Blackbox `probe_success{job="blackbox-http",instance="http://mock-web-target/"}` dropped to `0`; Prometheus fired `WebHttpProbeFailed`; `incident-platform` collected `target_up=1.0` (`up{job="blackbox-http"}`), `http_probe_success=0.0`, `loki_status="NOT_CONFIGURED"`.
- **Incident ID:** `inc-f3a69f2457c9`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> DRY_RUN_LOGGED -> RESOLVED` (after `docker compose start mock-web-target` and Alertmanager `send_resolved: true`).
- **Decision:** `RESTART_NGINX`, `execution_mode="DRY_RUN"`, `target_host="mock-web-target"`, `playbook="restart_nginx.yml"`, `reason="RULE_HTTP_PROBE_FAILED"`.
- **Approval State:** None required under `DRY_RUN=true`.
- **Execution Result:** `DryRunExecutor` (`dry_run=1`, `return_code=0`, `status="SUCCEEDED"`, `duration=0.0081s`, `[DRY_RUN] Validated command: ansible-playbook restart_nginx.yml -i compose_inventory.ini --limit mock-web-target`).
- **Verification Result:** Not triggered under `DRY_RUN=true`; resolved cleanly by Alertmanager upon container restart.
- **Final Status:** `DRY_RUN_LOGGED` -> `RESOLVED`.

### SCENARIO C — Prometheus Unavailable (**VERIFIED LIVE**)
- **Trigger:** `docker compose --env-file .env -f infra/docker-compose.yml stop prometheus`, followed by signed webhook `POST /api/v1/alerts/webhook` for `WebHttpProbeFailed` (`service="linux-host"`, `instance="http://mock-web-target/"`).
- **Actual Telemetry:** `prom_status="UNAVAILABLE"` (`target_up`: `[Errno -5] No address associated with hostname`, `http_probe_success`: `[Errno -2] Name or service not known`).
- **Incident ID:** `inc-fda62da4fba9`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> ESCALATED`
- **Decision:** `ESCALATE_HUMAN`, `execution_mode="SUPPRESSED"`, `reason="BLOCK_UNKNOWN_TELEMETRY_TARGET_UP"`, `blocked_by_safety=1`.
- **Approval / Execution / Verification:** None (`0` executions).
- **Final Status:** `ESCALATED` (`prometheus` container restarted and verified `/-/ready` `200`).

### SCENARIO E — Duplicate Alert (**VERIFIED LIVE**)
- **Trigger:** Posted duplicate firing `WebHttpProbeFailed` webhook while `inc-f3a69f2457c9` was `DRY_RUN_LOGGED`.
- **Observed Result:** HTTP `202` with `accepted: []`, `deduplicated: [{"incident_id": "inc-f3a69f2457c9", ...}]`. Queue counts via `/readyz` remained `PENDING: 0, IN_PROGRESS: 0, COMPLETED: 2, DEAD_LETTER: 0`. Audit event `ALERT_DEDUPLICATED` recorded.

### SCENARIO F — Resolved Alert Cancels Pending Approval (**VERIFIED LIVE**)
- **Trigger:** With `nginx` stopped (`probe_success == 0`) under `DRY_RUN=false`, `AUTO_REMEDIATE=false`, sent firing `WebHttpProbeCancelTest` webhook -> waited for `AWAITING_APPROVAL` -> immediately sent matching `status="resolved"` webhook.
- **Incident ID:** `inc-e32b95d93237`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> AWAITING_APPROVAL -> RESOLVED`
- **Decision:** `RESTART_NGINX` (`APPROVAL_REQUIRED`, `mock-web-target`).
- **Approval State:** `apr-f9915b8ef229` transitioned `PENDING_APPROVAL -> CANCELLED` (`decided_by_principal="system:alertmanager_resolved"`).
- **Execution / Verification:** `[]` / `[]` (`0` Ansible executions).
- **Final Status:** `RESOLVED`.

### Approval Expiry Verification (`410 Gone`) (**VERIFIED LIVE**)
- **Trigger:** Sent firing `WebHttpProbeExpiryTest` with `APPROVAL_TTL_SECONDS=15`; waited `16s` for `DurableWorkerPool` TTL sweeper to mark `apr-00f1274251bd` `EXPIRED`, then posted late approval (`inc-dff020e62dbc`).
- **Observed Result:** After fixing `P7-04` (`sqlite.py`), `POST /api/v1/approvals/apr-00f1274251bd/decision` returned HTTP `410` (`{"detail": "Approval window expired"}`); incident remained `ESCALATED` with `0` executions.

### SCENARIO G — Real Ansible Execution Failure (**VERIFIED LIVE**)
- **Trigger:** Real Alertmanager `WebHttpProbeFailed` arrived while `nginx` was stopped; stopped `sshd` inside `mock-web-target` (`pkill -x sshd`) prior to operator approval.
- **Actual Telemetry:** `prom_status="OK"` (`target_up=1.0`, `http_probe_success=0.0`).
- **Incident ID:** `inc-0141066bf120`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> AWAITING_APPROVAL -> EXECUTING -> REMEDIATION_FAILED -> ESCALATED`
- **Decision:** `RESTART_NGINX` (`APPROVAL_REQUIRED`, `mock-web-target`, `restart_nginx.yml`).
- **Approval State:** `apr-1ebbd7b80067` `APPROVED` by `local-operator`.
- **Execution Result:** `AnsibleExecutor` (`dry_run=0`, `adapter="ansible"`, `return_code=4`, `status="FAILED"`, `duration=1.068s`, `UNREACHABLE! => Failed to connect to the host via ssh`). Circuit breaker failure count incremented (`consecutive_failures=1`, `open=false`).
- **Verification Result:** `[]` (skipped on execution failure).
- **Final Status:** `ESCALATED`.

### SCENARIO H — Real Ansible `rc=0` with Failed Health Probe (**VERIFIED LIVE**)
- **Trigger:** Firing `WebHttpProbePartialTest` while `nginx` stopped -> operator approved -> real `ansible-playbook` `restart_nginx.yml` succeeded (`rc=0`), then simulated immediate post-restart service crash via `docker exec mock-web-target /usr/bin/systemctl stop nginx` during `HealthVerifier`'s `3s` stabilization window.
- **Incident ID:** `inc-5fad7b3e1922`
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> AWAITING_APPROVAL -> EXECUTING -> VERIFYING -> PARTIAL_RECOVERY -> ESCALATED`
- **Approval State:** `apr-3ba231d6fad1` `APPROVED` by `local-operator`.
- **Execution Result:** `AnsibleExecutor` (`dry_run=0`, `return_code=0`, `status="SUCCEEDED"`, `duration=1.768s`, `ok=3 changed=1`).
- **Verification Result:** `ver-6ae865dffd90`: `outcome="PARTIAL_RECOVERY"`, `consecutive_passes=0`, `final_probe_state={"target_up": 1.0, "http_probe_success": 0.0}`, `reason="Target node exporter up, but HTTP probe failed to recover"`.
- **Final Status:** `ESCALATED` (NOT marked recovered).

### SCENARIO I & Step 9 — Full Automated E2E Recovery & Approval Safety (**VERIFIED LIVE**)
- **Trigger:** Clean healthy baseline -> `docker exec mock-web-target /usr/bin/systemctl stop nginx` -> Blackbox probe `0` -> Prometheus `WebHttpProbeFailed` firing (`for: 20s`) -> Alertmanager webhook (`inc-f90afe4948d0`).
- **Actual Telemetry:** `prom_status="OK"` (`target_up=1.0`, `http_probe_success=0.0`).
- **Incident ID:** `inc-f90afe4948d0`
- **Step 9 Security & Binding Checks Executed Against `apr-3e22968c9711`:**
  - Missing `Authorization` header -> **`401 Unauthorized`**
  - Webhook-scoped token (`alerts:ingest`) -> **`403 Forbidden`**
  - Unknown `approval_id` (`apr-missing0000`) -> **`404 Not Found`**
  - Bound parameter mismatch (`target_host="data"`) -> **`422 Unprocessable Content`** (`APPROVAL_BINDING_MISMATCH` written to `audit_events`)
  - Exact bound approval (`incident_id`, `decision_id`, `RESTART_NGINX`, `mock-web-target`) -> **`200 OK`** (`APPROVED`, `decided_by_principal="local-operator"`)
  - Replay of same approval -> **`409 Conflict`**
- **Execution Result:** Real `AnsibleExecutor` ran `ansible-playbook restart_nginx.yml -i /run/secrets/ansible_inventory.ini --limit mock-web-target` over SSH as `remediator` with scoped `sudo -n /usr/bin/systemctl restart nginx`: `dry_run=0`, `return_code=0`, `status="SUCCEEDED"`, `duration=1.78s`, `ok=3 changed=1 unreachable=0 failed=0`.
- **Verification Result:** `ver-ecaa598a33ee`: `HealthVerifier` confirmed `2` consecutive healthy Prometheus/Blackbox scrapes (`target_up=1.0`, `http_probe_success=1.0`), recording `VERIFIED_RECOVERED`. Direct host check `GET http://127.0.0.1:8080/` returned HTTP `200 OK`.
- **State Transitions:** `DETECTED -> INVESTIGATING -> DECIDING -> AWAITING_APPROVAL -> EXECUTING -> VERIFYING -> RECOVERED -> RESOLVED` (via Alertmanager `send_resolved: true`).
- **Integrity Check:** `SQLiteStore.verify_audit_chain()` on `/data/incident_platform.db` backup returned `True`; `circuit_breaker` returned `{"open": false, "consecutive_failures": 0}`.
