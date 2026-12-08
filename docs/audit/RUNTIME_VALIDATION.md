# Pass B — Real Runtime Validation & Reproduction Report

**Validation Date:** 2026-12-08
**Target Commit Under Test:** `120024c` (`main`)
**Host Specs Observed:** Windows 11 (`10.0.26300`), `15.71 GB` total RAM (`~4.09 GB` free), `58.3+ GB` free C: disk, Python `3.13.12` (`.venv`), WSL2 `Ubuntu-22.04` (stopped).

---

## 1. Docker Desktop & External Runtime Readiness Attempt

1. **Docker Desktop Launch Attempt:**
   - Verified `Docker Desktop.exe` present at `C:\Program Files\Docker\Docker\Docker Desktop.exe`.
   - Executed `Start-Process ... "Docker Desktop.exe"` and `docker desktop start --timeout 30`.
   - Observed result: `com.docker.service` remained `Stopped` (`StartType: Manual`); `docker desktop start` exited with code `1` (`Failed to start Docker Desktop: Docker Desktop is still starting: context deadline exceeded`); `monitor.log` / `com.docker.backend.exe.log` logged `vpnkit-bridge ... /run/guest-services/socketforwarder-receive-fds.sock: does not exist yet` and timed out on `http://ipc/ping`; `docker info` exited `1` (`npipe:////./pipe/dockerDesktopLinuxEngine` unavailable).
   - Following safety rules (no modifying Windows system configuration, no bypassing UAC/service permissions), Docker Desktop container builds and `docker compose up` are classified **BLOCKED ON HOST DAEMON**.
2. **External CLIs:** `ollama`, `ansible-playbook`, `kind`, `helm`, `terraform`, `vagrant` are absent on host PATH. Live container scraping (`Prometheus`, `Blackbox`, `Alertmanager`, `Grafana Alloy`, `Loki`, `Grafana`) and live multi-VM SSH Ansible runs could not run on this host.

---

## 2. Real Multi-Process Socket Runtime Validation (Live `uvicorn` + Disk SQLite WAL)

To validate genuine out-of-process execution over loopback TCP (`127.0.0.1`) rather than in-memory `TestClient` calls alone, Pass B spawned live `uvicorn incident_platform.main:app` processes backed by real disk SQLite WAL databases and real loopback `ThreadingHTTPServer` telemetry stubs:

| Check | Methodology | Observed Result |
|---|---|---|
| Live `/readyz` & Cold Memory | Spawned `uvicorn` on `127.0.0.1:18099` + measured full child process tree `WorkingSetSize` | `/readyz` returned `200 OK` (`sqlite_ok=true`, `dry_run=true`, `slack_live=false`, `dqn_mode="disabled"`); process-tree RSS = `80.42 MB` |
| HTTP Auth Scope Isolation | Real HTTP requests without token / with wrong scope | Missing token -> `401`; webhook token on `/api/v1/incidents` -> `403` |
| Scenario 1 Live E2E (`paymentservice`) | HTTP POST `/api/v1/alerts/webhook` -> live PromQL + Loki loopback servers -> `MockInvestigator` | Incident processed asynchronously to `ESCALATED` (`RULE_APP_INVESTIGATION_ONLY`) with `prom_status="OK"`, `loki_status="OK"`, `diagnosis_confidence="medium"` |
| Concurrent HTTP Webhook Burst | `30` concurrent `httpx.AsyncClient` webhook POSTs + `3` concurrent HTTP reader polling threads | `30/30` returned `202 Accepted`; **p50 = `99.35 ms`**, **p95 = `105.76 ms`**, **max = `156.53 ms`**; `0` HTTP reader failures during burst |
| Process Kill (`proc.kill()`) Mid-Flight Crash Recovery | Injected `PaymentServiceHighErrorRate`; blocked worker mid-Prometheus HTTP call (`in_prom.wait()`); killed `uvicorn` OS process (`p1.kill()`); restarted fresh `uvicorn` against same disk `.db` | Restart logged `Startup recovery swept abandoned in-progress jobs`, transitioned `IN_PROGRESS -> PENDING` (`JOB_RECOVERED_FROM_EXPIRED_LEASE`), completed `INVESTIGATE` (`status=COMPLETED`, `attempts=1`), incident reached `ESCALATED` cleanly |
| Disposable SQLite Online Backup & Restore | Executed `SQLiteStore.backup_to(disposable_backup.db)` after 13 incidents; verified restored DB | `check_health() == True`, `verify_audit_chain() == True`, `13` incidents intact |
| `workloads/paymentservice/app.py` Host Process Check | Attempted startup in `.venv` | `SKIPPED_IN_HOST_VENV` cleanly (`Flask` resides in `workloads/paymentservice/requirements.txt` container environment, not root `.venv`) |
| Shadow DQN Model Runtime Inference | `DQNScorer(mode="shadow", ...)` on `ml/models/aiops_dqn_v2.pt` (`SHA-256: 57acd783...`) | Loaded cleanly under `weights_only=True`; predicted `RESTART_NGINX` (`margin=30.268188`) on probe-failure vector |

---

## 3. Baseline Defects Reproduced in Runtime

Pass B directly reproduced three Pass A `P1` defects before making any code modifications:

1. **`P1-01` Reproduced Live (`mock-web-target` Compose Outage Block):**
   - Triggered `WebHttpProbeFailed` (`service="linux-host"`, `instance="http://mock-web-target/"`) against running `uvicorn` returning `probe_success=0` and `EMPTY` for `mock-web-target:80` `up{}`.
   - Result: Incident failed closed with `reason="BLOCK_UNKNOWN_TELEMETRY_TARGET_UP"` (`blocked_by_safety=1`, `execution_mode="SUPPRESSED"`, `status="ESCALATED"`) rather than proceeding to `DRY_RUN` or recovery verification.
2. **`P1-02` Reproduced Under Direct Multi-Thread Load (`sqlite.py` Shared Connection Contention):**
   - Executed `40` writer tasks alongside `4` concurrent reader threads (`list_incidents`, `get_queue_counts`, `get_circuit_breaker_state`) against one `SQLiteStore`.
   - Observed exception: `sqlite3.InterfaceError: bad parameter or other API misuse` (`reader_error_count: 1`).
3. **`P1-05` Reproduced (`RECOVERED` Incident Suppressing Subsequent Outages):**
   - Transitioned `inc1` to `IncidentStatus.RECOVERED`, then re-ingested identical firing alert `a1`.
   - Observed result: `second_outcome_after_recovered: "deduplicated"`, `second_opened_new_incident: False`, `second_enqueued_job: False`.

---

*Proceeding to **PASS C — DEFECT CORRECTION AND HARDENING**.*
