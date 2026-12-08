# Pass A — Independent Read-Only Baseline Audit

**Audit Date:** 2026-12-08
**Target Repository:** `C:\devops-flagship-audit\incident-platform`
**Verified Git HEAD:** `120024c402d69d63565d5d028e8d9c5ce5a13799` (`main`, 6 commits: `6f56934`, `25da5b9`, `0fbc790`, `15bbd99`, `cbf3a6c`, `120024c`)
**Protected Baselines Verified Unmodified:**
- `C:\devops-flagship-audit\korrelate` (`6ae17500d1e6f9c76f54592e59512f78cc4f2038`, `## main...origin/main`)
- `C:\aiops-remediation-engine` (`0bca60acb186e6cc82aca3559bd02ad6aa877179`, `## main...origin/main`, untracked `cursor_code_truth.md` preserved)

---

## 1. Host Environment & Tooling Inventory (Observed)

| Component | Observed Value |
|---|---|
| OS | Windows 11 Home Single Language (`Microsoft Windows NT 10.0.26300.0`) |
| RAM / Disk (C:) | `~4.09 GB` free (`15.71 GB` total) / `58.3+ GB` free |
| Python & Virtualenv | Python `3.13.12` inside `.venv` |
| WSL2 | Default distro `Ubuntu-22.04`, WSL version `2` |
| Docker CLI / Compose | Docker `29.6.1`, Docker Compose `v5.2.0`, `Docker Desktop.exe` present (`True`) |
| Docker Daemon Status at Pass A Start | Stopped (`npipe:////./pipe/docker_engine` unavailable) |
| Missing Host CLIs | `ollama`, `kind`, `helm`, `terraform`, `vagrant`, `ansible`, `ansible-playbook`, `bandit`, `trivy`, `gitleaks` (`kubectl` present) |

---

## 2. Independent Reproduction of Baseline Claims

Ran read-only verification against commit `120024c`:

| Claim | Independent Command | Result |
|---|---|---|
| Ruff formatting | `.venv\Scripts\ruff.exe format --check src tests ml workloads` | **PASS** (`56 files already formatted`, exit `0`) |
| Ruff linting | `.venv\Scripts\ruff.exe check src tests ml workloads` | **PASS** (`All checks passed!`, exit `0`) |
| Mypy static typing | `.venv\Scripts\mypy.exe src ml` | **PASS** (`Success: no issues found in 41 source files`, exit `0`) |
| Pytest + Coverage | `.venv\Scripts\pytest.exe --cov=incident_platform --cov-report=term-missing -q` | **PASS** (`40 passed in 10.37s`, `92%` / `2062` stmts, exit `0`) |
| Dependency Audit | `.venv\Scripts\pip-audit.exe --skip-editable` | **PASS** (`No known vulnerabilities found`, exit `0`; skips editable pkg and `torch 2.15.0+cpu` wheel) |
| Real Compose Runtime / Alloy / Grafana / K8s / Terraform / Ansible | Inspect live daemon & host CLIs | **UNVERIFIED AT BASELINE** (Docker daemon stopped during Pass A; K8s/Terraform/Vagrant/Ansible/Ollama CLIs absent on host) |

---

## 3. Code, Architecture, Database, Security & ML Audit Findings

### P0 — Critical Security or Data-Loss Defects
None found at rest in baseline source or tracked files (`WEBHOOK_AUTH_TOKEN` matches `.secrets/webhook_token`, `OPERATOR_TOKENS_JSON` parses cleanly, `SLACK_ENABLED=false`, `DRY_RUN=true`, `DQN_MODE=disabled`, `weights_only=True` + external SHA-256 enforced, no real secrets committed in Git).

### P1 — Important Correctness or Operational Reliability Defects

1. **`P1-01`: Compose HTTP Target (`mock-web-target`) Always Blocks Fail-Closed in Policy & Verification**
   - **Files:** `config/metric_profiles.yaml`, `infra/prometheus/prometheus.yml`, `src/incident_platform/decision/policy.py`, `src/incident_platform/verification/verifier.py`
   - **Evidence:** `config/metric_profiles.yaml` maps `mock-web-target` to `prom_instance: "mock-web-target:80"` and queries `min(up{instance="mock-web-target:80"})`, `node_cpu_seconds_total`, `node_memory_*`, and `node_load1`. However, `infra/prometheus/prometheus.yml` scrapes `blackbox-http` (`http://mock-web-target/`) and never scrapes a `mock-web-target:80` metrics exporter (`stock nginx:1.27-alpine` exposes none). Consequently `target_up` evaluates to `CollectionStatus.EMPTY` (`is_unknown=True`), causing `PolicyEngine.evaluate()` (`BLOCK_UNKNOWN_TELEMETRY_TARGET_UP`) to block even `DRY_RUN` simulation, and `HealthVerifier.verify()` requiring `up_healthy` prevents recovery confirmation.
   - **Severity Rationale:** Breaks Scenario 2/8 in the real Docker Compose stack.

2. **`P1-02`: Shared `sqlite3.Connection` Accessed Without Synchronization Across Threads**
   - **Files:** `src/incident_platform/storage/sqlite.py` (`initialize`, `check_health`, `list_incidents`, `get_incident_detail`, `get_queue_counts`, `get_circuit_breaker_state`, `recent_real_executions`, `has_execution_idempotency_key`, `verify_audit_chain`)
   - **Evidence:** `SQLiteStore` initializes a single `sqlite3.Connection` (`check_same_thread=False`). Writes acquire `self._write_lock` inside `asyncio.to_thread`, whereas 8 read methods execute queries on `self.conn` directly on caller threads without acquiring `self._write_lock` or opening independent read-only connections. Concurrent HTTP requests + async workers risk `sqlite3.ProgrammingError`/`OperationalError` or cursor/transaction state interference under load.

3. **`P1-03`: Empty Inventory Silently Bypasses Host Allowlist & Omits `mock-web-target` + Missing Container File**
   - **Files:** `src/incident_platform/remediation/executor.py` (`validate_execution_request` line 55), `infra/vagrant/ansible/inventory.ini`, `Dockerfile`, `src/incident_platform/workers/orchestrator.py`
   - **Evidence:** `if allowed_hosts and request.target_host not in allowed_hosts:` silently passes when `allowed_hosts` is empty (`inventory.ini` missing inside Docker container because `Dockerfile` does not copy it). Conversely, when `infra/vagrant/ansible/inventory.ini` IS present locally, it lists only `[web]` and `[data]`, omitting `mock-web-target`, causing `DryRunExecutor.execute()` inside `_handle_investigate()` to raise uncaught `SecurityValidationError` and exhaust retries to `DEAD_LETTER`.

4. **`P1-04`: Race Condition Between Async `_handle_investigate` and Concurrent `RESOLVED` Webhook**
   - **Files:** `src/incident_platform/workers/orchestrator.py` (`_handle_investigate` lines 129-337), `src/incident_platform/storage/sqlite.py` (`create_approval`, `enqueue_job`)
   - **Evidence:** `_handle_investigate` reads `inc["status"]` before awaiting external Prometheus, Loki, and Ollama requests. If Alertmanager marks the incident `RESOLVED` while `_handle_investigate` awaits I/O, resumption still persists `approvals` (`PENDING_APPROVAL`) or enqueues `JobType.EXECUTE` despite the incident already being terminal.

5. **`P1-05`: `RECOVERED` Incident Blocks Subsequent Re-Firing Alerts in Active Dedup Index**
   - **Files:** `src/incident_platform/storage/sqlite.py` (`idx_active_dedup` line 47, `ingest_firing_alert` line 412)
   - **Evidence:** Active deduplication filters `WHERE status NOT IN ('RESOLVED', 'ESCALATED')`. After successful automated recovery sets status to `RECOVERED`, any subsequent outage for the same `(alertname, service, instance)` prior to a `resolved` webhook is silently absorbed as `deduplicated` into the closed `RECOVERED` incident and never opens or re-remediates.

### P2 — Significant Engineering Quality or Deployment Defects

6. **`P2-01`: `infra/docker-compose.yml` `OLLAMA_URL` Evaluates to Container Loopback When `.env` Sets `localhost`**
   - **Files:** `infra/docker-compose.yml` line 16, `.env.example` line 29
   - **Evidence:** `${OLLAMA_URL:-http://host.docker.internal:11434}` does not override `.env` `OLLAMA_URL=http://localhost:11434`, pointing Compose container requests at its own `localhost`.

7. **`P2-02`: `LokiClient.collect` Fails with `UNAVAILABLE` Instead of `NOT_CONFIGURED` When `base_url == ""`**
   - **Files:** `src/incident_platform/collectors/loki.py` line 33
   - **Evidence:** Checks `if not logql:` before checking `if not self.base_url:`. Omitting `LOKI_URL` while setting `logql` attempts `GET "/loki/api/v1/query_range"`, raising `httpx.UnsupportedProtocol` and recording `UNAVAILABLE` rather than `NOT_CONFIGURED`.

8. **`P2-03`: Unbounded Dictionary Growth in `SlidingWindowRateLimiter`**
   - **Files:** `src/incident_platform/ingestion/rate_limiter.py`
   - **Evidence:** `_buckets` adds a `deque` entry per distinct client IP and never removes expired empty entries, slowly leaking memory across varied client keys.

9. **`P2-04`: `SQLiteStore.prune_retention` Is Unused and Breaks `verify_audit_chain()` Genesis Check**
   - **Files:** `src/incident_platform/storage/sqlite.py` lines 1517-1586
   - **Evidence:** Deleting earlier `audit_events` rows causes `verify_audit_chain()` (which hardcodes `expected_prev = "0" * 64` for the first remaining row) to return `False`.

10. **`P2-05`: Grafana Dashboard Sparse Counter Query Behaviour**
    - **Files:** `infra/grafana/provisioning/dashboards/incident-platform.json`
    - **Evidence:** Labeled Prometheus counters (`incident_webhooks_received_total`, etc.) only appear on scrape after first label emission; `rate(...[1m])` renders empty on single low-frequency demo incidents unless combined with `increase` or direct counter display (to be verified live in Pass B).

11. **`P2-06`: Correlated Secondary Alert Resolution Misses Parent Group Incident**
    - **Files:** `src/incident_platform/storage/sqlite.py` (`ingest_firing_alert` lines 453-498 vs `resolve_matching_incident` line 583)
    - **Evidence:** Alerts correlated via `(service, instance)` group into an existing incident retain the primary alert's `dedup_key`; a subsequent `resolved` webhook for the secondary alert does not match `incidents.dedup_key`. (Needs documented or explicit multi-alert resolution tracking.)

### P3 — Documentation & Minor Maintainability Findings

12. **`P3-01`: Documentation Action Label Drift (`NO_ACTION` vs `ESCALATE_HUMAN`)**
    - **Files:** `README.md`, `docs/guides/quickstart-compose.md` vs `src/incident_platform/decision/policy.py` lines 88-94
    - **Evidence:** Docs describe `paymentservice` Flow A as recording `NO_ACTION`, whereas `PolicyEngine` emits `ActionType.ESCALATE_HUMAN` (`ExecutionMode.SUPPRESSED`, `"RULE_APP_INVESTIGATION_ONLY"`), transitioning the incident to `ESCALATED`.

13. **`P3-02`: `restart_nginx.yml` Playbook Hardcodes `hosts: web`**
    - **Files:** `src/incident_platform/remediation/playbooks/restart_nginx.yml`
    - **Evidence:** Limits Ansible playbook target group to `web`, unlike `restart_node_exporter.yml` (`hosts: targets`), requiring explicit inventory alignment if multiple web groups exist.

14. **`P3-03`: Large Monolithic Persistence Module (`sqlite.py` at 1,586 lines) & Deprecation Warning**
    - **Files:** `src/incident_platform/storage/sqlite.py`, `tests/`
    - **Evidence:** Pytest emits `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated` from Starlette `1.10.0`. `sqlite.py` combines DDL, correlation, queue leases, approvals, executions, verifications, circuit breaker, and audit chain in one file (functional, preserve layout across milestones, harden concurrency).

---

## 4. Machine Learning (`ml/`) Audit Verification

- `ml/env/aiops_env.py` cleanly separates deterministic baseline evaluation (`deterministic_baseline_action`) from `obs` (`12` features, zero target action leakage).
- `ml/train_dqn.py` uses distinct eval seeds (`seed_offset=10_000` vs train `42..161`), linear epsilon decay (`1.0 -> 0.03`), and pure state-dict + primitive metadata saving (`weights_only=True` verified in `DQNScorer`).
- `ml/eval_report.json` honestly records `dqn_greedy_eval` (`7849.45` reward, `99.78%` appropriate) vs `deterministic_baseline_eval` (`7862.95` reward, `100.0%` appropriate, `dqn_beats_deterministic_baseline: false`). `DQN_MODE=disabled` default and shadow-only enforcement confirmed.

---

*Proceeding to **PASS B — REAL RUNTIME VALIDATION**.*
