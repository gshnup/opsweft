# Pass C — Defect Correction & Hardening Log

Every verified defect below was fixed with the smallest coherent change while preserving existing milestones and security boundaries.

## 1. Fixed P1 Defects

### `P1-01` — `mock-web-target` Profile Mismatch Blocked Dry-Run & Verification in Compose
- **Root Cause:** `config/metric_profiles.yaml` queried nonexistent `mock-web-target:80` node-exporter metrics (`up{instance="mock-web-target:80"}` and `node_cpu_*`) instead of `up{job="blackbox-http"}` + `probe_success{job="blackbox-http",instance="http://mock-web-target/"}`, causing `PolicyEngine` to fail closed on `EMPTY` `target_up` (`BLOCK_UNKNOWN_TELEMETRY_TARGET_UP`).
- **Files Modified:** `config/metric_profiles.yaml`, `infra/k8s/platform/configmap-profiles.yaml`, `src/incident_platform/collectors/profiles.py`, `tests/unit/test_hardening_regressions.py`
- **Fix:** Added per-target `promql` override support in `ProfileRegistry.resolve()` and updated `mock-web-target` to probe `up{job="blackbox-http"}` and `probe_success`.
- **Verification:** `test_p1_01_mock_web_target_profile_allows_dry_run_and_recovery` + live `uvicorn` runtime check transitioned `WebHttpProbeFailed` cleanly to `DRY_RUN_LOGGED` (`RESTART_NGINX`, `dry_run` `SUCCEEDED`).

### `P1-02` — Unsynchronized Concurrent SQLite Reads on Shared Connection
- **Root Cause:** `SQLiteStore` shared one `sqlite3.Connection(check_same_thread=False)` across async event-loop callers and `asyncio.to_thread` writers; 8 read methods lacked locking, triggering `sqlite3.InterfaceError` under contention.
- **Files Modified:** `src/incident_platform/storage/sqlite.py`, `tests/unit/test_hardening_regressions.py`
- **Fix:** Switched `self._write_lock` to `threading.RLock()` and synchronized all read methods (`check_health`, `has_execution_idempotency_key`, `recent_real_executions`, `get_circuit_breaker_state`, `list_incidents`, `get_incident_detail`, `get_queue_counts`, `verify_audit_chain`).
- **Verification:** `test_p1_02_sqlite_concurrent_readers_and_writers_safe` + 40-writer/4-reader concurrency probe reduced reader errors from `1` (`InterfaceError`) -> `0`.

### `P1-03` — Empty Inventory Bypassed Host Allowlist & Missing Compose Inventory
- **Root Cause:** `validate_execution_request` skipped host checking when `allowed_hosts` was empty, and Compose lacked an allowlisted `mock-web-target` inventory inside `/app/config`.
- **Files Modified:** `src/incident_platform/remediation/executor.py`, `config/compose_inventory.ini` (new), `infra/docker-compose.yml`, `infra/k8s/platform/configmap-profiles.yaml`, `tests/unit/test_hardening_regressions.py`
- **Fix:** Made `validate_execution_request` fail closed when `allowed_hosts` is empty; created `config/compose_inventory.ini` for `mock-web-target` (`ansible_connection=local`) and wired `ANSIBLE_INVENTORY_PATH` in Compose & K8s config.
- **Verification:** `test_p1_03_empty_or_missing_inventory_fails_closed` passes (`SecurityValidationError`).

### `P1-04` — Async `_handle_investigate` vs Concurrent `RESOLVED` Webhook Race
- **Root Cause:** `_handle_investigate` checked incident status only before slow external telemetry/LLM I/O; concurrent resolution during investigation could still insert an orphan `PENDING_APPROVAL` or enqueue `EXECUTE`.
- **Files Modified:** `src/incident_platform/storage/sqlite.py`, `src/incident_platform/workers/orchestrator.py`, `tests/unit/test_hardening_regressions.py`
- **Fix:** Re-verified terminal status inside `create_approval()`, `enqueue_job(EXECUTE)`, and `_handle_investigate()` after `diagnose()`, plus handled `SecurityValidationError` on `DryRunExecutor` cleanly to `ESCALATED`.
- **Verification:** `test_p1_04_concurrent_resolved_prevents_orphan_approval_and_execute` passes.

### `P1-05` — `RECOVERED` Incident Permanently Suppressed Subsequent Outages
- **Root Cause:** `idx_active_dedup` and `ingest_firing_alert` excluded only `RESOLVED` and `ESCALATED`, swallowing new firing regressions after `RECOVERED`.
- **Files Modified:** `src/incident_platform/storage/sqlite.py`, `tests/unit/test_hardening_regressions.py`
- **Fix:** Excluded `RECOVERED` from active deduplication (`idx_active_dedup` upgraded on `initialize()`) while allowing `resolve_matching_incident` to still transition `RECOVERED -> RESOLVED` cleanly on Alertmanager `resolved`.
- **Verification:** `test_p1_05_and_p2_04_recovered_reopens_and_prune_preserves_chain` + standalone reopen probe confirmed new incident creation (`second_outcome_after_recovered: "accepted"`).

---

## 2. Fixed P2 & P3 Defects

- **`P2-01` (`infra/docker-compose.yml`, `.env.example`):** Changed Compose interpolation to `${COMPOSE_OLLAMA_URL:-http://host.docker.internal:11434}` so local `.env` `OLLAMA_URL=http://localhost:11434` never traps container traffic on container loopback.
- **`P2-02` (`src/incident_platform/collectors/loki.py`):** Treated empty `self.base_url` as `CollectionStatus.NOT_CONFIGURED` rather than `UNAVAILABLE`.
- **`P2-03` (`src/incident_platform/ingestion/rate_limiter.py`):** Added idle bucket eviction (`_evict_stale_locked`) once `_buckets` grows past 1000 keys; verified via `test_p2_03_rate_limiter_evicts_idle_keys`.
- **`P2-04` (`src/incident_platform/storage/sqlite.py`):** Decoupled `audit_events` from incident `ON DELETE CASCADE`, persisted `audit_chain_anchor` on sequential prefix pruning in `prune_retention()`, moved `PRAGMA wal_checkpoint(TRUNCATE)` outside `BEGIN IMMEDIATE` (fixing an `OperationalError: database table is locked` uncovered by our regression test!), and verified `verify_audit_chain()` continuity after pruning.
- **`P2-05` (`infra/grafana/provisioning/dashboards/incident-platform.json`):** Added `sum by (outcome) (incident_webhooks_received_total)` and `increase(paymentservice_requests_total[5m])` so sparse demo incidents render immediately alongside rate panels.
- **`P3-01` (`docs/guides/quickstart-compose.md`, `docs/architecture/overview.md`, `docs/architecture/security-and-safety.md`, `docs/guides/troubleshooting.md`):** Synchronized documented status/action enum names (`ESCALATE_HUMAN`, `SUPPRESSED_NO_ACTION`, `BLOCK_UNKNOWN_TELEMETRY_*`).

---

## 3. Remaining Deferred / Accepted Items

- **`P2-06` (Secondary Correlated Alert Partial Resolution):** Alerts grouped under another primary alert's `dedup_key` still rely on the primary alert's `dedup_key` for `RESOLVED` matching rather than tracking per-fingerprint sub-states. Deferred intentionally to avoid speculative schema expansion in Pass C (`#` documented limitation).
- **`P3-02` / `P3-03` (`restart_nginx.yml` group target; `sqlite.py` single-file size; Starlette `TestClient` `httpx2` upstream deprecation warning):** Preserved module layout cleanly to respect existing milestone boundaries.
