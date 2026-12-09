# OpsWeft Architecture Overview

## End-to-End Operational Lifecycle

OpsWeft implements a deterministic, crash-recoverable incident pipeline across clear module boundaries inside `src/incident_platform/`:

```mermaid
stateDiagram-v2
    [*] --> DETECTED: Webhook Accepted (202)
    DETECTED --> INVESTIGATING: Claim INVESTIGATE Job
    INVESTIGATING --> DECIDING: Telemetry + Grounded Diagnosis
    DECIDING --> SUPPRESSED_NO_ACTION: Policy Healthy / Cooldown Block
    DECIDING --> ESCALATED: Safety Block or Human Escalation
    DECIDING --> DRY_RUN_LOGGED: Safe Default Simulation (DRY_RUN=true)
    DECIDING --> AWAITING_APPROVAL: Requires Operator Approval
    DECIDING --> EXECUTING: Auto-Remediate Safe Policy
    AWAITING_APPROVAL --> EXECUTING: Bound Operator Approve
    AWAITING_APPROVAL --> ESCALATED: Operator Reject / TTL Expired
    AWAITING_APPROVAL --> RESOLVED: Alertmanager Resolved Webhook
    EXECUTING --> VERIFYING: Remediation Adapter Succeeded
    EXECUTING --> REMEDIATION_FAILED: Adapter Error / Timeout
    REMEDIATION_FAILED --> ESCALATED: Circuit Breaker + Notification
    VERIFYING --> RECOVERED: Required Consecutive Healthy Polls
    VERIFYING --> PARTIAL_RECOVERY: Host Up / Probe Failing
    VERIFYING --> VERIFICATION_FAILED: Timeout or Unknown Telemetry
    PARTIAL_RECOVERY --> ESCALATED: Escalate Failure
    VERIFICATION_FAILED --> ESCALATED: Escalate Failure
    RECOVERED --> DETECTED: Re-opens as New Incident on Recurrence
    RECOVERED --> RESOLVED: Alertmanager Resolved Webhook
```

*(See root [ARCHITECTURE.md](../../ARCHITECTURE.md) for the complete cross-module symbol and test traceability map.)*

## Component Responsibilities

### 1. Ingestion, Auth & Operator Console (`src/incident_platform/ingestion/`, `console/`)
- `routes.py`: Exposes `/`, unauthenticated `/healthz` and `/readyz`, `/console` (static shell with strict `Content-Security-Policy` headers), Prometheus `/metrics` (synchronizing SQLite active incident & queue gauges), bearer-scoped `/api/v1/alerts/webhook` (`WEBHOOK_AUTH_TOKEN`), and operator-scoped endpoints (`OPERATOR_TOKENS_JSON`):
  - `GET /api/v1/system/overview`
  - `GET /api/v1/approvals`
  - `GET /api/v1/incidents` & `GET /api/v1/incidents/{incident_id}`
  - `POST /api/v1/approvals/{approval_id}/decision`
  - `POST /api/v1/system/circuit-breaker/reset`
  - `POST /api/v1/test/simulate` (disabled by default behind `ENABLE_TEST_ENDPOINT=false`)
- `rate_limiter.py`: Sliding-window in-memory protection with idle-key eviction returning `429 Too Many Requests`.
- Webhook payloads over `MAX_WEBHOOK_BYTES` return `413`, malformed JSON/schemas return `422`, and accepted alerts commit to SQLite *before* HTTP `202 Accepted`.

### 2. Correlation (`src/incident_platform/correlation/service.py`)
- Handles multi-alert Alertmanager batches atomically inside one SQLite write transaction.
- Deduplicates active firing alerts by `(alertname, service, instance)` hash (`dedup_key`) within `CORRELATION_WINDOW_SECONDS` (`RECOVERED`, `RESOLVED`, and `ESCALATED` remain excluded so recurring outages open fresh incidents).
- Processes `status="resolved"` notifications per alert, cancelling any `PENDING_APPROVAL` and marking queued `INVESTIGATE` jobs `COMPLETED` before transitioning to `RESOLVED`.

### 3. Durable SQLite WAL Queue (`src/incident_platform/storage/sqlite.py` & `workers/runner.py`)
- Uses `WAL` mode, serialized single-writer `RLock` + `BEGIN IMMEDIATE` transactions, monotonic lease expiration (`worker_lease_id`, `lease_expires_at`), and active worker heartbeat renewal (`_renew_lease_loop`).
- `INVESTIGATE` and `VERIFY` jobs retry with exponential backoff up to `JOB_MAX_ATTEMPTS`, then transition to `DEAD_LETTER` and emit escalation signals.
- **`EXECUTE` jobs set `max_attempts=1` strictly**: if an `EXECUTE` lease expires mid-flight, recovery moves the job to `DEAD_LETTER` and escalates the incident rather than ever re-executing a side-effecting playbook automatically.
- Maintains a SHA-256 hash-chained `audit_events` ledger anchored safely across pruning and verified via `store.verify_audit_chain()`.

### 4. Profile-Driven Collectors & Grounded Diagnosis (`collectors/`, `diagnosis/`)
- `collectors/profiles.py`: Reads `config/metric_profiles.yaml` supporting application (`paymentservice`) and per-target Linux host profiles (`web`, `mock-web-target`, `data`).
- `collectors/prometheus.py` & `loki.py`: Preserve explicit `CollectionStatus` (`OK`, `EMPTY`, `UNAVAILABLE`, `NOT_CONFIGURED`) per metric and log stream, preventing empty series from masquerading as healthy zeroes.
- `diagnosis/bundler.py` & `llm.py`: Assemble bounded sanitized log samples wrapped in `<telemetry_data>` delimiters and call Ollama (`/api/generate`), `MockInvestigator`, or `DisabledInvestigator`. If telemetry is empty/unavailable, output confidence is forced to `"low"` and `evidence_grounded=False`. LLM outages never block deterministic remediation decisions.

### 5. Decision, Approval, Remediation & Verification (`decision/`, `approval/`, `remediation/`, `verification/`)
- `decision/policy.py`: Authoritative deterministic state machine evaluating unknown-signal blocks, global circuit breaker, target cooldown windows, bounded retry budgets, `DRY_RUN` vs `AUTO_REMEDIATE`, and strict allowlist mapping (`restart_nginx.yml`, `restart_node_exporter.yml`, `restart_all_services.yml`).
- `decision/dqn_scorer.py`: Restricted optional shadow scorer loaded strictly via `torch.load(..., weights_only=True)`, validated against exact tensor shapes and external `AIOPS_TRUSTED_MODEL_SHA256`. Its recommendation is advisory telemetry only.
- `remediation/executor.py` & `ansible_executor.py`: Support auditable `DryRunExecutor` (`DRY_RUN=true`) and subprocess `AnsibleExecutor` (`shell=False`) enforcing hostname validation, playbook allowlist, and host locks.
- `verification/verifier.py`: Waits `VERIFICATION_STABILIZATION_SECONDS`, then polls Prometheus/Blackbox requiring `VERIFICATION_REQUIRED_CONSECUTIVE_PASSES` clean passes before declaring `RECOVERED`; distinguishes `PARTIAL_RECOVERY`, `VERIFICATION_FAILED`, and `UNKNOWN_TELEMETRY` (`ESCALATED`).
