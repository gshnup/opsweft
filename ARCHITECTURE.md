# OpsWeft Architecture Reference

**OpsWeft** — *Incident Intelligence & Verified Remediation Platform*
**Tagline:** *Signals in. Verified recovery out.*

OpsWeft unifies observability ingestion, telemetry correlation, prompt-delimited local AI diagnosis, deterministic safety policy enforcement, bound single-use operator approvals, allowlisted Ansible automation, consecutive-poll recovery verification, and hash-chained audit logging inside a modular FastAPI control plane (`src/incident_platform/`).

---

## 1. Central Operational Workflow

```mermaid
flowchart LR
    OBS["1. OBSERVE - Prometheus, Blackbox, Alloy to Loki"] --> DET["2. DETECT - Alertmanager Bearer Webhook"]
    DET --> COR["3. CORRELATE - FastAPI 202 and SQLite WAL"]
    COR --> INV["4. INVESTIGATE - PromQL, LogQL, Delimited LLM"]
    INV --> DEC["5. DECIDE - Fail-Closed Policy and Shadow DQN"]
    DEC --> APP["6. APPROVE - Scoped Single-Use Decision"]
    APP --> REM["7. REMEDIATE - Allowlisted DryRun or Ansible"]
    REM --> VER["8. VERIFY - Consecutive Health Polls"]
    VER --> REP["9. REPORT - Slack Block Kit and Audit Chain"]
```

---

## 2. Module Responsibilities & Code References

| Subsystem | Package / File | Key Symbols | Verification Coverage |
|---|---|---|---|
| **HTTP Control Plane & Auth** | `src/incident_platform/main.py`, `ingestion/routes.py`, `ingestion/rate_limiter.py` | `create_app`, `build_router`, `require_webhook_auth`, `require_operator_principal`, `SlidingWindowRateLimiter` | `tests/integration/test_api_stage1.py`, `test_api_approval_e2e.py`, `test_operator_console_and_metrics.py` |
| **Operator Console** | `src/incident_platform/console/` (`index.html`, `console.css`, `console.js`, `icon.svg`) | `operator_console`, `operator_console_asset`, `GET /api/v1/approvals`, `GET /api/v1/system/overview` | `tests/integration/test_operator_console_and_metrics.py` |
| **Configuration & Security Invariants** | `src/incident_platform/config.py` | `Settings`, `get_settings`, `resolve_operator_principal`, `live_slack_active` | `tests/unit/test_config.py` |
| **Alert Correlation** | `src/incident_platform/correlation/service.py` | `normalize_alert_item`, `CorrelationService.ingest_batch_sync`, `BatchIngestionSummary` | `tests/unit/test_logging_and_correlation.py`, `tests/integration/test_e2e_scenarios.py` |
| **SQLite WAL Store & Durable Queue** | `src/incident_platform/storage/sqlite.py`, `workers/runner.py` | `SQLiteStore`, `DurableWorkerPool`, `ingest_firing_alert`, `claim_next_job`, `renew_job_lease`, `recover_abandoned_jobs`, `verify_audit_chain`, `prune_retention`, `backup_to` | `tests/unit/test_sqlite_queue.py`, `tests/unit/test_hardening_regressions.py` |
| **Pipeline Orchestration** | `src/incident_platform/workers/orchestrator.py` | `IncidentOrchestrator` (`_handle_investigate`, `_handle_execute`, `_handle_verify`) | `tests/integration/test_e2e_scenarios.py`, `test_api_approval_e2e.py` |
| **Telemetry Profile Collectors** | `src/incident_platform/collectors/profiles.py`, `prometheus.py`, `loki.py` | `ProfileRegistry`, `PrometheusClient`, `LokiClient`, `config/metric_profiles.yaml` | `tests/unit/test_collectors_and_ai.py`, `test_hardening_regressions.py` |
| **Grounded AI Investigation** | `src/incident_platform/diagnosis/bundler.py`, `llm.py` | `ContextBundler.build`, `sanitize_text`, `OllamaInvestigator`, `MockInvestigator`, `DisabledInvestigator`, `apply_evidence_grounding` | `tests/unit/test_collectors_and_ai.py` |
| **Policy Engine & Shadow DQN** | `src/incident_platform/decision/policy.py`, `features.py`, `dqn_scorer.py`, `ml/` | `PolicyEngine.evaluate`, `ACTION_PLAYBOOKS`, `build_state_vector`, `DQNScorer`, `AIOpsEnv`, `train_and_evaluate` | `tests/unit/test_policy_and_remediation.py`, `tests/unit/test_dqn_safety.py` |
| **Approvals & Remediation** | `src/incident_platform/approval/service.py`, `remediation/executor.py`, `ansible_executor.py`, `playbooks/` | `ApprovalService`, `DryRunExecutor`, `AnsibleExecutor`, `ALLOWED_PLAYBOOKS`, `validate_execution_request` | `tests/unit/test_policy_and_remediation.py`, `test_hardening_regressions.py` |
| **Recovery Verification** | `src/incident_platform/verification/verifier.py` | `HealthVerifier.verify` | `tests/unit/test_policy_and_remediation.py`, `test_e2e_scenarios.py` |
| **Observability & Slack Reporting** | `src/incident_platform/observability/logging.py`, `metrics.py`, `reporting/slack.py` | `SecretRedactionFilter`, `redact_secrets`, `sync_store_metrics`, `ACTIVE_INCIDENTS`, `SlackNotifier`, `build_slack_blocks` | `tests/unit/test_slack_notifier.py`, `test_logging_and_correlation.py`, `test_infra_configs.py` |

---

## 3. Incident Lifecycle State Machine

`IncidentStatus` (`src/incident_platform/schemas.py`) models all durable states stored in SQLite `incidents` and transitioned via `SQLiteStore`:

```mermaid
stateDiagram-v2
    [*] --> DETECTED: Firing webhook committed
    DETECTED --> INVESTIGATING: Claim INVESTIGATE job
    INVESTIGATING --> DECIDING: Telemetry and Diagnosis persisted
    DECIDING --> SUPPRESSED_NO_ACTION: Healthy or non-actionable
    DECIDING --> ESCALATED: Safety block or human escalation
    DECIDING --> DRY_RUN_LOGGED: DRY_RUN=true simulation
    DECIDING --> AWAITING_APPROVAL: Operator approval created
    AWAITING_APPROVAL --> EXECUTING: Bound approve decision
    AWAITING_APPROVAL --> ESCALATED: Reject or TTL expiry
    AWAITING_APPROVAL --> RESOLVED: Alertmanager resolved cancels approval
    DECIDING --> EXECUTING: AUTO_REMEDIATE=true and DRY_RUN=false
    EXECUTING --> VERIFYING: Ansible execution succeeded
    EXECUTING --> REMEDIATION_FAILED: Non-zero exit or timeout
    REMEDIATION_FAILED --> ESCALATED: Breaker updated and notified
    VERIFYING --> RECOVERED: Required consecutive healthy polls met
    VERIFYING --> PARTIAL_RECOVERY: Host up but HTTP probe failing
    VERIFYING --> VERIFICATION_FAILED: Unhealthy or unknown timeout
    PARTIAL_RECOVERY --> ESCALATED
    VERIFICATION_FAILED --> ESCALATED
    RECOVERED --> DETECTED: Re-opens as new incident if outage recurs
    RECOVERED --> RESOLVED: Alertmanager resolved notification
```

---

## 4. Data Model & Concurrency Design (`storage/sqlite.py`)

- **Tables:** `incidents`, `alert_events`, `telemetry_snapshots`, `diagnoses`, `remediation_decisions`, `approvals`, `remediation_executions`, `verification_results`, `job_queue`, `audit_events`, and `system_state`.
- **Single-Writer Serialization + WAL:** SQLite operates in `WAL` mode (`busy_timeout=5000`, `synchronous=NORMAL`). All writes serialize through `SQLiteStore.run_write()` using an internal `threading.RLock()` and explicit `BEGIN IMMEDIATE` transactions; read APIs acquire `self._write_lock` cleanly around the shared connection to avoid `InterfaceError` under concurrency.
- **Job Lease Safety & Crash Recovery:**
  - `INVESTIGATE` and `VERIFY` jobs run with periodic lease heartbeats (`DurableWorkerPool._renew_lease_loop`) so slow CPU LLM inferences (`> 180s`) do not expire mid-flight, while hard process crashes still recover on startup (`recover_abandoned_jobs`) up to `max_attempts=3`.
  - **`EXECUTE` jobs enforce `max_attempts=1` and `idempotency_key` (`execute:<decision_id>:<target_host>`):** abandoned or crashed remediation jobs transition to `DEAD_LETTER` and `ESCALATED`, never automatically re-executing a host restart.
- **Tamper-Evident Audit Chain:** `audit_events` computes `SHA-256` digests chained via `prev_event_hash -> event_hash` anchored in `system_state['audit_chain_anchor']` across retention pruning (`prune_retention()`), verified programmatically via `verify_audit_chain()`.

---

## 5. Observability, AI & Policy Boundaries

- **Prometheus Metrics (`/metrics`):** Exposes webhook outcomes/ACK latency (`incident_webhooks_received_total`, `incident_webhook_ack_latency_seconds`), incident volume by severity (`incident_opened_total`), active lifecycle gauges synchronized with SQLite (`incident_active_count{status}`), worker queue gauges (`incident_job_queue_depth{status}`), LLM duration/status/confidence (`incident_llm_duration_seconds`, `incident_investigations_total`), policy decisions, execution adapter outcomes (`dry_run` vs `ansible`), verification outcomes, and circuit breaker state (`incident_circuit_breaker_open`). Alert **Severity** is never conflated with AI **Confidence**.
- **Telemetry Provenance & Fail-Closed Rules:** Missing Prometheus/Blackbox series resolve explicitly to `EMPTY` or `UNAVAILABLE` (`is_unknown=True`), forcing LLM `confidence="low"` (`evidence_grounded=False`) and causing `PolicyEngine` to block all restarts (`BLOCK_UNKNOWN_TELEMETRY_*`).
- **Advisory AI vs Authoritative Policy:** Untrusted logs are stripped of ANSI/control bytes (`sanitize_text`) and wrapped in `<telemetry_data>` delimiters. Ollama outages (`ReadTimeout`, `ConnectError`) or malformed outputs (`PARSE_FALLBACK`) never stall webhooks (`202` in `< 5 ms`) or block deterministic safety decisions. Shadow DQN (`ml/models/aiops_dqn_v2.pt`) remains disabled by default and advisory-only even when enabled with `weights_only=True` and `AIOPS_TRUSTED_MODEL_SHA256`.

---

## 6. Deployment Topologies

1. **Docker Compose (`infra/docker-compose.yml`):** Primary local reproducible 9-service stack (`incident-platform`, `paymentservice`, `mock-web-target`, `blackbox-exporter`, `prometheus`, `alertmanager`, `loki`, `alloy v1.5.1`, `grafana`, plus optional `--profile local-llm` or loopback relay to WSL2 Ollama). Persists named volumes `incident_data`, `prometheus_data`, `loki_data`, `grafana_data`.
2. **Kubernetes + Helm (`infra/k8s/charts/incident-platform/`):** Single-replica `Recreate` Deployment over `ReadWriteOnce` PVC under `restricted` Pod Security Standard, `NetworkPolicy`, `ServiceMonitor`, `AlertmanagerConfig`, `kube-prometheus-stack`, `loki`, and `alloy`.
3. **Vagrant 3-Node Topology (`infra/vagrant/`):** Control/web/data Ubuntu 22.04 VMs (`192.168.56.10–12`), isolated SSH key under `/etc/incident-platform/ssh/`, systemd sandboxing (`ProtectHome=yes`), scoped `/etc/sudoers.d/remediator`.
4. **Terraform AWS EKS (`infra/terraform/`):** Private-subnet worker nodes (`map_public_ip_on_launch=false`), KMS envelope encryption + key rotation, VPC Flow Logs, restricted control-plane security group, and offline `mock_provider "aws"` `terraform test` suite (`infra/terraform/tests/eks_hardening.tftest.hcl`).

Further details:
- [Detailed Overview](docs/architecture/overview.md)
- [Security & Safety Architecture](docs/architecture/security-and-safety.md)
- [Honest Feature-Status Matrix](docs/architecture/feature-status-matrix.md)
- [Architectural Decisions & Source Provenance](DECISIONS.md)
