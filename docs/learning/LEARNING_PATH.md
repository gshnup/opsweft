# OpsWeft Engineering Study Guide & DevOps Learning Path

Designed for a Computer Science graduate transitioning into DevOps / Site Reliability Engineering (SRE). This document maps computer science fundamentals directly to every production-inspired engineering pattern inside **OpsWeft** (`C:\devops-flagship-audit\incident-platform`), preparing a clean structural source for a post-audit engineering handbook.

---

## 1. What OpsWeft Does & Why Every Layer Exists

OpsWeft implements a closed-loop **Incident Intelligence & Verified Remediation** lifecycle:

`OBSERVE -> DETECT -> CORRELATE -> INVESTIGATE -> DECIDE -> APPROVE -> REMEDIATE -> VERIFY -> REPORT`

Each layer exists to eliminate a concrete operational failure mode identified in the two original baseline repositories (`korrelate` and `autonomous-incident-remediation-loop`):

| Failure Mode in Naive Automation | OpsWeft Solution | Key Code / Config |
|---|---|---|
| Lost alerts if API restarts after returning `200`/`202` | Write-ahead SQLite WAL transaction *before* HTTP `202` | `ingestion/routes.py`, `storage/sqlite.py` |
| Missing metrics coerced to `0.0` trigger false restarts | Explicit `OK` / `EMPTY` / `UNAVAILABLE` / `NOT_CONFIGURED` (`is_unknown=True`) | `collectors/prometheus.py`, `decision/policy.py` |
| Untrusted logs hijack LLM prompts | ANSI/control char stripping + `<telemetry_data>` delimiters + confidence cap | `diagnosis/bundler.py`, `diagnosis/llm.py` |
| Slow CPU LLM (`~150–244s`) blocks webhooks or times out jobs | Background worker pool with active lease renewal (`_renew_lease_loop`) | `workers/runner.py`, `workers/orchestrator.py` |
| Worker crash during Ansible execution restarts host twice | `EXECUTE` jobs set `max_attempts=1` + unique `idempotency_key` | `storage/sqlite.py` |
| Ansible exit code `0` assumed equivalent to healthy service | 2-poll Prometheus + Blackbox post-remediation health verification | `verification/verifier.py` |
| Deprecated Promtail or unsafe `weights_only=False` pickle | **Grafana Alloy `v1.5.1`** + clean `weights_only=True` & external SHA-256 check | `infra/alloy/config.alloy`, `decision/dqn_scorer.py` |
| Unauthenticated actor spoofing or replayed approvals | Server-resolved principal from `OPERATOR_TOKENS_JSON` + bound atomic transition | `ingestion/routes.py`, `storage/sqlite.py` |

---

## 2. Recommended Study Order & Prerequisites

1. **HTTP APIs, Auth Scopes & Async Concurrency:** Bearer tokens, constant-time HMAC digests (`hmac.compare_digest`), FastAPI `lifespan`, rate limiting, `asyncio` non-blocking background workers.
2. **Relational Durability & Crash Recovery:** SQLite `WAL` mode, `BEGIN IMMEDIATE` serialization, optimistic vs leased job claiming, idempotency keys, SHA-256 audit hash-chaining.
3. **Observability Architecture:** Prometheus pull scraping, Histograms vs Counters vs Gauges, PromQL `rate()`/`increase()`, Blackbox probing, Alertmanager grouping & `send_resolved`, LogQL + Grafana Alloy relabeling, multi-panel dashboard design without mixing units or conflating alert **severity** with AI **confidence**.
4. **Control Plane Safety & Deterministic vs ML Systems:** Finite state machines (`IncidentStatus`), circuit breakers, cooldown windows, why an empirical RL policy scoring below deterministic rules (`7849.45` vs `7862.95` in `ml/eval_report.json`) stays shadow-only.
5. **Containers, Kubernetes & Infrastructure as Code:** Non-root multi-stage Docker builds, `Recreate` vs `RollingUpdate` on `ReadWriteOnce` PVCs, Pod Security Standards (`restricted`), `NetworkPolicy`, Helm templating, Terraform KMS/VPC isolation with offline `mock_provider` testing, Ansible least-privilege `sudoers` + `systemd` sandboxing.
6. **CI/CD & Secret Hygiene:** Automated linting (`ruff`), static typing (`mypy`), dependency auditing (`pip-audit`), container image scanning (`trivy`), local workflow testing (`act`), and secret redaction.

---

## 3. Core Codebase & Infrastructure Map

### Python Control Plane (`src/incident_platform/`)
- `main.py` — `create_app()`, `lifespan()` starting `SQLiteStore`, syncing metrics, launching `DurableWorkerPool`.
- `config.py` — `Settings` (`pydantic-settings`), `_reject_placeholder_webhook_token()`, `_validate_security_invariants()`, `resolve_operator_principal()`.
- `schemas.py` — `IncidentStatus` (17 states), `CollectionStatus`, `ActionType`, `ExecutionMode`, `ApprovalStatus`, `VerificationOutcome`, `TelemetryBundle`, `DiagnosisOutput`, `RemediationDecision`.
- `ingestion/routes.py` & `rate_limiter.py` — `require_webhook_auth()`, `require_operator_principal()`, `/api/v1/alerts/webhook`, `/api/v1/approvals`, `/api/v1/approvals/{approval_id}/decision`, `/api/v1/incidents`, `/api/v1/system/overview`, `/api/v1/system/circuit-breaker/reset`, `/console`.
- `correlation/service.py` — `normalize_alert_item()`, `CorrelationService.ingest_batch_sync()`.
- `storage/sqlite.py` — `SQLiteStore` (`ingest_firing_alert`, `resolve_matching_incident`, `claim_next_job`, `renew_job_lease`, `recover_abandoned_jobs`, `fail_or_requeue_job`, `create_approval`, `decide_approval`, `expire_overdue_approvals`, `verify_audit_chain`, `prune_retention`, `backup_to`, `list_approvals`, `get_incident_status_counts`).
- `workers/runner.py` & `orchestrator.py` — `DurableWorkerPool` (`_worker_loop`, `_renew_lease_loop`, `_lease_sweeper_loop`), `IncidentOrchestrator` (`_handle_investigate`, `_handle_execute`, `_handle_verify`).
- `collectors/` — `ProfileRegistry.resolve()`, `PrometheusClient` (`query_instant`, `query_range`), `LokiClient.collect()`.
- `diagnosis/` — `ContextBundler.build()`, `sanitize_text()`, `OllamaInvestigator.diagnose()`, `MockInvestigator`, `DisabledInvestigator`, `apply_evidence_grounding()`, `_extract_first_json_object()`.
- `decision/` — `PolicyEngine.evaluate()`, `build_state_vector()`, `DQNScorer._load_safely()`, `DQNScorer.score()`.
- `remediation/` & `verification/` — `validate_execution_request()`, `DryRunExecutor.execute()`, `AnsibleExecutor.execute()`, `HealthVerifier.verify()`.
- `observability/` & `reporting/` — `SecretRedactionFilter`, `redact_secrets()`, `sync_store_metrics()`, `SlackNotifier.notify()`, `build_slack_blocks()`.

### Infrastructure & ML Definitions
- `config/metric_profiles.yaml` & `config/compose_inventory.ini`
- `scripts/setup.ps1`, `demo.ps1`, `stop.ps1` (plus `.sh`)
- `infra/docker-compose.yml` & `infra/docker-compose.ansible-test.yml`
- `infra/prometheus/` (`prometheus.yml`, `alert.rules.yml`), `infra/alertmanager/alertmanager.yml`, `infra/alloy/config.alloy`, `infra/grafana/provisioning/dashboards/incident-platform.json`
- `infra/k8s/charts/incident-platform/` & `infra/k8s/observability/`
- `infra/terraform/` (`main.tf`, `variables.tf`, `outputs.tf`, `tests/eks_hardening.tftest.hcl`)
- `infra/vagrant/` (`Vagrantfile`, `ansible/setup.yml`, `systemd/incident-platform.service`)
- `ml/env/aiops_env.py`, `ml/train_dqn.py`, `ml/models/aiops_dqn_v2.pt`, `ml/eval_report.json`
- `.github/workflows/ci.yml`

---

## 4. End-to-End Execution Path Trace (`WebHttpProbeFailed`)

1. Blackbox Exporter probes `http://mock-web-target/` -> `probe_success{job="blackbox-http"} == 0` for `20s`.
2. Prometheus evaluates `infra/prometheus/alert.rules.yml` and fires `WebHttpProbeFailed` to Alertmanager (`localhost:9093`).
3. Alertmanager posts Bearer-authenticated webhook JSON to `POST /api/v1/alerts/webhook` (`routes.py`).
4. `require_webhook_auth()` validates `WEBHOOK_AUTH_TOKEN` via `hmac.compare_digest`.
5. `CorrelationService.ingest_batch_sync()` normalizes the alert and commits `incidents`, `alert_events`, `job_queue (INVESTIGATE)`, and `audit_events` inside one `BEGIN IMMEDIATE` SQLite transaction before HTTP `202` returns.
6. `DurableWorkerPool` claims the `INVESTIGATE` job with a worker lease and starts `_renew_lease_loop()`.
7. `IncidentOrchestrator._handle_investigate()` resolves `linux-host -> mock-web-target` (`ProfileRegistry`), queries Prometheus + Loki concurrently, and builds a `TelemetryBundle` (`ContextBundler`).
8. `OllamaInvestigator` calls `host.docker.internal:11434` (or `MockInvestigator` / `LLM_UNAVAILABLE` fallback), enforces `apply_evidence_grounding()`, and saves `diagnoses`.
9. `PolicyEngine.evaluate()` verifies `target_up` and `http_probe_success` are known (`is_unknown=False`), selects `ActionType.RESTART_NGINX` (`restart_nginx.yml`), checks cooldown & retry budget, and chooses `DRY_RUN` (`DRY_RUN=true`) or `APPROVAL_REQUIRED` (`DRY_RUN=false`, `AUTO_REMEDIATE=false`).
10. When approved via bound `POST /api/v1/approvals/{id}/decision`, SQLite enqueues `EXECUTE` (`max_attempts=1`); `AnsibleExecutor` runs `--limit mock-web-target` with `shell=False` and enqueues `VERIFY`; `HealthVerifier` confirms 2 consecutive healthy polls before marking `RECOVERED`.

---

## 5. Practical Reproducible Lab Exercises

1. **Lab 1 — Non-Blocking Local Stack & Operator Console:** Run `.\scripts\setup.ps1`, `.\scripts\demo.ps1`, inspect `/console` and Grafana `:3000/d/incident-platform-ops`, then `.\scripts\stop.ps1` and verify volumes stay intact.
2. **Lab 2 — Crash Recovery & Single-Execution Safety:** Read `storage/sqlite.py` (`recover_abandoned_jobs`) and run `.\.venv\Scripts\pytest.exe tests/unit/test_sqlite_queue.py -v` to observe `INVESTIGATE` retry vs `EXECUTE` `max_attempts=1 -> DEAD_LETTER`.
3. **Lab 3 — Fail-Closed Unknown Telemetry:** Inspect `tests/integration/test_e2e_scenarios.py` Scenario 5 (`Prometheus DOWN`) and trace why `PolicyEngine` returns `BLOCK_UNKNOWN_TELEMETRY_TARGET_UP` instead of restarting a host blind.
4. **Lab 4 — Prompt Injection & Evidence Grounding:** Run `.\.venv\Scripts\pytest.exe tests/unit/test_collectors_and_ai.py -v` and inspect `diagnosis/llm.py` `apply_evidence_grounding()`.
5. **Lab 5 — Static Cloud Security Without Cloud Billing:** Run `.\.tools\terraform.exe -chdir=infra/terraform test -no-color` and `.\.tools\trivy.exe config infra/terraform` to test VPC Flow Logs, CIDR validation, and KMS policies offline.
6. **Lab 6 — Local CI Container Execution:** Run `.\.tools\act.exe --dryrun -P ubuntu-latest=catthehacker/ubuntu:act-latest --pull=false` to inspect the 3 CI pipeline stages before code is pushed remotely.

---

## 6. Key DevOps & SRE Interview Concepts Illustrated Here

1. **Why SQLite WAL + Single-Writer vs Multi-Writer Race:** SQLite WAL allows concurrent reads + 1 serialized writer lock; why single-replica `Recreate` is mandatory over `ReadWriteOnce` PVC in Kubernetes (`infra/k8s/charts/incident-platform/templates/deployment.yaml`), and when you migrate to PostgreSQL/Redis.
2. **Why `UNKNOWN != 0.0` in Monitoring & Automation:** Conflating `EMPTY`/`UNAVAILABLE` queries with `0` causes silent destructive remediation during Prometheus outages.
3. **At-Least-Once vs At-Most-Once Queue Semantics:** Why idempotent investigations retry on crash while side-effecting playbooks (`EXECUTE`) use `max_attempts=1` + `idempotency_key` + `DEAD_LETTER`.
4. **Severity vs AI Confidence:** Why an LLM reporting `confidence=low` on a `critical` outage still preserves high severity for escalation rather than masking the incident.
5. **Why Deterministic Rules Retain Authority Over RL:** Empirical evidence (`ml/eval_report.json`: deterministic `7862.95` vs DQN `7849.45`), interpretability, and formal supply-chain `weights_only=True` + SHA-256 defense.
6. **Defense in Depth for Infrastructure Automation:** App Bearer auth scope isolation -> server-side principal lookup -> bound approval params -> immutable playbook allowlist -> inventory allowlist -> `shell=False` subprocess -> least-privilege SSH user -> restricted `/etc/sudoers.d/remediator` -> `HealthVerifier` post-action checks.
