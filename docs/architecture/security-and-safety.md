# OpsWeft Security & Safety Architecture

Every integration point from the baseline Korrelate and Autonomous Incident Remediation Loop audit was redesigned under fail-closed security controls inside `C:\devops-flagship-audit\incident-platform`.

## Remediation & Safety Guardrails

1. **Dry-Run by Default (`DRY_RUN=true`, `AUTO_REMEDIATE=false`)**
   - Live infrastructure mutations require explicitly setting `DRY_RUN=false` and passing either `AUTO_REMEDIATE=true` (for explicitly allowed safe actions) or an authenticated operator approval.
2. **Fail-Closed on Unknown Telemetry**
   - If Prometheus is unreachable, times out, returns HTTP 5xx, or returns an empty series for required health probes, `PolicyEngine` refuses automatic restarts and routes to `ESCALATE_HUMAN` (`SUPPRESSED` -> `ESCALATED`) with explicit missing-signal context.
3. **Cooldown, Retry Budget & Circuit Breaker**
   - Per-target cooldown (`COOLDOWN_SECONDS=300` default) and windowed retry budgets (`MAX_RETRIES_PER_WINDOW=2` within `RETRY_WINDOW_SECONDS=1800`) stop restart loops.
   - Repeated remediation/verification failures trip the persistent SQLite global circuit breaker (`CIRCUIT_BREAKER_THRESHOLD=3`), blocking all new automated and approval-queued executions until reset via `POST /api/v1/system/circuit-breaker/reset`.
4. **No Double Execution on Worker Crash**
   - `EXECUTE` jobs carry `idempotency_key` (`execute:{decision_id}:{target_host}`) and `max_attempts=1`. Lease recovery transitions abandoned `EXECUTE` jobs directly to `DEAD_LETTER` and escalates the incident.
5. **Allowlisted Least-Privilege Ansible**
   - `AnsibleExecutor` validates target hostnames (`^[a-zA-Z0-9._-]+$`, resolving `ANSIBLE_INVENTORY_PATH` without shell interpolation) and restricts playbooks strictly to `ALLOWED_PLAYBOOKS` (`restart_nginx.yml`, `restart_node_exporter.yml`, `restart_all_services.yml`).
   - Managed VMs (`infra/vagrant/ansible/setup.yml`) use a dedicated `remediator` user with scoped `/etc/sudoers.d/remediator` entries permitting only specific `systemctl restart/status` commands on `nginx` and `prometheus-node-exporter` (no `NOPASSWD: ALL` or root SSH).

## Authentication & Secret Management

- **Separate Scoped Bearer Tokens:** Webhook ingestion uses `WEBHOOK_AUTH_TOKEN`; incident/approval inspection (`/api/v1/incidents`, `/api/v1/approvals`, `/api/v1/system/overview`), approvals, and circuit-breaker resets require a distinct token mapped in `OPERATOR_TOKENS_JSON` to an operator identity (`hmac.compare_digest` constant-time comparison). Cross-scope tokens return `403 Forbidden`; missing/invalid credentials return `401 Unauthorized`.
- **CSP-Hardened Operator Console (`GET /console`):** Serves static HTML/CSS/JS with zero inline scripts (`script-src 'self'`), DOM-safe `textContent` updates, in-memory token entry, and zero unauthenticated incident data exposure.
- **Server-Side Operator Attribution & Binding:** Approvals derive principal identity from server token configuration—never trusted JSON fields—and validate `(incident_id, decision_id, requested_action, target_host)` atomically (`422` on mismatch, `409` on replay, `410` on expiry).
- **Redacted Logging & Disabled Default Slack:** `SecretRedactionFilter` masks Slack webhook URLs (`hooks.slack.com/services/...`), Bearer tokens, and Authorization headers across all log streams. `SLACK_ENABLED` defaults to `false` (console fallback), never retaining legacy exposed webhook URLs.
- **Configuration Validation:** Production mode (`APP_ENV=production`) refuses startup if placeholder secrets or empty tokens remain configured.

## AI & Machine Learning Supply-Chain Controls

- **Zero Arbitrary `pickle` Deserialization:** `DQNScorer` strictly rejects checkpoints unless `DQN_MODE=shadow`, `AIOPS_TRUSTED_MODEL_SHA256` matches the file's SHA-256 digest (`hmac.compare_digest`), PyTorch loads with `weights_only=True`, and every tensor key/shape matches `EXPECTED_TENSOR_SHAPES`. Untrusted NumPy/pickle checkpoints fail verification (`tests/unit/test_dqn_safety.py`).
- **Empirical Justification for Shadow-Only ML:** In clean non-leaky synthetic evaluations (`ml/eval_report.json`), the trained DQN (`7849.45` mean reward) did **not** exceed the deterministic rule baseline (`7862.95` mean reward, `100.0%` appropriate action rate). Therefore, the ML scorer is never permitted execution authority.
- **LLM Prompt-Injection Hardening:** Untrusted container/application logs are normalized, length-bounded (`max 250` chars/line via `sanitize_text`), stripped of ANSI/control characters, and placed exclusively inside `<telemetry_data>` fenced blocks.

## Infrastructure Hardening Summary

- **Containers:** Multi-stage Docker image running as non-root `appuser` (`uid 10001`). Grafana admin password uses Compose variable interpolation with `.env` rather than hardcoded defaults.
- **Kubernetes:** Restricted Pod Security labels (`pod-security.kubernetes.io/enforce: restricted`), `NetworkPolicy` ingress/egress scoping, single-writer `Recreate` deployment over `ReadWriteOnce` PVC for SQLite WAL safety, and Helm/Secret references instead of plaintext manifests.
- **Terraform (AWS EKS):** Worker nodes placed exclusively in private subnets (`map_public_ip_on_launch=false`), KMS envelope encryption on Kubernetes Secrets with key rotation enabled, and variable validation blocking `0.0.0.0/0` in `allowed_eks_cidr_blocks`.
