# Architecture Decisions & Source Provenance

This log records core engineering decisions and source provenance linking back to the two read-only baseline repositories.

---

## 1. Key Architecture Decisions

| ADR | Decision | Summary & Rationale |
|---|---|---|
| **ADR-001** | Modular FastAPI Monolith | Consolidates Korrelate FastAPI and Remediation Loop Flask into one async package (`incident_platform`) with clean module boundaries and single ACID persistence. |
| **ADR-002** | SQLite WAL + Durable Job Queue | Persists incidents, dedup locks, approvals, audit logs, and jobs in SQLite (`WAL`, single serialized writer via `BEGIN IMMEDIATE`), returning `202 Accepted` strictly after commit. |
| **ADR-003** | Configurable Metric Profiles + `UNKNOWN` | Replaces broken `flask_http_request_total` and cross-node averages with `config/metric_profiles.yaml` and explicit `OK / EMPTY / UNAVAILABLE / NOT_CONFIGURED` statuses. |
| **ADR-004** | Grafana Alloy over Promtail | Uses supported **Grafana Alloy** (`v1.5.1` pinned) for log shipping into Loki because Promtail reached end-of-life on March 2, 2026. |
| **ADR-005** | Grounded Advisory LLM | Ollama/Mistral 7B runs behind prompt-injection delimiters, Pydantic schema validation, and a deterministic low-confidence cap when metrics/logs are absent. |
| **ADR-006** | Authoritative Deterministic Policy | Deterministic safety rules, cooldowns, retry caps, `UNKNOWN` blocking, circuit breaker, and human approvals always hold veto power; DQN stays shadow-only. |
| **ADR-007** | Safe PyTorch Loading (`weights_only=True`) | Baseline `aiops_dqn_v2.pth` embeds `numpy.int64` rejected by `weights_only=True`; requires clean re-export + tensor shape check + external `AIOPS_TRUSTED_MODEL_SHA256`. |
| **ADR-008** | Scoped Ansible Executor + 2-Poll Verification | Runs allowlisted playbooks via argument arrays (`shell=False`) with `DRY_RUN=true` default; confirms recovery via Prometheus/Blackbox rather than Ansible exit code `0`. |
| **ADR-009** | Local-First Docker Compose Stack | Full demo runs locally via Docker Compose without cloud billing; `kind`, Vagrant/VirtualBox, and hardened Terraform AWS EKS remain optional modules. |
| **ADR-010** | Dual Storage: SQLite Demo + PostgreSQL Prod | Keeps SQLite WAL for local Compose demos while adding `PostgresStore` (`psycopg_pool`, `FOR UPDATE SKIP LOCKED`, advisory-locked audit hash chain, schema migrations) as mandatory production backend. *(See [ADR-010](docs/architecture/adr/ADR-010-postgresql-production-backend.md))* |
| **ADR-011** | RBAC Roles, Hashed Tokens & Trusted Proxies | Enforces `viewer` / `operator` / `admin` scopes, `pbkdf2_sha256$`/`sha256$` hashed tokens, expiry, server-side revocation, `TRUSTED_PROXIES` IP/HSTS resolution, and origin checks. *(See [ADR-011](docs/architecture/adr/ADR-011-rbac-and-hashed-token-identity.md))* |
| **ADR-012** | Cryptographic Approval Context Binding | Binds approval rows via SHA-256 `context_hash` over canonical decision attributes and blocks stale/superseded approvals atomically. *(See [ADR-012](docs/architecture/adr/ADR-012-approval-context-binding.md))* |
| **ADR-013** | K8s Single-Writer vs Multi-Replica Profiles | Separates single-replica RWO SQLite (`Recreate`) from multi-replica PostgreSQL (`RollingUpdate`, `PodDisruptionBudget`, `startupProbe`, graceful lease release). *(See [ADR-013](docs/architecture/adr/ADR-013-kubernetes-deployment-profiles.md))* |

---

## 2. Source Component Provenance

### Project A — Korrelate (`https://github.com/gshnup/korrelate`, `main` @ `6ae17500d1e6f9c76f54592e59512f78cc4f2038`)

| Source File | Commit SHA | Disposition | Unified Target |
|---|---|---|---|
| `korrelate/main.py` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Refactored / Rewritten | `src/incident_platform/main.py`, `ingestion/routes.py`, `correlation/service.py` |
| `korrelate/clients/prometheus.py` | `da43078912014dea0f109545a85fe982ab31bfea` | Rewritten | `src/incident_platform/collectors/prometheus.py` |
| `korrelate/clients/loki.py` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Adapted | `src/incident_platform/collectors/loki.py` |
| `korrelate/bundler.py` | `da43078912014dea0f109545a85fe982ab31bfea` | Refactored | `src/incident_platform/diagnosis/bundler.py` |
| `korrelate/llm.py` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Refactored | `src/incident_platform/diagnosis/llm.py` |
| `korrelate/notifier.py` | `da43078912014dea0f109545a85fe982ab31bfea` | Refactored | `src/incident_platform/reporting/slack.py` |
| `paymentservice/app.py` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Adapted | `workloads/paymentservice/app.py` |
| `paymentservice/deployment.yaml`, `alert-rule.yaml` | `40a2dcabe9a7f50b6b2f0403af8661105a8a0318` | Adapted | `infra/k8s/workloads/paymentservice/` |
| `kind-config.yaml`, `prometheus-values.yaml`, `loki-values.yaml`, `loki-datasource.yaml` | `40a2dcabe9a7f50b6b2f0403af8661105a8a0318` | Adapted (Promtail replaced with Alloy) | `infra/k8s/` |
| `alertmanager-config.yaml` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Adapted | `infra/alertmanager/`, `infra/k8s/` |
| `infra/main.tf`, `variables.tf`, `outputs.tf` | `6ae17500d1e6f9c76f54592e59512f78cc4f2038` | Hardened (optional) | `infra/terraform/` |
| `.github/workflows/ci.yml`, `tests/test_main.py` | `e443e3226512a2c1ef36bc35a3e07fc94012362a` | Expanded | `.github/workflows/ci.yml`, `tests/` |
| `Dockerfile` | `6ae17500d1e6f9c76f54592e59512f78cc4f2038` | Hardened | `Dockerfile` |

### Project B — Autonomous Incident Remediation Loop (`https://github.com/gshnup/autonomous-incident-remediation-loop`, `main` @ `0bca60acb186e6cc82aca3559bd02ad6aa877179`)

| Source File | Commit SHA | Disposition | Unified Target |
|---|---|---|---|
| `rl-engine/inference/intelligent_webhook.py` (JSON logging) | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Adapted | `src/incident_platform/observability/logging.py` |
| `rl-engine/inference/intelligent_webhook.py` (`ModelHandle`, `QNetwork`) | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Refactored (`weights_only=True` shadow) | `src/incident_platform/decision/dqn_scorer.py` |
| `rl-engine/inference/intelligent_webhook.py` (state builder, Flask handler) | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Rewritten | `decision/features.py`, `remediation/ansible_executor.py` |
| `rl-engine/inference/playbooks/restart_nginx.yml` | `895e963f733ec2d0fb2bbb2d4e51237c4b60b2c0` | Adapted (`state: restarted`) | `src/incident_platform/remediation/playbooks/restart_nginx.yml` |
| `rl-engine/inference/playbooks/restart_node_exporter.yml`, `restart_all_services.yml` | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Adapted (host-scoped `--limit`) | `src/incident_platform/remediation/playbooks/` |
| `prometheus/prometheus.yml`, `alert.rules.yml`, `alertmanager/alertmanager.yml`, `blackbox/blackbox.yml` | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Adapted | `infra/prometheus/`, `infra/alertmanager/`, `infra/blackbox/` |
| `Vagrantfile`, `ansible/inventory.ini`, `ansible/setup.yml`, `systemd/webhook.service` | `443242a9819dcd490eb09d4d48abe47a929d786a` / `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Hardened (`remediator`, SSH, sudoers) | `infra/vagrant/` |
| `rl-engine/training/aiops_env.py`, `train_dqn.py` | `1604b6256747fb1020b9e831da8d34cd835ca7b1` | Refactored (seeded + clean export) | `ml/env/aiops_env.py`, `ml/train_dqn.py` |
| `rl-engine/models/production/aiops_dqn_v2.pth` | `0737934fedfb02e6ed4439d0f9fbf7ac4a4f3ebd` | Replaced by clean re-export | `ml/models/aiops_dqn_v2.pt` |
