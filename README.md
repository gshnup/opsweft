<p align="left">
  <img src="docs/brand/logo.svg" alt="OpsWeft — Signals in. Verified recovery out." width="420">
</p>

# OpsWeft — Incident Intelligence & Verified Remediation Platform

**Signals in. Verified recovery out.**

OpsWeft is a modular incident intelligence and controlled remediation platform that connects infrastructure observability, evidence-grounded AI synthesis, deterministic safety policies, authenticated human approval, least-privilege Ansible automation, and consecutive-poll recovery verification into one auditable operational lifecycle.

```mermaid
flowchart LR
    OBS["OBSERVE - Prometheus, Blackbox, Alloy to Loki"] --> DET["DETECT - Alertmanager Webhook"]
    DET --> COR["CORRELATE - FastAPI 202 + SQLite WAL"]
    COR --> INV["INVESTIGATE - Profiles + Delimited LLM"]
    INV --> DEC["DECIDE - Fail-Closed Policy + Shadow DQN"]
    DEC --> APP["APPROVE - Bound Single-Use Decision"]
    APP --> REM["REMEDIATE - DryRun or Allowlisted Ansible"]
    REM --> VER["VERIFY - Consecutive Health Polls"]
    VER --> REP["REPORT - Slack Block Kit + Hash-Chained Audit"]
```

---

## Key Engineering Guarantees

- **Durable Asynchronous Ingestion:** Alertmanager batches (`firing`, `resolved`, multi-alert) are correlated inside a serialized SQLite WAL transaction before returning HTTP `202 Accepted` (`< 5 ms` ACK) and enqueuing lease-backed jobs.
- **No Unfounded Zeroes or Inflated AI Confidence:** Missing or unreachable Prometheus/Loki telemetry retains explicit `EMPTY`, `UNAVAILABLE`, or `NOT_CONFIGURED` status (`is_unknown=True`). Absent telemetry forces LLM confidence to `low` (`evidence_grounded=False`) and blocks automated restarts fail-closed.
- **Alert Severity != AI Confidence:** Operational dashboards, Slack blocks, and `/console` keep incident `severity` (`critical` / `warning` / `info`) strictly separate from AI diagnosis `confidence` (`high` / `medium` / `low`).
- **Prompt-Injection Defense:** Untrusted log lines are stripped of ANSI/control bytes (`sanitize_text`) and wrapped exclusively inside `<telemetry_data>` delimiters with explicit data-only instructions.
- **Deterministic Authority & Shadow-Only RL:** In seeded non-leaky synthetic evaluations (`ml/eval_report.json`, 100 episodes), DQN scored `7849.45` (`99.78%` appropriate) below the deterministic baseline `7862.95` (`100.0%` appropriate, `0.0%` false restarts). Therefore PyTorch DQN remains `disabled` by default, shadow-only when enabled, and restricted to `weights_only=True` with external `AIOPS_TRUSTED_MODEL_SHA256`.
- **Bound Single-Use Approvals & Crash-Safe Execution:** Operator decisions (`POST /api/v1/approvals/{approval_id}/decision`) derive operator identity server-side from `OPERATOR_TOKENS_JSON`, bind `(incident_id, decision_id, requested_action, target_host)` atomically, expire on TTL, cancel cleanly on alert resolution, and enqueue non-retriable `EXECUTE` jobs (`max_attempts=1`).
- **Modern Log Collection (`Grafana Alloy v1.5.1`):** Replaces EOL Promtail across Compose and Kubernetes deployments.

---

## Quickstart (Local Docker Compose — Zero Cloud Cost)

### Windows 11 PowerShell

```powershell
cd C:\devops-flagship-audit\incident-platform

# 1. Check tooling & Docker, initialize .env and .secrets/ safely (never prints secrets)
.\scripts\setup.ps1

# 2. Launch Compose stack in safe DRY_RUN=true mode + run synthetic outage demo
.\scripts\demo.ps1

# 3. Stop containers gracefully while preserving persistent SQLite/Prometheus/Loki/Grafana volumes
.\scripts\stop.ps1
```

### Linux / WSL2 Bash

```bash
./scripts/setup.sh
./scripts/demo.sh
./scripts/stop.sh
```

Once running:
- **OpsWeft Operator Console:** `http://localhost:8000/console` *(enter token from `.secrets/operator_tokens.json` in memory)*
- **OpenAPI / Swagger UI:** `http://localhost:8000/docs`
- **Grafana Six-Panel Dashboard (`OpsWeft — Incident Intelligence & Verification Overview`):** `http://localhost:3000/d/incident-platform-ops`
- **Prometheus & Alertmanager:** `http://localhost:9090` · `http://localhost:9093`

### Local Python Development & Test Suite

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pip install --extra-index-url https://download.pytorch.org/whl/cpu ".[ml]"
pytest --cov=incident_platform --cov-report=term-missing --cov-fail-under=80
```

---

## Feature & Validation Posture

| Area | Honest Status | Summary |
|---|---|---|
| **Control Plane, SQLite WAL, Policy, Verifier, Compose & WSL2 Ollama (`mistral:7b`)** | **VERIFIED LIVE** | Full 9-service Compose stack, non-blocking webhooks, live CPU `mistral:7b` investigations (`~152–244s`), mid-flight container restart recovery, live timeout/unavailable fallbacks, isolated SSH Ansible recovery, and live UI captures |
| **Kubernetes (`kind` `v1.31.2`) + Helm Chart** | **VERIFIED LIVE** | `infra/k8s/charts/incident-platform/` deployed alongside `kube-prometheus-stack`, `loki`, and `alloy` under `restricted` PSS, PVC durability across Pod deletion, live `paymentservice` outage |
| **Terraform AWS EKS (`infra/terraform/`)** | **VALIDATED LOCALLY** | Hardened private subnets, KMS logs/secrets, VPC Flow Logs; `terraform fmt`, `validate`, `terraform test` (`3/3` `mock_provider "aws"`), and `trivy config` (`0` findings); zero `apply`/billing |
| **GitHub Actions CI (`.github/workflows/ci.yml`, `release.yml`)** | **VERIFIED LIVE** *(Hosted CI)* | Public repository [`gshnup/opsweft`](https://github.com/gshnup/opsweft); hosted `ci.yml` (`lint-and-typecheck`, `test-and-coverage` with Postgres + OSV, `infra-and-security-validation` with Helm/Compose/Terraform/Trivy/SBOM) and `release.yml` (`workflow_dispatch` build + Trivy + `attest-build-provenance`) passed on GitHub Actions |
| **Slack Lifecycle Notifications** | **CREDENTIAL GATED** *(External)* / **VERIFIED WITH MOCKS** *(+ Loopback TCP)* | All 7 Block Kit lifecycle events, `429 Retry-After` retries, `404` fail-fast, and secret redaction tested; live Slack stays disabled until owner rotates legacy webhook |
| **Vagrant 3-Node Topology (`infra/vagrant/`)** | **BLOCKED** *(Live VM Boot)* / **VALIDATED LOCALLY** *(Configs)* | Fixed synced folders, SSH `/etc/incident-platform/ssh/` trust, split inventories, Prometheus/Alertmanager/systemd configs (`ruby -c`, `ansible-playbook`, `promtool`, `amtool` pass); live `vagrant up` blocked on non-admin host lacking Windows `vagrant.exe` & working `WSLInterop` |

See [docs/architecture/feature-status-matrix.md](docs/architecture/feature-status-matrix.md) and [OPSWEFT_FINALIZATION_REPORT.md](OPSWEFT_FINALIZATION_REPORT.md) for complete evidence.

---

## Documentation Map

- [ARCHITECTURE.md](ARCHITECTURE.md) — Consolidated system architecture, state machine & symbol traceability
- [docs/architecture/PRODUCTION_READINESS_GAP_ASSESSMENT.md](docs/architecture/PRODUCTION_READINESS_GAP_ASSESSMENT.md) — Production capability matrix & ADRs ([ADR-010..013](docs/architecture/adr/))
- [docs/architecture/THREAT_MODEL.md](docs/architecture/THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [docs/architecture/security-and-safety.md](docs/architecture/security-and-safety.md) — RBAC, hashed tokens, proxy/TLS controls, threat model & safety policy
- [docs/guides/PRODUCTION_DEPLOYMENT.md](docs/guides/PRODUCTION_DEPLOYMENT.md) — External Multi-AZ RDS PostgreSQL architecture, secrets contract, Helm `values-prod.yaml` & upgrade/rollback steps
- [docs/operations/OPERATIONS_RUNBOOK.md](docs/operations/OPERATIONS_RUNBOOK.md) · [docs/operations/runbook.md](docs/operations/runbook.md) — SLOs, alert playbooks, token revocation & Day-2 operational commands
- [docs/operations/BACKUP_RESTORE.md](docs/operations/BACKUP_RESTORE.md) · [docs/guides/backup-and-recovery.md](docs/guides/backup-and-recovery.md) — Verified PostgreSQL & SQLite online backup/restore procedures
- [docs/audit/PRODUCTION_READINESS_REPORT.md](docs/audit/PRODUCTION_READINESS_REPORT.md) — Production readiness evidence, scan results, local `kind` verification & gated prerequisites
- [docs/architecture/feature-status-matrix.md](docs/architecture/feature-status-matrix.md) — Honest feature classification matrix
- [docs/development/developer-guide.md](docs/development/developer-guide.md) — Contributor onboarding, profile additions & CI gates
- [docs/learning/LEARNING_PATH.md](docs/learning/LEARNING_PATH.md) — CS-to-DevOps study guide, labs & SRE interview concepts
- [docs/guides/quickstart-compose.md](docs/guides/quickstart-compose.md) & [docs/guides/optional-k8s-vagrant-aws.md](docs/guides/optional-k8s-vagrant-aws.md)
- [docs/api/openapi-reference.md](docs/api/openapi-reference.md) — REST endpoints & payload contracts
- [docs/brand/identity.md](docs/brand/identity.md) & [docs/assets/README.md](docs/assets/README.md) — Visual assets, screenshots & 2.5-minute demo script
- [DECISIONS.md](DECISIONS.md) · [MILESTONES.md](MILESTONES.md) · [BUILD_PROGRESS.md](BUILD_PROGRESS.md)

---

## Repository & Security Disclosure

- Internal Python package (`incident_platform`), API routes, DB tables, and Prometheus metric prefixes (`incident_*`) are retained intentionally for backwards compatibility.
- Paid cloud infrastructure (`terraform apply`) is **never required** for local verification.
- Never commit `.env`, `.secrets/`, SQLite databases, or SSH keys.

Released under the [MIT License](LICENSE).
