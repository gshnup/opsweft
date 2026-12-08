# Unified Incident Intelligence & Automated Remediation Platform

An integrated, safety-first DevOps and SRE platform unifying telemetry correlation, evidence-grounded AI diagnosis, deterministic remediation policies, authenticated human approvals, least-privilege Ansible recovery, and closed-loop post-action verification.

```mermaid
flowchart LR
    M["MONITOR<br/>Prometheus · Blackbox · Grafana Alloy → Loki"] --> D["DETECT<br/>Alertmanager Webhook"]
    D --> I["INGEST & CORRELATE<br/>FastAPI 202 + SQLite WAL Queue"]
    I --> INV["INVESTIGATE<br/>Profile Queries + Delimited Ollama LLM"]
    INV --> DEC["DECIDE<br/>Fail-Closed Policy + Shadow DQN"]
    DEC --> APP["APPROVE<br/>Bound Operator Decision"]
    APP --> REM["REMEDIATE<br/>Allowlisted Ansible / Dry-Run"]
    REM --> VER["VERIFY<br/>Consecutive Health Probes"]
    VER --> REP["REPORT & AUDIT<br/>Slack Block Kit + Hash-Chained Log"]
```

## Key Engineering Guarantees

- **Durable Asynchronous Ingestion:** Alertmanager batches (`firing`, `resolved`, multi-alert) are correlated inside a SQLite WAL transaction before returning HTTP `202 Accepted` (`< 1s` ACK) and enqueuing crash-safe leased jobs.
- **No Unfounded Zeroes or Fake AI Confidence:** Missing or unreachable Prometheus/Loki telemetry retains explicit `EMPTY` / `UNAVAILABLE` / `NOT_CONFIGURED` status (`is_unknown=True`). When telemetry is empty or unavailable, LLM confidence is capped at `low` and automated remediation is blocked fail-closed.
- **Prompt-Injection Defense:** Untrusted log excerpts passed to `Ollama` (`mistral:7b` or `mock`/`disabled`) are fenced inside explicit JSON/text data delimiters with strict system rules forbidding instruction execution from log lines.
- **Deterministic Authority & Shadow-Only RL:** A clean Gymnasium simulation benchmark (120 training episodes, 100-episode seeded evaluation) scored `7849.45` (`99.78%` appropriate action rate) for DQN vs `7862.95` (`100.0%` appropriate, `0.0%` false restart rate) for the deterministic policy baseline (`ml/eval_report.json`). Accordingly, runtime PyTorch scoring remains `disabled` by default and strictly `shadow`-only even when enabled (`weights_only=True` + mandatory external `AIOPS_TRUSTED_MODEL_SHA256`).
- **Bound Single-Use Human Approvals & Single-Execution Safety:** Operator approvals via `POST /api/v1/approvals/{approval_id}/decision` bind `(incident_id, decision_id, requested_action, target_host)` atomically, expire automatically via TTL, cancel cleanly on upstream alert resolution, and enqueue a non-retriable (`max_attempts=1`) `EXECUTE` job.
- **Modern Log Collection (Grafana Alloy):** Replaces EOL Promtail with **Grafana Alloy (`v1.5.1`)** across both Docker Compose and Kubernetes values.

## Repository Layout

| Directory | Purpose |
|---|---|
| `src/incident_platform/` | FastAPI control plane, SQLite WAL store, collectors, LLM bundler, policy engine, approvals, Ansible/DryRun executor, health verifier, Slack reporter |
| `config/` | Configurable `metric_profiles.yaml` for application (`paymentservice`) and infrastructure (`linux-host`) PromQL/LogQL profiles |
| `workloads/paymentservice/` | Fault-injectable HTTP microservice (`/health`, `/metrics`, `/pay`, `/crash`) |
| `ml/` | Leakage-free Gymnasium `AIOpsEnv`, seeded DQN training script (`train_dqn.py`), `weights_only=True` artifact (`aiops_dqn_v2.pt`), and `eval_report.json` |
| `infra/docker-compose.yml` | Local end-to-end observability & platform demonstration stack (Prometheus, Blackbox, Alertmanager, Alloy, Loki, Grafana, host/WSL2 Ollama relay) |
| `infra/k8s/` | Hardened Kind/Kubernetes manifests, Helm chart (`infra/k8s/charts/incident-platform/`), and observability Helm values (Prometheus, Loki, Grafana Alloy) |
| `infra/terraform/` | Hardened optional AWS EKS reference infrastructure (private nodes, KMS secret encryption, VPC Flow Logs, restricted API CIDR) with offline `mock_provider` `terraform test` suite |
| `infra/vagrant/` | Optional 3-VM Linux topology (`control`, `web`, `data`) with least-privilege `remediator` sudoers, isolated inventory allowlist, and systemd sandboxing |
| `tests/` | Unit, security, ML safety, infra validation, and full E2E integration suites |

## Quickstart Options

- **Recommended Local Stack (Docker Compose — Zero Cloud Cost):** See [docs/guides/quickstart-compose.md](docs/guides/quickstart-compose.md).
- **Local Python Dev & Test Suite:**

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate  |  Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pip install --extra-index-url https://download.pytorch.org/whl/cpu ".[ml]"
pytest --cov=incident_platform --cov-report=term-missing
```

## Documentation Index

- [Architecture Overview](docs/architecture/overview.md)
- [Security & Safety Engineering](docs/architecture/security-and-safety.md)
- [Docker Compose Quickstart](docs/guides/quickstart-compose.md)
- [Optional Kubernetes, Vagrant & AWS EKS Targets](docs/guides/optional-k8s-vagrant-aws.md)
- [Backup, Recovery & Circuit Breaker Runbook](docs/guides/backup-and-recovery.md)
- [Troubleshooting Guide](docs/guides/troubleshooting.md)
- [HTTP API Reference](docs/api/openapi-reference.md)
- [Portfolio Evidence & Capture Guide](docs/assets/README.md)

## Security & Scope Disclosure

- Paid AWS infrastructure is **never required** for local demonstrations.
- Real live Slack webhooks, Vagrant VMs, Kubernetes Kind clusters, and Terraform AWS clusters depend on local runtime tools (`docker`, `kind`, `helm`, `vagrant`, `terraform`, `ansible`) and credentials stored strictly outside version control.
- All example tokens and passwords in `.env.example` and `infra/k8s/platform/secret.example.yaml` are non-functional placeholders.

## License

Released under the [MIT License](LICENSE).
