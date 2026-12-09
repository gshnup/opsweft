# OpsWeft GitHub Repository & Release Plan (`v0.1.0`)

## 1. Proposed Repository Metadata

- **Suggested Repository Name:** `opsweft` (target remote: `https://github.com/gshnup/opsweft`, checked `404` on 2026-12-09)
- **Product Tagline:** `Signals in. Verified recovery out.`
- **Repository Description:**
  `OpsWeft — Incident Intelligence & Verified Remediation Platform unifying Alertmanager correlation, Prometheus/Alloy/Loki telemetry, prompt-delimited Ollama diagnosis, deterministic fail-closed policy, bound operator approvals, and allowlisted Ansible recovery.`
- **License:** `MIT` ([LICENSE](../../LICENSE))
- **Suggested GitHub Topics:**
  `opsweft`, `sre`, `devops`, `aioops`, `incident-management`, `fastapi`, `prometheus`, `grafana-alloy`, `loki`, `alertmanager`, `ollama`, `ansible`, `kubernetes`, `helm`, `terraform`, `sqlite`

---

## 2. Pre-Publication Hygiene Checklist

- [x] Zero committed credentials (`.env`, `.secrets/`, `kubeconfig`, `.tools/`, `.terraform/`, `.vagrant/` excluded in `.gitignore`)
- [x] Compromised legacy Slack webhook strictly excluded (`SLACK_ENABLED=false` default)
- [x] `LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `DECISIONS.md` present
- [x] CI pipeline configured in `.github/workflows/ci.yml` (`ruff`, `mypy`, `pytest --cov`, `pip-audit`, `yamllint`, `helm lint`, `docker compose config`, `promtool`, `terraform fmt/validate/test`, `trivy`, Docker builds)

---

## 3. Release Execution Plan (Owner Approval Required)

1. Authenticate GitHub CLI (`gh auth login`) or configure SSH/HTTPS remote permissions.
2. Create the target GitHub repository (private or public per owner decision) without pushing unreviewed scratch files.
3. Add remote and push verified `main` branch:
   ```bash
   git remote add origin https://github.com/<owner>/<repo>.git
   git push -u origin main
   ```
4. Observe `.github/workflows/ci.yml` pass on GitHub-hosted `ubuntu-latest` runners (`lint-and-typecheck`, `test-and-coverage`, `infra-and-security-validation`).
5. Tag and draft the first release (`v0.1.0`) after CI passes:
   ```bash
   git tag -a v0.1.0 -m "Release v0.1.0: Hardened Unified Incident Intelligence & Safe Remediation Platform"
   git push origin v0.1.0
   ```

---

## 4. Draft Release Notes — `v0.1.0`

### Highlights
- **Durable Correlation & SQLite WAL Queue:** Post-commit `202 Accepted` webhook ingestion (`< 5 ms` ACK), leased workers with active heartbeat renewal, exponential backoff, `DEAD_LETTER`, online `.backup()`, and SHA-256 hash-chained `audit_events` (`verify_audit_chain()`).
- **Grounded Observability & Local AI Investigation:** Configurable `config/metric_profiles.yaml`, explicit `OK`/`EMPTY`/`UNAVAILABLE`/`NOT_CONFIGURED` provenance, **Grafana Alloy (`v1.5.1`)** -> Loki log collection, and prompt-delimited Ollama (`mistral:7b`) diagnosis with deterministic low-confidence fallback.
- **Fail-Closed Deterministic Authority & Safe Remediation:** `DRY_RUN=true` default, `UNKNOWN` telemetry blocking, per-target cooldowns & retry caps, global circuit breaker, bound single-use operator approvals (`401`/`403`/`404`/`409`/`410`/`422`), allowlisted `AnsibleExecutor` (`shell=False`), and 2-pass `HealthVerifier`.
- **Deployment Targets:** Reproducible 9-service Docker Compose stack, hardened Kubernetes Helm chart (`infra/k8s/charts/incident-platform/`) validated on `kind`, KMS-encrypted private-subnet Terraform AWS EKS definitions with offline `terraform test` checks, and updated 3-node Vagrant/Ansible/systemd configuration.
- **Slack Block Kit Lifecycle & Security:** Secret-scrubbed notifications across all 7 incident lifecycle events with `429 Retry-After` and exponential backoff retries (`SLACK_ENABLED=false` safe default).
