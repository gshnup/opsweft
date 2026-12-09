# OpsWeft Feature & Integration Status Matrix

Every capability in OpsWeft is classified strictly from direct observed execution evidence on this workstation and CI containers.

## Classification Legend

- **VERIFIED LIVE:** Executed end-to-end against real running runtime components (Docker Compose, Kubernetes `kind`, live WSL2 `ollama`, Prometheus, Alertmanager, Alloy, Loki, Grafana, isolated SSH container).
- **VALIDATED LOCALLY:** Validated statically and structurally on local/container tooling (`terraform test` with `mock_provider`, `trivy`, `helm lint`/`template`, `act` Linux container CI, `promtool`, `amtool`, `ansible-playbook --syntax-check`, `ruby -c`, `yamllint`).
- **VERIFIED WITH MOCKS:** Verified through in-process FastAPI `TestClient`, `httpx.MockTransport`, fake executors, or real TCP loopback harness rather than external third-party SaaS credentials.
- **IMPLEMENTED BUT UNVERIFIED:** Code or configuration exists cleanly, awaiting live execution target not yet exercised.
- **CREDENTIAL GATED:** Complete code implemented and verified locally/with loopback mocks; live external execution intentionally blocked pending owner credentials or authorization.
- **BLOCKED:** Live execution prevented by host OS privileges, missing virtualization interop, or non-bypassable UAC constraints.

---

## Matrix

| Capability / Subsystem | Classification | Code / Config Location | Verification Method & Evidence |
|---|---|---|---|
| **FastAPI Ingestion, Scoped Auth & Rate Limit** | **VERIFIED LIVE** | `src/incident_platform/ingestion/routes.py`, `rate_limiter.py`, `config.py` | Live Compose & `kind` webhook ingestion (`202` in `~1–5 ms`), `401`/`403`/`413`/`422`/`429` verified in `test_api_stage1.py`, `test_api_approval_e2e.py` |
| **SQLite WAL Store, Worker Leases & Audit Chain** | **VERIFIED LIVE** | `src/incident_platform/storage/sqlite.py`, `workers/runner.py` | Live Compose container restart mid-inference (`JOB_RECOVERED_FROM_EXPIRED_LEASE`), `kind` PVC persistence across pod deletion, `.backup()`, `verify_audit_chain()` tamper test (`test_sqlite_queue.py`, `test_hardening_regressions.py`) |
| **Operator Console (`/console`) & Approval Listing APIs** | **VERIFIED WITH MOCKS** *(+ Live Compose Check)* | `src/incident_platform/console/*`, `routes.py` (`/api/v1/approvals`, `/api/v1/system/overview`) | Tested end-to-end in `test_operator_console_and_metrics.py` (`TestClient` CSP/MIME/auth/`PENDING_APPROVAL` listing); verified live during `./scripts/demo.ps1` |
| **Profile Collectors (`paymentservice`, `linux-host`)** | **VERIFIED LIVE** | `src/incident_platform/collectors/profiles.py`, `prometheus.py`, `loki.py`, `config/metric_profiles.yaml` | Live Prometheus PromQL + Grafana Alloy -> Loki LogQL queries in Compose & `kind`; `EMPTY`/`UNAVAILABLE`/`NOT_CONFIGURED` unit/regression tests |
| **Grounded AI Diagnosis (`Ollama` + `mistral:7b`)** | **VERIFIED LIVE** | `src/incident_platform/diagnosis/bundler.py`, `llm.py` | Live Compose -> WSL2 `ollama 0.24.0` (`mistral:7b`, `152–244s`), live `0.5s` `ReadTimeout` fallback, live `ConnectError` fallback, plus prompt-injection & parse tests (`test_collectors_and_ai.py`) |
| **Mock / Disabled AI Providers** | **VERIFIED LIVE** *(Mock in Kind)* | `src/incident_platform/diagnosis/llm.py` (`MockInvestigator`, `DisabledInvestigator`) | Live `kind` incident `inc-d40559883bae` (`LLM_PROVIDER=mock`) + unit suite |
| **Deterministic Fail-Closed Policy Engine** | **VERIFIED LIVE** | `src/incident_platform/decision/policy.py` | Live Compose & `kind` decisions + all 10 scenarios (`test_e2e_scenarios.py`, `test_policy_and_remediation.py`) |
| **Bound Single-Use Human Approvals** | **VERIFIED LIVE** | `src/incident_platform/approval/service.py`, `storage/sqlite.py`, `routes.py` | Live isolated SSH Ansible approval recovery in Phase 7 + HTTP `404`/`409`/`410`/`422` tests (`test_api_approval_e2e.py`) |
| **DryRun & Isolated Allowlisted Ansible Execution** | **VERIFIED LIVE** | `src/incident_platform/remediation/executor.py`, `ansible_executor.py`, `playbooks/` | Live `DRY_RUN=true` in Compose & live SSH Ansible container restart of `nginx` (`infra/docker-compose.ansible-test.yml` in Phase 7); inventory & path-escape tests |
| **Closed-Loop Health Verification** | **VERIFIED LIVE** | `src/incident_platform/verification/verifier.py` | Live 2-pass recovery verification after isolated SSH Ansible restart + unit tests (`VERIFIED_RECOVERED`, `PARTIAL_RECOVERY`, `UNKNOWN_TELEMETRY`) |
| **Shadow-Only PyTorch DQN (`weights_only=True`)** | **VALIDATED LOCALLY** | `src/incident_platform/decision/dqn_scorer.py`, `ml/train_dqn.py`, `ml/models/aiops_dqn_v2.pt` | Seeded 100-episode eval (`7849.45` vs baseline `7862.95` -> kept disabled/shadow), SHA-256 + `weights_only=True` + pickle rejection (`test_dqn_safety.py`) |
| **Observability Stack & Six-Panel Grafana Dashboard** | **VERIFIED LIVE** | `infra/prometheus/`, `alertmanager/`, `alloy/config.alloy`, `loki/`, `grafana/.../incident-platform.json` | Live 9-service Compose stack, `4/4` targets `UP`, Alertmanager webhook, Alloy -> Loki logs, Prometheus `promtool`, `amtool`, live Grafana 6-panel dashboard |
| **Local PowerShell & Bash Lifecycle Scripts (`scripts/`)** | **VERIFIED LIVE** *(PS1)* / **VALIDATED LOCALLY** *(SH)* | `scripts/setup.ps1`, `demo.ps1`, `stop.ps1`, `setup.sh`, `demo.sh`, `stop.sh` | Live execution of `setup.ps1`, `demo.ps1`, `stop.ps1` preserving persistent volumes; `bash -n` on `.sh` scripts (`setup.sh` also tested cleanly in WSL2) |
| **Kubernetes + Helm (`kind`) Deployment** | **VERIFIED LIVE** | `infra/k8s/charts/incident-platform/`, `infra/k8s/observability/` | Live 2-node `kind` `v1.31.2`, `helm lint`/`template`, 4 deployed releases, Alloy pod logs -> Loki, live outage `inc-d40559883bae`, PVC survival |
| **Terraform AWS EKS Definitions & Hardening** | **VALIDATED LOCALLY** | `infra/terraform/` (`main.tf`, `variables.tf`, `outputs.tf`, `tests/eks_hardening.tftest.hcl`) | `terraform fmt -check`, `init -backend=false`, `validate`, `terraform test` (`3/3` mock-provider plan tests), `trivy config` (`0` issues); zero `apply`/billing |
| **Vagrant 3-Node Provisioning Topology** | **BLOCKED** *(Live VMs)* / **VALIDATED LOCALLY** *(Configs)* | `infra/vagrant/` (`Vagrantfile`, `ansible/`, `prometheus/`, `alertmanager/`, `systemd/`) | `ruby -c`, `ansible-playbook --syntax-check`, `promtool`, `amtool`, `yamllint` pass; live `vagrant up` blocked on host without Admin Windows Vagrant `.msi` install (`VBoxManage.exe` inside WSL Ruby fails with `ENOEXEC` / `MZ: not found`) |
| **Slack Lifecycle Notifications & Redaction** | **CREDENTIAL GATED** *(External Workspace)* / **VERIFIED WITH MOCKS** *(+ Loopback TCP)* | `src/incident_platform/reporting/slack.py`, `observability/logging.py` | All 7 lifecycle events, `429 Retry-After` retries, `404` fail-fast, `ReadTimeout`, and secret scrubbing tested via `pytest` + live loopback HTTP (`SLACK_ENABLED=false` retained pending owner webhook rotation) |
| **GitHub Actions CI & Remote Release** | **CREDENTIAL GATED** *(Remote Runner)* / **VALIDATED LOCALLY** *(Ubuntu `act`)* | `.github/workflows/ci.yml`, `docs/release/RELEASE_v0.1.0.md` | Verified workflow syntax, `act` dry-run & live Ubuntu container jobs (`lint-and-typecheck`, `test-and-coverage`), and `trivy:0.77.0`; remote push/run awaits owner approval for `github.com/gshnup/opsweft` |
