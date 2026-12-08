# Phase 7 — Host Runtime Recovery & Live Demonstration Report

**Report Date:** 2026-12-08
**Repository:** `C:\devops-flagship-audit\incident-platform` (`main`)
**Starting Baseline Commit:** `b339347`
**Protected Baseline Repositories Verified Unmodified:**
- `C:\devops-flagship-audit\korrelate` (`6ae1750`, clean)
- `C:\aiops-remediation-engine` (`0bca60a`, clean with untracked `cursor_code_truth.md` preserved)

---

## 1. Docker Desktop Runtime Recovery Outcome

- **Classification:** **VERIFIED LIVE** (Non-destructive CLI recovery; no UAC bypass, no factory reset, no volume/WSL deletion).
- **Root Cause Identified from Host Diagnostics:**
  - `Docker Desktop.exe` (`4.81.0.232925`) and `WSL2` (`Ubuntu-22.04` + `docker-desktop` v2) were installed cleanly (`C:` `60.94 GB` free, `16,085.4 MB` total physical RAM, user member of `rustbucket\docker-users`).
  - Phase 6 (`RUNTIME_VALIDATION.md`) had run `docker desktop start --timeout 30` on a freshly initialized `docker_data.vhdx`, timing out at 30s while `wsl-bootstrap` was still formatting the ext4 data disk.
  - Furthermore, invoking `docker desktop start` inside a short-lived non-daemon subprocess tears down `Docker Desktop.exe` / `com.docker.backend.exe` when the parent process exits.
- **Recovery Action Taken:**
  - Launched `docker desktop start --timeout 180` inside a persistent background daemon supervisor process (`Wait-Process` on `com.docker.backend` / `Docker Desktop`).
  - Startup completed cleanly in `32s` (`EXIT=0`, `Status: running`).
- **Verified Docker Engine Info:**
  - Server Version: `29.6.1` (`desktop-linux` context, WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`)
  - Linux VM Allocation: `18` CPUs, `8,170,156,032` bytes (`7.609 GiB`) RAM

---

## 2. Environment & Platform Preparation Checks

| Check | Observed Result | Classification |
|---|---|---|
| `docker compose config --services` | `loki`, `prometheus`, `incident-platform`, `alertmanager`, `grafana`, `mock-web-target`, `paymentservice`, `alloy`, `blackbox-exporter` (`9` primary services; `ollama` optional under `local-llm` profile) | **VERIFIED LIVE** |
| `.env` / `.env.example` / `.secrets/webhook_token` | `DRY_RUN=true`, `AUTO_REMEDIATE=false`, `SLACK_ENABLED=false`, `DQN_MODE=disabled`; `.secrets/webhook_token` (`43` bytes, no CR/LF) matches `.env` `WEBHOOK_AUTH_TOKEN` | **VERIFIED LIVE** |
| Persistent Volumes | `infra_incident_data`, `infra_prometheus_data`, `infra_loki_data`, `infra_grafana_data` created and mounted cleanly across container recreates (`20` completed jobs persisted across rebuilds) | **VERIFIED LIVE** |
| `ansible-playbook` in Runtime Container | **Defect Found & Fixed (`P7-01`)**: `Dockerfile` originally ran `/opt/venv/bin/pip install ansible-core 2>/dev/null \|\| true` *before* `COPY --from=builder /opt/venv /opt/venv`. Reordered `COPY --from=builder` before conditional `INSTALL_ANSIBLE`, removed error suppression, pinned `ansible-core>=2.17,<2.19`, and added `/home/appuser/.ssh` + `.ansible/tmp` for non-root `appuser` | **VERIFIED LIVE** |
| `paymentservice` Gunicorn Multi-Worker Metrics | **Defect Found & Fixed (`P7-02`)**: `workloads/paymentservice/Dockerfile` used `--workers 2` with in-process `prometheus_client` `Counter`/`Gauge` without `PROMETHEUS_MULTIPROC_DIR`, causing scrape oscillation. Updated to `--workers 1 --threads 4` (`gthread`) | **VERIFIED LIVE** |
| Least-Privilege Playbook vs Sudoers Mismatch | **Defect Found & Fixed (`P7-03`)**: `infra/vagrant/ansible/setup.yml` grants `remediator` scoped `NOPASSWD: /usr/bin/systemctl restart nginx` / `prometheus-node-exporter`, whereas `restart_*.yml` used play-level `become: true` (requiring `sudo /bin/sh -c python3 ...`). Updated playbooks to `become: false` + `ansible.builtin.command` with `argv: ["sudo", "-n", "/usr/bin/systemctl", "restart", ...]` | **VERIFIED LIVE** |
| Isolated Disposable SSH Target (`infra/mock-web-ssh/`) | Built opt-in `infra/docker-compose.ansible-test.yml` + `infra/mock-web-ssh/` (`debian:bookworm-slim`, `nginx`, `openssh-server`, `python3`, `sudo`, `PermitRootLogin no`, `PasswordAuthentication no`, `UsePAM no`, unlocked pubkey-only `remediator` with `usermod -p '*'`, scoped `sudoers`, minimal `systemctl` shim for `nginx`, `cap_drop: [ALL]` + explicit minimal caps, zero Docker socket on `incident-platform`) | **VERIFIED LIVE** |
| Swept-Expired Approval HTTP Status (`410` vs `409`) | **Defect Found & Fixed (`P7-04`)**: When `DurableWorkerPool` swept overdue approvals to `EXPIRED` before an operator request arrived, `decide_approval()` returned `"conflict"` (`409`) instead of `"expired"` (`410 Gone`). Added explicit `EXPIRED` check returning `410 Gone` (`test_phase7_swept_expired_approval_returns_expired_not_conflict`) | **VERIFIED LIVE** |

---

## 3. Running Containers, Resource Usage & Health

Measured via `docker stats --no-stream` while the full 9-container stack was active (and in the isolated `ansible-test` configuration):

| Container | Image | Health / Status | Mem Usage (`ansible-test`) | CPU % |
|---|---|---|---|---|
| `incident-platform` | `infra-incident-platform` | `healthy` (`GET /readyz` `200 OK`) | `58.71 MiB` (`49.32 MiB` default `DRY_RUN=true`) | `0.60%` |
| `prometheus` | `prom/prometheus:v3.0.1` | `healthy` (`/-/healthy` `200 OK`) | `45.48 MiB` | `0.03%` |
| `alertmanager` | `prom/alertmanager:v0.27.0` | `running` (`cluster=ready`) | `14.52 MiB` | `0.10%` |
| `loki` | `grafana/loki:3.3.2` | `healthy` (`/ready` `200 OK`) | `60.70 MiB` | `0.57%` |
| `alloy` | `grafana/alloy:v1.5.1` | `running` (no Promtail in stack) | `53.28 MiB` | `0.34%` |
| `grafana` | `grafana/grafana:11.4.0` | `running` (`/api/health` `database=ok`) | `55.59 MiB` | `0.06%` |
| `paymentservice` | `infra-paymentservice` | `healthy` (`/health` `200 OK`) | `33.27 MiB` | `0.03%` |
| `blackbox-exporter` | `prom/blackbox-exporter:v0.25.0` | `running` | `13.36 MiB` | `0.20%` |
| `mock-web-target` | `nginx:1.27-alpine` (default) / `incident-platform-mock-web-ssh:local` (Step 7) | `healthy` (`http://127.0.0.1:8080/` `200`) | `17.89 MiB` (`14.01 MiB` alpine) | `0.03%` |

Total container memory footprint across all 9 running services: **`~303 MiB`** (default `DRY_RUN=true`) / **`~353 MiB`** (`ansible-test` active).

---

## 4. Observability Validation Results (**VERIFIED LIVE**)

- **Prometheus (`http://127.0.0.1:9090`):**
  - `4/4` active scrape targets `up`: `blackbox-http`, `incident-platform`, `paymentservice`, `prometheus`.
  - `3/3` alert rules loaded and evaluated (`health: ok`): `PaymentServiceHighErrorRate`, `WebHttpProbeFailed`, `HighCPUUsage`.
  - `promtool check config` and `promtool check rules` exited `0` via `prom/prometheus:v3.0.1`.
- **Alertmanager (`http://127.0.0.1:9093`):**
  - Cluster `ready`; delivered signed Bearer webhook notifications (`firing` and `send_resolved: true`) to `http://incident-platform:8000/api/v1/alerts/webhook`.
- **Loki & Grafana Alloy (`http://127.0.0.1:3100`):**
  - Loki `/ready` returned `ready`; labels `['container', 'service', 'service_name']` populated automatically by `grafana/alloy:v1.5.1`.
  - Query `{service="paymentservice"}` returned live JSON access/error logs (`Payment success`, `Payment gateway timeout after 30s`); `incident-platform` collected `50` real Loki error logs in Scenario A.
- **Grafana (`http://127.0.0.1:3000`):**
  - Both datasources (`Prometheus` and `Loki`) passed `/api/datasources/uid/{uid}/health` (`OK`).
  - Provisioned dashboard `Incident Platform Operations` (`uid=incident-platform-ops`) rendered non-empty live series across **all 6 panels** (`Service Availability`, `Alertmanager Webhooks by Outcome`, `Job Queue Depth & Circuit Breaker`, `Webhook ACK Latency p95`, `Remediation Executions & Verification Outcomes`, `PaymentService Error Rate & Requests`).
  - Measured webhook ACK latency p95 in Grafana: `~0.0047s` (`< 5 ms`).

---

## 5. Live Ansible & Local AI Inference Results

- **Live Ansible Execution (`AnsibleExecutor` -> `ansible-core 2.18.20` -> OpenSSH -> `mock-web-target`):** **VERIFIED LIVE** (strictly against isolated disposable `mock-web-target` under opt-in `infra/docker-compose.ansible-test.yml`; default stack remains `DRY_RUN=true`).
  - Container security posture verified via `docker inspect`: `incident-platform` runs as `appuser` (`CapDrop=[ALL]`, `SecurityOpt=[no-new-privileges:true]`, zero Docker socket); `mock-web-target` runs non-privileged (`Privileged=false`, `CapDrop=[ALL]`, minimal explicit caps, `PermitRootLogin no`, `PasswordAuthentication no`, `UsePAM no`).
  - Least-privilege `sudo` verified inside `mock-web-target`: `sudo -n /usr/bin/systemctl status nginx` succeeded (`0`), `sudo -n id` rejected.
  - Note on PTY/Pipelining: OpenSSH PTY allocation (`ssh -tt`) fails inside a `cap_drop: ALL` target container due to audit/PAM session restrictions; `ANSIBLE_PIPELINING: "true"` in `infra/docker-compose.ansible-test.yml` enabled clean execution (`ok=3 changed=1 unreachable=0 failed=0`, `duration=1.78s`).
- **Optional Local AI Inference (`Ollama` `mistral:7b`):** **VERIFIED LIVE** (existing local model in WSL2 `Ubuntu-22.04`, `4.37 GB` `Q4_K_M`, zero model downloads).
  - Real Scenario A `TelemetryBundle` (`error_rate=0.352719`, `50` Loki `PaymentProcessingError` logs):
    - `MockInvestigator`: `0.001s`, `status=OK`, `confidence=medium`, `evidence_grounded=True`.
    - `OllamaInvestigator` (`mistral:7b`, CPU): `240.381s` (`4m`), `status=OK`, `confidence=high`, `evidence_grounded=True`; root cause accurately cited `35.27%` error rate and `50` `PaymentProcessingError` occurrences while cleanly separating `confirmed_evidence` from `inferred_hypothesis`.
  - Operational insight: CPU-only `mistral:7b` (`~4.9 GB` RSS) exceeded default `60s` (`OLLAMA_TIMEOUT_SECONDS`) and `120s` timeouts during multi-prompt load (`500` on client disconnect at `116s–117s`), proving why `.env.example` keeps `60s` timeout + deterministic `LLM_UNAVAILABLE` fallback rather than blocking incident response.

---

## 6. Evidence Screenshots Collected

Genuine local screenshots saved in `docs/assets/` (verified via image inspection):
1. [prometheus-targets-up.png](file:///C:/devops-flagship-audit/incident-platform/docs/assets/prometheus-targets-up.png) — All `4/4` Prometheus targets `UP`.
2. [prometheus-alert-firing.png](file:///C:/devops-flagship-audit/incident-platform/docs/assets/prometheus-alert-firing.png) — Live `WebHttpProbeFailed` `FIRING (1)` in Prometheus `/alerts`.
3. [alertmanager-alert-firing.png](file:///C:/devops-flagship-audit/incident-platform/docs/assets/alertmanager-alert-firing.png) — Live Alertmanager active alert routed to `incident-platform-webhook`.
4. [grafana-operations-recovery.png](file:///C:/devops-flagship-audit/incident-platform/docs/assets/grafana-operations-recovery.png) — Grafana `Incident Platform Operations` dashboard showing real outage spikes, webhook outcomes, queue completion, Ansible/DryRun executions, verification outcomes, and recovery across all `6` panels.

---

## 7. Final Verification Matrix (Post-Final-Code-Edit)

| Check | Command | Exit Code | Result & Classification |
|---|---|---|---|
| Formatting | `ruff format --check src tests ml workloads` | `0` | `57 files already formatted` (**VERIFIED LIVE**) |
| Linting | `ruff check src tests ml workloads` | `0` | `All checks passed!` (**VERIFIED LIVE**) |
| Type Checking | `mypy src ml` | `0` | `Success: no issues found in 41 source files` (**VERIFIED LIVE**) |
| Test Suite & Coverage | `pytest --cov=incident_platform --cov-report=term-missing --cov-fail-under=80 -q` | `0` | `47 passed in 11.21s`, **`93.62%`** coverage (**VERIFIED WITH MOCKS** / integration) |
| Dependency Vuln Audit | `pip-audit --skip-editable` | `0` | `No known vulnerabilities found` (editable pkg & `torch 2.15.0+cpu` skipped) (**VERIFIED LIVE**) |
| YAML Validation | `yamllint -c .yamllint.yml .github/workflows config infra src/incident_platform/remediation/playbooks` | `0` | `0` errors (`2` existing line-length warnings on PromQL templates) (**VERIFIED LIVE**) |
| Compose Validation | `docker compose --env-file .env.example -f infra/docker-compose.yml config -q` (+ `-f infra/docker-compose.ansible-test.yml`) | `0` | Both Compose graphs valid (**VERIFIED LIVE**) |
| Docker Builds | `docker build -q .` + `docker build -q workloads/paymentservice` + Compose `INSTALL_ANSIBLE=true` build | `0` | All images built cleanly (**VERIFIED LIVE**) |
| Prometheus Syntax | `docker run --rm --entrypoint promtool ... check config` & `check rules` | `0` | `prometheus.yml` valid; `3` rules valid (**VERIFIED LIVE**) |
| Ansible Syntax | `ansible-playbook --syntax-check` (both inside runner container & WSL2 `2.10.8`) | `0` | All `3` playbooks valid (**VERIFIED LIVE**) |
| Secret Scan | `git grep -nE ... -- . ":!.env*" ":!.secrets/*" ":!docs/audit/*"` | `0` | Only synthetic test fixtures in unit tests; zero real secrets (**VERIFIED LIVE**) |
| Kubernetes Dry-Run | `kubectl apply --dry-run=client --validate=false -f infra/k8s/platform/` | `1` | Offline validation without API server failed discovery (`kind`/`helm` absent; **BLOCKED**) |
| Terraform / Vagrant | Host CLI check (`terraform`, `vagrant`) | N/A | CLIs absent on host & WSL2 (**IMPLEMENTED BUT UNVERIFIED** / **BLOCKED**) |
