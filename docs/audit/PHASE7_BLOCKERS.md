# Phase 7 — Remaining Blockers, Environment Constraints & Resume Guide

**Assessment Date:** 2026-12-08
**Repository:** `C:\devops-flagship-audit\incident-platform`

---

## 1. Host & Tooling Blockers (Honest Classification)

| Item | Classification | Exact Cause & Evidence |
|---|---|---|
| Terraform Validation & EKS Provisioning (`infra/terraform/`) | **BLOCKED / IMPLEMENTED BUT UNVERIFIED** | `terraform` CLI is absent on both Windows host PATH and WSL2 `Ubuntu-22.04` PATH; no AWS account targeted. |
| Kind / Helm Kubernetes Stack (`infra/k8s/`) | **BLOCKED / IMPLEMENTED BUT UNVERIFIED** | `kind` and `helm` CLIs are absent; `kubectl apply --dry-run=client --validate=false -f infra/k8s/platform/` exited `1` because no Kubernetes API server was running (`couldn't get current server API group list`). YAML parsing passes via `yamllint` & `test_infra_configs.py`. |
| Vagrant Multi-VM & Real `systemd` VM Remediation (`infra/vagrant/`) | **BLOCKED / IMPLEMENTED BUT UNVERIFIED** | `vagrant` and VirtualBox are absent on host; live Ansible SSH remediation was verified against an isolated disposable Debian container (`infra/mock-web-ssh/`) using a scoped `/usr/bin/systemctl` container-init shim for `nginx` rather than full VM `systemd`. |
| Interactive Desktop Chrome DevTools MCP (`browser` agent) | **BLOCKED** | Chrome DevTools MCP could not attach (`DevToolsActivePort` absent because interactive Chrome remote debugging was not enabled by the user). **Workaround used:** Isolated headless Chrome (`--user-data-dir` in scratch directory) captured genuine screenshots of Prometheus, Alertmanager, and Grafana (`docs/assets/*.png`). |
| Live Slack Webhook Delivery | **BLOCKED BY SAFETY POLICY (VERIFIED WITH MOCKS)** | `SLACK_ENABLED=false` by policy because no authorized non-legacy replacement webhook URL is configured; console fallback and HTTP transport are tested via unit/integration tests. |
| High-Concurrency CPU Ollama Latency (`mistral:7b`) | **HOST HARDWARE CONSTRAINT** | Local `mistral:7b` (`4.37 GB`) runs on CPU inside WSL2 (`~4.9 GB` RSS, `240.39s` single prompt completion), exceeding the safe `60s` default `OLLAMA_TIMEOUT_SECONDS`. Keeping `OLLAMA_TIMEOUT_SECONDS=60.0` ensures graceful `LLM_UNAVAILABLE` fallback rather than blocking workers; GPU or smaller quantized model recommended if synchronous local LLM is required in Compose. |
| `torch` Vulnerability Audit Coverage | **PARTIAL (`pip-audit` Skip)** | `pip-audit --skip-editable` reported `No known vulnerabilities found`, skipping editable `incident-platform` and CPU-wheel `torch 2.15.0+cpu` (`Dependency not found on PyPI`). |

---

## 2. Operational Notes for Operator Resumption

1. **Docker Desktop Daemon Lifecycle:**
   - Docker Desktop runs in user space (`docker desktop start --timeout 180` requires `>32s` when initializing or cold-starting WSL2). Ensure Docker Desktop remains open before running `docker compose` commands.
2. **Start Default Safe Stack (`DRY_RUN=true`):**
   ```powershell
   cd C:\devops-flagship-audit\incident-platform
   docker compose --env-file .env -f infra/docker-compose.yml up -d --build
   ```
3. **Optional Isolated Live Ansible Test Override (Disposable Target Only):**
   - Generate ephemeral test keys in `.secrets/ansible_test/` (`ssh-keygen -t ed25519`) and matching `inventory.ini`, then launch:
   ```powershell
   docker compose --env-file .env -f infra/docker-compose.yml -f infra/docker-compose.ansible-test.yml up -d --build
   ```
   - Restore default safe mode afterwards:
   ```powershell
   docker compose --env-file .env -f infra/docker-compose.yml up -d --build
   ```
4. **Stop Compose Stack (Preserving Volumes):**
   ```powershell
   docker compose --env-file .env -f infra/docker-compose.yml down
   ```
