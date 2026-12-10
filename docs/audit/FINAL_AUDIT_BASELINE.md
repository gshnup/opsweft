# OpsWeft — Independent Final Audit Baseline

**Audit Date:** 2026-12-09
**Auditor Role:** Independent Principal Engineer
**Target Repository:** `C:\devops-flagship-audit\incident-platform`
**Expected Baseline Commit:** `5c1f2d8`

---

## 1. Git HEAD, History & Working-Tree Verification

| Check | Observed Value |
|---|---|
| Branch | `main` |
| Exact Starting `HEAD` Commit | `5c1f2d8` (`docs(opsweft): add pre-audit OPSWEFT_FINALIZATION_REPORT`) |
| Prior Consolidation Commit | `6a1bcc4` (`feat(opsweft): consolidate product identity, operator console, scripts, dashboard, and docs`) |
| Tracked Working Tree (`git status`) | `nothing to commit, working tree clean` (`187` tracked files, zero pre-existing uncommitted tracked changes) |
| Git Remotes (`git remote -v`) | Empty (no remote configured; local repository only) |
| Gitignored Local Runtime State | `.env` (non-empty local config, `SLACK_ENABLED=false`, `SLACK_WEBHOOK_URL` length `0`), `.secrets/` (`webhook_token`, `operator_tokens.json`, `ansible_test/`), `.venv/`, `.tools/` (`act.exe`, `helm.exe`, `kind.exe`, `terraform.exe`, `trivy.exe`), `infra/terraform/.terraform/` & `.terraform.lock.hcl`, `infra/vagrant/.vagrant/`, `.coverage`, `*.egg-info/`, caches |

### Protected Original Repositories (Untouched at Baseline)

| Repository / Reference | Starting Commit | Baseline Working Tree |
|---|---|---|
| `C:\devops-flagship-audit\korrelate` | `6ae1750` (`release: Korrelate v1.0 - AI-powered incident investigation engine`) | Clean (`git status --short` empty) |
| `C:\aiops-remediation-engine` | `0bca60a` (`Merge feature/cost-sla-engine: DQN-based autonomous remediation engine v2`) | Clean tracked tree; pre-existing untracked `cursor_code_truth.md` preserved |
| `C:\devops-flagship-audit\phase-1-blueprint\` | N/A | Read-only reference preserved |

---

## 2. Host Tooling & Runtime Inventory at Baseline

| Component | Baseline State | Notes |
|---|---|---|
| OS | Windows 11 (`10.0.26300.0`) | Host workstation |
| Python Virtualenv | `.venv` (`Python 3.13.12`) | `pytest`, `ruff`, `mypy`, `pip-audit`, `yamllint`, `uvicorn` installed |
| Project-Local `.tools/` | Present (gitignored) | `act.exe`, `helm.exe`, `kind.exe`, `terraform.exe`, `trivy.exe` |
| Docker CLI (`docker.exe`) | Installed (`C:\Program Files\Docker\Docker\resources\bin\docker.exe`) | Daemon stopped at baseline (`dockerDesktopLinuxEngine` named pipe absent) |
| Kubernetes CLI (`kubectl.exe`) | Installed | No active cluster checked at baseline |
| WSL2 | `Ubuntu-22.04` (`Stopped`), `docker-desktop` (`Stopped`) | WSL version 2 |
| Oracle VirtualBox | `VBoxManage.exe` present (`C:\Program Files\Oracle\VirtualBox\`) | `vagrant.exe` missing on Windows host PATH |
| Absent Security/Ops CLIs | `gitleaks`, `bandit`, `semgrep`, `vagrant`, `ansible-playbook`, `ollama` | Missing on Windows host PATH |

---

## 3. Pre-Change Read-Only Baseline Verification Gates

Executed directly on unmodified `5c1f2d8`:

| Gate | Command | Exit Code | Observed Output |
|---|---|---|---|
| Formatting | `.\.venv\Scripts\ruff.exe format --check src tests ml workloads` | `0` | `59 files already formatted` |
| Linting | `.\.venv\Scripts\ruff.exe check src tests ml workloads` | `0` | `All checks passed!` |
| Static Typing | `.\.venv\Scripts\mypy.exe src ml` | `0` | `Success: no issues found in 42 source files` |
| Test Suite & Coverage | `.\.venv\Scripts\pytest.exe --cov=incident_platform --cov-report=term-missing --cov-fail-under=80 -q` | `0` | `51 passed, 1 warning in 11.12s`, `93.79%` (`2,288` stmts, `142` missed) |
| Dependency Audit | `.\.venv\Scripts\pip-audit.exe --skip-editable --timeout 60` | `0` | `No known vulnerabilities found` *(skipped editable `incident-platform` and `torch 2.15.0+cpu`)* |
| YAML Validation | `.\.venv\Scripts\yamllint.exe -c .yamllint.yml config infra src/incident_platform/remediation/playbooks .github/workflows` | `0` | `0` errors (`3` line-length warnings on PromQL expressions) |
| Helm Lint | `.\.tools\helm.exe lint .\infra\k8s\charts\incident-platform` (`& -f values-kind.yaml`) | `0` | `1 chart(s) linted, 0 chart(s) failed` |
| Terraform Validate & Test | `.\.tools\terraform.exe -chdir=infra/terraform validate -no-color` & `test -no-color` | `0` | Valid; `3 passed, 0 failed` (`mock_provider "aws"`) |
| Terraform Trivy Config | `.\.tools\trivy.exe config --exit-code 1 infra/terraform` | `0` | `0` misconfigurations |
| Secret Pattern Grep | `git grep -nE "https://hooks\.slack\.com/services/...|ghp_...|AKIA...|BEGIN ... PRIVATE KEY"` | `1` *(clean)* | Zero matches across tracked files excluding synthetic unit tests and audit docs |

---

## 4. Initial Code Inspection Notes (To Be Audited & Reproduced)

Prior to making any code changes, static inspection of `src/`, `infra/`, `scripts/`, `tests/`, and `docs/` surfaced several candidate defects and edge cases for active reproduction and verification in subsequent audit phases:

1. **Database & Concurrency / Async Event Loop Blocking:**
   - Read routes in `src/incident_platform/ingestion/routes.py` (`readyz`, `metrics`, `list_incidents`, `get_incident`, `list_approvals`, `system_overview`) invoke synchronous `SQLiteStore` methods directly on the FastAPI `asyncio` event loop thread (acquiring `threading.RLock()` synchronously rather than offloading via `asyncio.to_thread`), risking event-loop stalls under concurrent write contention or large `verify_audit_chain()` scans.
   - `SQLiteStore.run_write()` uses a single `asyncio.Lock()` bound to the `SQLiteStore` instance; need to test multi-event-loop reuse, multi-process SQLite WAL behavior (`busy_timeout=5000`, `PRAGMA quick_check` vs write transactions, `list_approvals` / `get_incident_detail` consistency), and `resolve_matching_incident` when `EXECUTE` or `VERIFY` jobs are already queued/running.
   - Check `resolve_matching_incident` behavior when an incident is resolved while `INVESTIGATE`, `EXECUTE`, or `VERIFY` is running, or when `job_queue` still has pending jobs for a resolved incident!
2. **Core Lifecycle & Policy Edge Cases:**
   - Check `IncidentOrchestrator._handle_verify`: if the incident is resolved (`RESOLVED`) *while* `HealthVerifier.verify()` is waiting/polling, `_handle_verify` checks `inc["status"] == RESOLVED` at the start (line 478) but does NOT re-check after `await self.verifier.verify(...)` before updating circuit breaker (`record_remediation_outcome_for_breaker`) or calling `update_incident_status(..., RECOVERED/ESCALATED)`! (And `update_incident_status` guards against overwriting `RESOLVED`, yet `record_remediation_outcome_for_breaker` and Slack `REMEDIATION_COMPLETED` / `INCIDENT_ESCALATED` still fire!)
   - Check `IncidentOrchestrator._handle_execute`: similarly checks `RESOLVED`/`ESCALATED` before `self.executor.execute(exec_req)`, and also check what happens if an operator rejects or Alertmanager resolves between `decide_approval` and `_handle_execute` or during `execute`.
   - Check `IncidentOrchestrator._handle_investigate`: what if `self.executor` is injected vs `DryRunExecutor` constructed ad-hoc on line 288? And what if `target_host` in `PolicyEngine` vs `inventory.ini`? Also check `PrometheusClient` range/instant errors, `AlertmanagerWebhookPayload` malformed/edge payloads, and `PolicyEngine` when `alert_events` has multiple correlated alerts.
   - Check `IncidentStatus` vs `ops` endpoints and `console.js`: notice `console.js` status filter `<select id="status-filter">` omits `PARTIAL_RECOVERY`, `VERIFICATION_FAILED`, `REMEDIATION_FAILED`, `SUPPRESSED_NO_ACTION`, `DETECTED`, `DECIDING`? And check `console.js` rendering of `inc.severity`, error handling, expired approvals display (`is_expired`), and auth failure behavior!
3. **Security Audit Items:**
   - Rate limiter (`SlidingWindowRateLimiter`) only protects `POST /api/v1/alerts/webhook`; operator endpoints (`POST /api/v1/approvals/{id}/decision`, `GET /api/v1/*`) have NO rate limiting against bearer token brute-force, and `trusted proxy` / `X-Forwarded-For` vs `request.client.host` considerations should be reviewed.
   - `SlackNotifier.delivery_history` and `fallback_events` are unbounded in-memory lists (`self.fallback_events: list[...]`, `self.delivery_history: list[...]`) that grow indefinitely over process lifetime (resource leak / memory growth!).
   - `AnsibleExecutor._host_locks` is a `defaultdict(asyncio.Lock)` (fine for bounded allowlisted hosts).
   - Check `SecretRedactionFilter` patterns (e.g., `OPERATOR_TOKENS_JSON`, `api_key`, private keys, URLs with query tokens), CSP headers (`frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'`, `connect-src 'self'`), container image Trivy scan (CVEs in OS packages / Python deps / `paymentservice`), GitHub Actions pinned action SHAs vs tags, and `Dockerfile` / `workloads/paymentservice/Dockerfile` details.
4. **DevOps, Scripts & Documentation Consistency:**
   - `scripts/demo.sh` captures `before` incident IDs *after* firing 35 `/crash` requests rather than *before* fault injection (race condition vs `demo.ps1`).
   - `infra/vagrant/ansible/setup.yml` creates Python `.venv` inside `/opt/incident-platform/.venv` (synced host folder!) and places `alertmanager.yml`/`blackbox.yml` under `/etc/prometheus/` (verify Ubuntu `prometheus-alertmanager` / `prometheus-blackbox-exporter` default paths `/etc/prometheus/alertmanager.yml` vs `/etc/alertmanager/alertmanager.yml` & `/etc/default/prometheus-blackbox-exporter`).
   - `docs/assets/grafana-operations-recovery.png` shows the pre-overhaul Phase 7 dashboard panel titles rather than the Phase 9 redesigned dashboard titles in `infra/grafana/provisioning/dashboards/incident-platform.json`.
   - `pip-audit` skips editable `incident-platform` and `torch 2.15.0+cpu` (`Dependency not found on PyPI`).
