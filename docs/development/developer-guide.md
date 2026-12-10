# OpsWeft Developer Guide

Guide for engineers cloning `C:\devops-flagship-audit\incident-platform` (`github.com/gshnup/opsweft`) to develop, test, extend telemetry profiles, or validate infrastructure changes safely.

---

## 1. Local Python Setup

```powershell
cd C:\devops-flagship-audit\incident-platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pip install --extra-index-url https://download.pytorch.org/whl/cpu ".[ml]"
```

Run core Python quality gates:
```powershell
.\.venv\Scripts\ruff.exe format --check src tests ml workloads
.\.venv\Scripts\ruff.exe check src tests ml workloads
.\.venv\Scripts\mypy.exe src ml
.\.venv\Scripts\pytest.exe --cov=incident_platform --cov-report=term-missing --cov-fail-under=80
.\.venv\Scripts\pip-audit.exe --skip-editable
```

---

## 2. Repository Structure & Package Boundaries

- `src/incident_platform/` — Installable Python package (retained as `incident_platform` for import/API/schema stability):
  - `main.py`, `config.py`, `schemas.py`
  - `ingestion/` (`routes.py`, `rate_limiter.py`)
  - `console/` (`index.html`, `console.css`, `console.js`, `icon.svg` — packaged via `pyproject.toml` `[tool.setuptools.package-data]`)
  - `correlation/service.py`
  - `storage/sqlite.py` & `workers/` (`runner.py`, `orchestrator.py`)
  - `collectors/` (`profiles.py`, `prometheus.py`, `loki.py`)
  - `diagnosis/` (`bundler.py`, `llm.py`)
  - `decision/` (`policy.py`, `features.py`, `dqn_scorer.py`)
  - `approval/service.py`, `remediation/` (`executor.py`, `ansible_executor.py`, `playbooks/`), `verification/verifier.py`, `reporting/slack.py`
  - `observability/` (`logging.py`, `metrics.py`)
- `config/` — `metric_profiles.yaml`, `compose_inventory.ini`
- `scripts/` — `setup.ps1`, `demo.ps1`, `stop.ps1` (plus Linux/WSL2 `.sh` counterparts)
- `ml/` — `env/aiops_env.py`, `train_dqn.py`, `models/aiops_dqn_v2.pt`, `eval_report.json`
- `workloads/paymentservice/` — Synthetic Flask microservice emitting Prometheus metrics and JSON logs
- `infra/` — Compose (`docker-compose.yml`, `docker-compose.ansible-test.yml`), Prometheus, Alertmanager, Loki, Alloy, Grafana, Helm chart (`k8s/charts/incident-platform/`), Terraform (`terraform/`), Vagrant (`vagrant/`)

---

## 3. Adding or Modifying Telemetry Profiles

Edit `config/metric_profiles.yaml` (and mirror changes into `infra/k8s/charts/incident-platform/values.yaml` under `metricProfiles` if deploying on Kubernetes):
1. `kind: application` profiles investigate and summarize (`RULE_APP_INVESTIGATION_ONLY`) without executing host SSH playbooks.
2. `kind: infrastructure` profiles map logical instances (`prom_instance`, `probe_target`, `ansible_host`) and support per-target `promql:` overrides (`collectors/profiles.py`).
3. Verify profile changes with:
   ```powershell
   .\.venv\Scripts\pytest.exe tests/unit/test_collectors_and_ai.py tests/unit/test_infra_configs.py
   ```

---

## 4. Safety Rules When Adding Playbooks or Endpoints

1. **Allowlisted Playbooks Only:** Any playbook added under `src/incident_platform/remediation/playbooks/` must be explicitly mapped in both `remediation/executor.py` (`ALLOWED_PLAYBOOKS`) and `decision/policy.py` (`ACTION_PLAYBOOKS`), executed strictly via `create_subprocess_exec` (`shell=False`), and validated against `ANSIBLE_INVENTORY_PATH`.
2. **Never Trust Client Actor Fields or Telemetry Strings:** Operator identity comes exclusively from `OPERATOR_TOKENS_JSON`; untrusted logs are cleaned with `sanitize_text()` and placed inside `<telemetry_data>`.
3. **Never Bypass `UNKNOWN` Checks:** Missing metrics (`EMPTY`/`UNAVAILABLE`) must keep `value=None` (`is_unknown=True`) so `PolicyEngine` fails closed.
4. **Package Data Check:** Whenever adding static files under `src/incident_platform/`, update `[tool.setuptools.package-data]` in `pyproject.toml` and verify a clean Docker build (`docker build -t incident-platform:dev .`).

---

## 5. Infrastructure & Local CI Verification

Project-local SHA-256-verified tools in gitignored `.tools/` (`helm`, `kind`, `terraform`, `trivy`, `act`) allow full offline validation:

```powershell
.\.venv\Scripts\yamllint.exe -c .yamllint.yml config infra src/incident_platform/remediation/playbooks .github/workflows
docker compose --env-file .env.example -f infra/docker-compose.yml config -q
.\.tools\helm.exe lint .\infra\k8s\charts\incident-platform
.\.tools\terraform.exe -chdir=infra/terraform fmt -check -recursive
.\.tools\terraform.exe -chdir=infra/terraform validate -no-color
.\.tools\terraform.exe -chdir=infra/terraform test -no-color
.\.tools\trivy.exe config --exit-code 1 infra/terraform
.\.tools\trivy.exe config --severity HIGH,CRITICAL --exit-code 1 infra/k8s
.\.tools\act.exe --secret-file NUL --dryrun -P ubuntu-latest=catthehacker/ubuntu:act-latest
```

> Note: `pip-audit --skip-editable` does not audit editable local packages or custom-index wheels such as `torch+cpu`; pair dependency audits with `trivy image --ignore-unfixed --scanners vuln` against built container images. Pass `--secret-file NUL` (Windows) or `--secret-file /dev/null` (Linux/WSL) to `act` because `.secrets/` is a local secret directory, not a dotenv file.
