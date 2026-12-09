# OpsWeft Quickstart: Reproducible Local Docker Compose Stack

This is the **primary local demonstration path**. It requires only Docker Desktop / Docker Engine with Docker Compose and uses zero paid cloud resources.

> **Fastest Path (Windows 11 PowerShell):** Run `.\scripts\setup.ps1`, `.\scripts\demo.ps1`, and `.\scripts\stop.ps1` from `C:\devops-flagship-audit\incident-platform`. *(Linux/WSL2: `./scripts/setup.sh`, `./scripts/demo.sh`, `./scripts/stop.sh`.)*

## Stack Services (`infra/docker-compose.yml`)

| Service | Port | Role |
|---|---|---|
| `incident-platform` | `8000` | OpsWeft FastAPI control plane (`/console`, `/docs`), SQLite WAL durable queue, correlation, grounded diagnosis, policy engine, approvals, verifier |
| `paymentservice` | `8088` | Sample fault-injectable Flask service exposing `/health`, `/metrics`, `/pay`, `/crash` |
| `mock-web-target` | `8080` | Nginx static target probed by Blackbox Exporter |
| `blackbox-exporter` | `9115` | HTTP `http_2xx` availability prober |
| `prometheus` | `9090` | Scrapes `incident-platform`, `paymentservice`, and `blackbox-http`; evaluates `infra/prometheus/alert.rules.yml` |
| `alertmanager` | `9093` | Sends Bearer-authenticated `firing` & `resolved` webhooks to `/api/v1/alerts/webhook` |
| `loki` | `3100` | Stores structured container logs pushed by Grafana Alloy |
| `alloy` | — | **Grafana Alloy `v1.5.1`** (replaces EOL Promtail); tails Docker container logs and ships to Loki |
| `grafana` | `3000` | Pre-provisioned `Prometheus` (`uid: Prometheus`), `Loki` (`uid: Loki`), and `OpsWeft — Incident Intelligence & Verification Overview` 6-panel dashboard |
| `ollama` *(optional)* | `11434` | Enabled via `--profile local-llm` (loopback-bound `127.0.0.1:11434`) or routed via `COMPOSE_OLLAMA_URL=http://host.docker.internal:11434` to host/WSL2 Ollama |

## 1. Prepare Local Secrets (Recommended: `.\scripts\setup.ps1`)

Or manually from `incident-platform/` (never commit `.env` or `.secrets/`):

```bash
cp .env.example .env
mkdir -p .secrets
python -c "import secrets, json, pathlib; wh=secrets.token_urlsafe(32); op=secrets.token_urlsafe(32); pathlib.Path('.secrets/webhook_token').write_text(wh); pathlib.Path('.secrets/operator_tokens.json').write_text(json.dumps({op:'local-operator'})); print('Tokens created in .secrets/ — populate .env accordingly')"
```

Ensure `.env` defines matching `WEBHOOK_AUTH_TOKEN`, `OPERATOR_TOKENS_JSON`, and `GF_SECURITY_ADMIN_PASSWORD` (required by `infra/docker-compose.yml`).

> Keep `DRY_RUN=true` and `SLACK_ENABLED=false` during safe local exploration. Live Slack webhooks and real remote SSH/Ansible execution remain disabled unless explicitly configured.

## 2. Start the Local Stack

```bash
docker compose --env-file .env -f infra/docker-compose.yml up -d --build
```

Verify core readiness:

```bash
curl -fsS http://localhost:8000/healthz
curl -fsS http://localhost:8000/readyz
```

### Optional: Connecting Compose to Existing WSL2 Ollama (`mistral:7b`, Zero Re-Download)

On Windows 11 with WSL2 (`Ubuntu-22.04`) running `ollama.service` bound strictly to `127.0.0.1:11434`:
- WSL2 shuts down idle Linux distributions when no active foreground WSL session is attached, closing Windows `localhostForwarding` on port `11434`.
- Keep the WSL2 distro active while running live Compose investigations (without exposing Ollama publicly or modifying firewall rules):
  ```powershell
  wsl -d Ubuntu-22.04 -- bash -lc "systemctl is-active --quiet ollama && exec sleep infinity"
  ```
- With `.env` using `COMPOSE_OLLAMA_URL=http://host.docker.internal:11434` and `OLLAMA_TIMEOUT_SECONDS=300.0` (recommended for CPU-only `mistral:7b` at `~150–240s`), `incident-platform` reaches the existing WSL2 model cleanly over Docker Desktop's `host.docker.internal` loopback relay while returning HTTP `202 Accepted` in `< 5 ms`.

Open:
- OpsWeft Operator Console: http://localhost:8000/console
- Platform API docs: http://localhost:8000/docs
- Prometheus: http://localhost:9090
- Alertmanager: http://localhost:9093
- Grafana (`admin` + `GF_SECURITY_ADMIN_PASSWORD`): http://localhost:3000/d/incident-platform-ops

## 3. Trigger End-to-End Incident Flows

### Flow A — Application Error Spike (`paymentservice` -> Loki + Prometheus + Grounded Diagnosis)

Generate 500 errors against `paymentservice`:

```bash
for i in $(seq 1 40); do curl -s -o /dev/null http://localhost:8088/crash; done
```

1. Within ~30–45 seconds, Prometheus evaluates `PaymentServiceHighErrorRate` (`paymentservice_requests_total`).
2. Alertmanager sends a Bearer-authenticated webhook to `incident-platform` (`202 Accepted`).
3. `incident-platform` queries `paymentservice` PromQL metrics + Grafana Alloy → Loki logs, builds an evidence bundle, investigates via `Ollama`/`Mock` fallback, records `ESCALATE_HUMAN` (`ExecutionMode.SUPPRESSED`, reason `RULE_APP_INVESTIGATION_ONLY` — application faults never trigger host restarts), and logs a redacted Slack notification block.
4. Inspect the correlated incident with your operator bearer token:

```bash
curl -H "Authorization: Bearer <YOUR_OPERATOR_TOKEN>" http://localhost:8000/api/v1/incidents
```

### Flow B — Infrastructure Probe Outage (`mock-web-target` -> `WebHttpProbeFailed`)

Stop `mock-web-target` temporarily to trigger `probe_success{job="blackbox-http"} == 0`:

```bash
docker compose --env-file .env -f infra/docker-compose.yml stop mock-web-target
```

1. `WebHttpProbeFailed` fires after 20s and routes through Alertmanager to `incident-platform`.
2. Policy produces a deterministic `RESTART_NGINX` recommendation targeting `mock-web-target` (under `DRY_RUN=true` simulated dry-run or awaiting approval depending on `AUTO_REMEDIATE`).
3. Start `mock-web-target` again:

```bash
docker compose --env-file .env -f infra/docker-compose.yml start mock-web-target
```

Prometheus resolves `WebHttpProbeFailed`, Alertmanager delivers `status="resolved"`, any pending approval is automatically `CANCELLED`, and the incident transitions to `RESOLVED`.

## 4. Clean Shutdown

```bash
docker compose --env-file .env -f infra/docker-compose.yml down
```
