# OpsWeft Operational Runbook & Command Reference

Authoritative operational reference for starting, inspecting, approving, backing up, and troubleshooting OpsWeft from `C:\devops-flagship-audit\incident-platform`.

---

## 1. Operational Entry Points (All Commands Run From Repo Root)

### Windows 11 PowerShell (Primary Supported Local Workflow)
```powershell
cd C:\devops-flagship-audit\incident-platform

# 1. Initialize .env and generate local non-empty tokens safely (idempotent)
.\scripts\setup.ps1

# 2. Launch Compose stack in safe DRY_RUN=true mode + run synthetic outage demo
.\scripts\demo.ps1

# 3. Gracefully stop containers while preserving persistent SQLite/Prometheus/Loki/Grafana volumes
.\scripts\stop.ps1
```

### Linux / WSL2 Bash
```bash
cd /mnt/c/devops-flagship-audit/incident-platform
./scripts/setup.sh
./scripts/demo.sh
./scripts/stop.sh
```

### Service Endpoints
| Interface | URL | Authentication | Purpose |
|---|---|---|---|
| **Operator Console** | `http://localhost:8000/console` | Operator Bearer Token (entered in-memory) | Inspect active incidents, pending approvals, telemetry, AI synthesis, decisions, executions, verification, and audit chain |
| **OpenAPI Swagger UI** | `http://localhost:8000/docs` | Operator token via Authorize button | Interactive API schema & manual endpoint invocation |
| **Grafana Dashboard** | `http://localhost:3000/d/incident-platform-ops` | Grafana Admin (`GF_SECURITY_ADMIN_PASSWORD` in `.env`) | Six-panel OpsWeft operational dashboard & Loki LogQL Explore |
| **Prometheus UI** | `http://localhost:9090` | None (local dev) | Scrape targets (`/targets`) and alert rules (`/alerts`) |
| **Alertmanager UI** | `http://localhost:9093` | None (local dev) | Firing/inhibited alerts and receiver groups |
| **Health & Readiness** | `http://localhost:8000/readyz` | Public | SQLite status, feature flags, circuit breaker state, queue depths |

---

## 2. Inspecting State via Operator API

Load your operator bearer token from `.secrets/operator_tokens.json` (never commit or print tokens in shared logs):

```powershell
$tok = ((Get-Content .secrets\operator_tokens.json -Raw | ConvertFrom-Json).PSObject.Properties | Select-Object -First 1).Name
$hdr = @{ Authorization = "Bearer $tok" }

# System overview (health, audit chain validity, active counts, pending approval count)
Invoke-RestMethod http://localhost:8000/api/v1/system/overview -Headers $hdr

# Pending approvals queue
Invoke-RestMethod "http://localhost:8000/api/v1/approvals?status=PENDING_APPROVAL" -Headers $hdr

# Active/recent incidents & single incident timeline
Invoke-RestMethod "http://localhost:8000/api/v1/incidents?limit=20" -Headers $hdr
Invoke-RestMethod "http://localhost:8000/api/v1/incidents/<INCIDENT_ID>" -Headers $hdr
```

---

## 3. Submitting a Bound Approval Decision

Approvals bind `(incident_id, decision_id, requested_action, target_host)` atomically (`422` on mismatch, `409` on replay, `410` after expiry):

```powershell
$body = @{
  decision = "approve"
  incident_id = "<INCIDENT_ID>"
  decision_id = "<DECISION_ID>"
  requested_action = "RESTART_NGINX"
  target_host = "web"
  comment = "Confirmed HTTP probe outage; approving scoped nginx restart"
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri "http://localhost:8000/api/v1/approvals/<APPROVAL_ID>/decision" `
  -Headers $hdr -ContentType "application/json" -Body $body
```

---

## 4. Circuit Breaker Reset

After `CIRCUIT_BREAKER_THRESHOLD` (`3`) consecutive execution or verification failures, `incident_circuit_breaker_open` becomes `1` and blocks automated/approved restarts:

```powershell
Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/v1/system/circuit-breaker/reset -Headers $hdr
```

---

## 5. Online SQLite Backup, Audit Verification & Retention

Because OpsWeft uses SQLite WAL mode, never copy `.db` directly while running without `.backup()`:

```powershell
.\.venv\Scripts\python.exe -c "from pathlib import Path; from incident_platform.storage.sqlite import SQLiteStore; s=SQLiteStore(Path('./data/incident_platform.db')); s.initialize(); s.backup_to(Path('./data/backup_incident.db')); assert s.verify_audit_chain(); print('Backup OK & hash-chain verified'); s.close()"
```

Inside the running Compose container (`incident_data` volume):
```powershell
docker compose --env-file .env -f infra/docker-compose.yml exec incident-platform python -c "from pathlib import Path; from incident_platform.storage.sqlite import SQLiteStore; s=SQLiteStore(Path('/data/incident_platform.db')); s.initialize(); print('health=', s.check_health(), 'audit_chain=', s.verify_audit_chain()); s.close()"
```

---

## 6. Failure Recovery & Common Troubleshooting

| Symptom | Likely Cause | Action |
|---|---|---|
| `setup.ps1` reports `Docker daemon is not reachable` | Docker Desktop stopped | Start Docker Desktop (`docker desktop start --timeout 180`), verify `docker info`, re-run `.\scripts\setup.ps1` |
| `401` or `403` on webhook | Token mismatch between `.secrets/webhook_token` and `.env` `WEBHOOK_AUTH_TOKEN`, or using operator token on webhook route | Re-run `.\scripts\setup.ps1` to verify sync; ensure Alertmanager uses `WEBHOOK_AUTH_TOKEN` |
| Incident routes to `ESCALATED` with `BLOCK_UNKNOWN_TELEMETRY_*` | Prometheus or Blackbox Exporter is down or target scrape series are empty | Inspect `http://localhost:9090/targets`; verify `paymentservice`, `incident-platform`, and `blackbox-http` are `UP` |
| Diagnosis shows `status="LLM_UNAVAILABLE"` | WSL2 `Ubuntu-22.04` auto-stopped idle Ollama (`127.0.0.1:11434`) or CPU inference exceeded `OLLAMA_TIMEOUT_SECONDS` | Keep WSL2 awake (`wsl -d Ubuntu-22.04 -- bash -lc "systemctl is-active --quiet ollama && exec sleep infinity"`) and use `OLLAMA_TIMEOUT_SECONDS=300.0` in `.env` |
| `DEAD_LETTER` after container restart during execution | Abandoned `EXECUTE` job intentionally has `max_attempts=1` to prevent duplicate host restarts | Check target host state manually; open/re-trigger investigation cleanly once host state is confirmed |
| Grafana prompt or empty panels | `GF_SECURITY_ADMIN_PASSWORD` missing in `.env` or Alloy/Prometheus scrape still initializing | Check `.env` `GF_SECURITY_ADMIN_PASSWORD` and wait 15–30s after startup |
