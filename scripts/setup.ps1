<#
.SYNOPSIS
    Safe, idempotent local setup for OpsWeft (Docker Compose + local secrets).
.DESCRIPTION
    Verifies required CLI tooling and Docker daemon availability, copies .env.example
    to .env only when absent, generates missing development secrets without printing or
    overwriting user configuration, and validates the Compose stack schema.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    Write-Host "=== OpsWeft Local Setup ===" -ForegroundColor Cyan

    # 1. Check required tooling
    foreach ($cmd in @("docker", "python")) {
        if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
            throw "Required command '$cmd' was not found on PATH."
        }
    }
    $ErrorActionPreference = "Continue"
    $composeVer = (& docker compose version 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose v2 plugin is unavailable: $composeVer"
    }
    Write-Host "[OK] Docker Compose: $composeVer" -ForegroundColor Green

    # 2. Check Docker daemon availability
    $null = & docker info --format "{{.ServerVersion}}" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Docker daemon is not reachable. Start Docker Desktop (or run 'docker desktop start') and retry."
    }
    $ErrorActionPreference = "Stop"
    Write-Host "[OK] Docker daemon reachable." -ForegroundColor Green

    # 3. Create .env from .env.example only if absent
    $EnvFile = Join-Path $RepoRoot ".env"
    $ExampleFile = Join-Path $RepoRoot ".env.example"
    if (-not (Test-Path $ExampleFile)) {
        throw "Missing .env.example in $RepoRoot"
    }
    if (-not (Test-Path $EnvFile)) {
        Copy-Item -Path $ExampleFile -Destination $EnvFile
        Write-Host "[CREATED] .env copied from .env.example (existing user configuration preserved if present)." -ForegroundColor Yellow
    } else {
        Write-Host "[OK] Existing .env preserved (never overwritten)." -ForegroundColor Green
    }

    # 4. Generate missing local secrets safely without printing secret values
    $SecretsDir = Join-Path $RepoRoot ".secrets"
    if (-not (Test-Path $SecretsDir)) {
        New-Item -ItemType Directory -Path $SecretsDir | Out-Null
    }

    $pyHelper = @'
import json
import secrets
from pathlib import Path

root = Path(".")
env_path = root / ".env"
secrets_dir = root / ".secrets"
wh_path = secrets_dir / "webhook_token"
op_path = secrets_dir / "operator_tokens.json"

lines = env_path.read_text(encoding="utf-8").splitlines()
kv = {}
for line in lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()

def is_placeholder(val: str) -> bool:
    return (not val) or ("replace-with-" in val)

changed = []

# Webhook token: keep synchronized if placeholder or file absent
wh_val = kv.get("WEBHOOK_AUTH_TOKEN", "")
if not is_placeholder(wh_val):
    if not wh_path.exists() or not wh_path.read_text(encoding="utf-8").strip():
        wh_path.write_text(wh_val, encoding="utf-8")
        changed.append(".secrets/webhook_token")
else:
    if wh_path.exists() and wh_path.read_text(encoding="utf-8").strip():
        wh_val = wh_path.read_text(encoding="utf-8").strip()
    else:
        wh_val = secrets.token_urlsafe(32)
        wh_path.write_text(wh_val, encoding="utf-8")
        changed.append(".secrets/webhook_token")
    kv["WEBHOOK_AUTH_TOKEN"] = wh_val
    changed.append("WEBHOOK_AUTH_TOKEN")

# Operator token JSON
op_raw = kv.get("OPERATOR_TOKENS_JSON", "")
op_needs_gen = is_placeholder(op_raw)
if not op_needs_gen:
    try:
        parsed = json.loads(op_raw)
        if not isinstance(parsed, dict) or not parsed:
            op_needs_gen = True
    except Exception:
        op_needs_gen = True

if op_needs_gen:
    if op_path.exists() and op_path.read_text(encoding="utf-8").strip():
        op_raw = op_path.read_text(encoding="utf-8").strip()
    else:
        tok = secrets.token_urlsafe(32)
        op_raw = json.dumps({tok: "local-operator"})
        op_path.write_text(op_raw, encoding="utf-8")
        changed.append(".secrets/operator_tokens.json")
    kv["OPERATOR_TOKENS_JSON"] = op_raw
    changed.append("OPERATOR_TOKENS_JSON")
elif not op_path.exists() or not op_path.read_text(encoding="utf-8").strip():
    op_path.write_text(op_raw, encoding="utf-8")
    changed.append(".secrets/operator_tokens.json")

# Grafana local admin password
gf_pw = kv.get("GF_SECURITY_ADMIN_PASSWORD", "")
if is_placeholder(gf_pw):
    kv["GF_SECURITY_ADMIN_PASSWORD"] = secrets.token_urlsafe(18)
    changed.append("GF_SECURITY_ADMIN_PASSWORD")

if any(k in changed for k in ("WEBHOOK_AUTH_TOKEN", "OPERATOR_TOKENS_JSON", "GF_SECURITY_ADMIN_PASSWORD")):
    new_lines = []
    seen = set()
    for line in lines:
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in kv:
                new_lines.append(f"{k}={kv[k]}")
                seen.add(k)
                continue
        new_lines.append(line)
    for k in ("WEBHOOK_AUTH_TOKEN", "OPERATOR_TOKENS_JSON", "GF_SECURITY_ADMIN_PASSWORD"):
        if k not in seen and k in kv:
            new_lines.append(f"{k}={kv[k]}")
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

print("UPDATED:" + (",".join(sorted(set(changed))) if changed else "none"))
'@
    $ErrorActionPreference = "Continue"
    $pyOut = ($pyHelper | & python - 2>&1 | Out-String).Trim()
    $pyExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($pyExit -ne 0) {
        throw "Failed initializing local secret files safely: $pyOut"
    }
    Write-Host "[OK] Local secrets status -> $pyOut (values masked)." -ForegroundColor Green

    # 5. Validate Compose schema
    $ErrorActionPreference = "Continue"
    $cfgOut = (& docker compose --env-file .env -f infra/docker-compose.yml config -q 2>&1 | Out-String).Trim()
    $cfgExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($cfgExit -ne 0) {
        throw "Docker Compose schema validation failed: $cfgOut"
    }
    Write-Host "[OK] Docker Compose schema validated cleanly." -ForegroundColor Green

    # 6. Check optional integrations honestly
    Write-Host ""
    Write-Host "Optional integrations:" -ForegroundColor Cyan
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2 *> $null
        Write-Host "  [READY] Local/WSL2 Ollama reachable at http://127.0.0.1:11434" -ForegroundColor Green
    } catch {
        Write-Host "  [INFO] Ollama not listening on 127.0.0.1:11434; deterministic fallback (LLM_UNAVAILABLE) remains safe, or keep WSL2 awake / use --profile local-llm." -ForegroundColor DarkGray
    }
    Write-Host "  [INFO] Slack live delivery disabled by default (SLACK_ENABLED=false) until owner configures replacement webhook." -ForegroundColor DarkGray
    Write-Host "  [INFO] Next step: .\scripts\demo.ps1" -ForegroundColor Cyan
} finally {
    Pop-Location
}
