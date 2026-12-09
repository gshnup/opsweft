<#
.SYNOPSIS
    Gracefully stops the local OpsWeft Compose stack while preserving persistent volumes.
.DESCRIPTION
    Executes 'docker compose down' (NEVER 'down -v') so SQLite incident data, Prometheus TSDB,
    Loki logs, and Grafana state volumes remain preserved across restarts.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    Write-Host "=== Stopping OpsWeft Compose Stack (Preserving Volumes) ===" -ForegroundColor Cyan

    $ErrorActionPreference = "Continue"
    if (Test-Path (Join-Path $RepoRoot ".env")) {
        & docker compose --env-file .env -f infra/docker-compose.yml down
    } else {
        & docker compose --env-file .env.example -f infra/docker-compose.yml down
    }
    $downExit = $LASTEXITCODE
    $vols = @(& docker volume ls --format "{{.Name}}" | Where-Object { $_ -match "infra_|incident_data|prometheus_data|loki_data|grafana_data" })
    $ErrorActionPreference = "Stop"
    if ($downExit -ne 0) {
        throw "docker compose down failed with exit code $downExit"
    }
    Write-Host "[OK] Compose containers stopped and removed (no '-v' used)." -ForegroundColor Green
    if ($vols.Count -gt 0) {
        Write-Host "[OK] Preserved persistent volumes:" -ForegroundColor Green
        foreach ($v in $vols) {
            Write-Host "     - $v"
        }
    }
} finally {
    Pop-Location
}
