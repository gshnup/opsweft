<#
.SYNOPSIS
    Starts the local OpsWeft Compose stack in safe DRY_RUN=true mode and verifies an E2E incident.
.DESCRIPTION
    Guarantees DRY_RUN=true (never executes host mutations), starts infra/docker-compose.yml,
    waits for readiness, Prometheus targets, Loki, and Grafana, triggers a controlled synthetic
    incident, and displays correlated severity vs AI confidence and policy outcome.
#>
[CmdletBinding()]
param(
    [ValidateSet("paymentservice", "mock-web-probe")]
    [string]$Scenario = "paymentservice",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    Write-Host "=== OpsWeft Reproducible Local Demo (DRY_RUN=true) ===" -ForegroundColor Cyan

    # Always force DRY_RUN=true inside the default demo script
    $env:DRY_RUN = "true"
    $env:AUTO_REMEDIATE = "false"

    if (-not (Test-Path (Join-Path $RepoRoot ".env")) -or -not (Test-Path (Join-Path $RepoRoot ".secrets\operator_tokens.json"))) {
        Write-Host "[INFO] Running setup.ps1 first to initialize missing .env/.secrets..." -ForegroundColor Yellow
        & (Join-Path $PSScriptRoot "setup.ps1")
    }

    $upArgs = @("compose", "--env-file", ".env", "-f", "infra/docker-compose.yml", "up", "-d")
    if (-not $SkipBuild) {
        $upArgs += "--build"
    }
    $ErrorActionPreference = "Continue"
    & docker @upArgs
    $upExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($upExit -ne 0) {
        throw "Failed starting Docker Compose stack."
    }

    Write-Host "Waiting for service readiness checks..." -ForegroundColor Cyan
    $deadline = (Get-Date).AddSeconds(90)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-RestMethod -Uri "http://127.0.0.1:8000/readyz" -TimeoutSec 3
            $loki = Invoke-WebRequest -Uri "http://127.0.0.1:3100/ready" -UseBasicParsing -TimeoutSec 3
            $gf = Invoke-RestMethod -Uri "http://127.0.0.1:3000/api/health" -TimeoutSec 3
            if ($r.sqlite_ok -and $loki.StatusCode -eq 200 -and $gf.database -eq "ok") {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 3
        }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        throw "Timed out waiting for OpsWeft, Loki, and Grafana readiness."
    }
    Write-Host "[OK] OpsWeft readyz: sqlite_ok=true dry_run=$($r.dry_run) grafana=ok loki=ready" -ForegroundColor Green

    # Check Prometheus targets
    $targetsDeadline = (Get-Date).AddSeconds(45)
    $allUp = $false
    while ((Get-Date) -lt $targetsDeadline) {
        try {
            $tResp = Invoke-RestMethod -Uri "http://127.0.0.1:9090/api/v1/targets" -TimeoutSec 3
            $upJobs = @($tResp.data.activeTargets | Where-Object { $_.health -eq "up" } | ForEach-Object { $_.labels.job })
            if (($upJobs -contains "incident-platform") -and ($upJobs -contains "paymentservice") -and ($upJobs -contains "blackbox-http")) {
                $allUp = $true
                break
            }
        } catch { }
        Start-Sleep -Seconds 3
    }
    if (-not $allUp) {
        throw "Prometheus targets did not all become UP in time."
    }
    Write-Host "[OK] Prometheus targets UP: incident-platform, paymentservice, blackbox-http" -ForegroundColor Green

    # Load first operator token silently (never echo token)
    $opJson = Get-Content (Join-Path $RepoRoot ".secrets\operator_tokens.json") -Raw | ConvertFrom-Json
    $opToken = ($opJson.PSObject.Properties | Select-Object -First 1).Name
    $opHeaders = @{ Authorization = "Bearer $opToken" }

    $expectedAlert = if ($Scenario -eq "paymentservice") { "PaymentServiceHighErrorRate" } else { "WebHttpProbeFailed" }
    $beforeItems = @((Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/incidents?limit=200" -Headers $opHeaders).items)
    $beforeById = @{}
    foreach ($it in $beforeItems) {
        $beforeById[$it.incident_id] = [string]$it.last_seen_at
    }

    if ($Scenario -eq "paymentservice") {
        Write-Host "Triggering synthetic PaymentService outage (/crash x 35 -> HTTP 500s)..." -ForegroundColor Yellow
        for ($i = 0; $i -lt 35; $i++) {
            try { Invoke-WebRequest -Uri "http://127.0.0.1:8088/crash" -UseBasicParsing -TimeoutSec 2 *> $null } catch { }
            Start-Sleep -Milliseconds 120
        }
    } else {
        Write-Host "Stopping mock-web-target briefly to trigger WebHttpProbeFailed (DRY_RUN)..." -ForegroundColor Yellow
        $ErrorActionPreference = "Continue"
        & docker compose --env-file .env -f infra/docker-compose.yml stop mock-web-target | Out-Null
        $ErrorActionPreference = "Stop"
    }

    Write-Host "Waiting for Prometheus alert -> Alertmanager webhook -> OpsWeft correlation..." -ForegroundColor Cyan
    $incDeadline = (Get-Date).AddSeconds(120)
    $targetIncidentId = $null
    while ((Get-Date) -lt $incDeadline) {
        $items = (Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/incidents?limit=50" -Headers $opHeaders).items
        $newItem = $items | Where-Object {
            (-not $beforeById.ContainsKey($_.incident_id)) -or
            ($_.alertname -eq $expectedAlert -and [string]$_.last_seen_at -ne $beforeById[$_.incident_id] -and $_.status -notin @("RESOLVED", "ESCALATED", "RECOVERED"))
        } | Select-Object -First 1
        if ($newItem) {
            $targetIncidentId = $newItem.incident_id
            break
        }
        Start-Sleep -Seconds 4
    }

    if ($Scenario -eq "mock-web-probe") {
        $ErrorActionPreference = "Continue"
        & docker compose --env-file .env -f infra/docker-compose.yml start mock-web-target | Out-Null
        $ErrorActionPreference = "Stop"
    }

    if (-not $targetIncidentId) {
        throw "No new incident was ingested within 120s. Check http://127.0.0.1:9090/alerts."
    }

    Write-Host "Following incident $targetIncidentId through investigation & policy decision..." -ForegroundColor Cyan
    $pollDeadline = (Get-Date).AddSeconds(330)
    $detail = $null
    while ((Get-Date) -lt $pollDeadline) {
        $detail = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/incidents/$targetIncidentId" -Headers $opHeaders
        $st = $detail.incident.status
        if ($st -in @("DRY_RUN_LOGGED", "AWAITING_APPROVAL", "SUPPRESSED_NO_ACTION", "ESCALATED", "RECOVERED", "RESOLVED")) {
            break
        }
        Start-Sleep -Seconds 3
    }

    $inc = $detail.incident
    $snap = $detail.telemetry_snapshots | Select-Object -Last 1
    $diag = $detail.diagnoses | Select-Object -Last 1
    $dec = $detail.decisions | Select-Object -Last 1

    Write-Host ""
    Write-Host "=== OpsWeft Incident Lifecycle Result ===" -ForegroundColor Green
    Write-Host ("  Incident ID      : {0}" -f $inc.incident_id)
    Write-Host ("  Alert / Service  : {0} ({1} / {2})" -f $inc.alertname, $inc.service, $inc.instance)
    Write-Host ("  Lifecycle Status : {0}" -f $inc.status)
    Write-Host ("  Alert Severity   : {0}" -f $inc.severity.ToUpper())
    if ($snap) {
        Write-Host ("  Telemetry        : Prometheus={0}, Loki={1}" -f $snap.prom_status, $snap.loki_status)
    }
    if ($diag) {
        $diagStatus = if ($diag.provider_status) { $diag.provider_status } else { $diag.status }
        Write-Host ("  AI Provider      : {0} ({1})" -f $diagStatus, $diag.model_name)
        Write-Host ("  AI Confidence    : {0} (grounded={1}) [distinct from Alert Severity]" -f $diag.confidence.ToUpper(), [bool]$diag.evidence_grounded)
        Write-Host ("  AI Root Cause    : {0}" -f $diag.root_cause)
    }
    if ($dec) {
        Write-Host ("  Policy Decision  : {0} | Mode={1} | Reason={2}" -f $dec.policy_action, $dec.execution_mode, $dec.reason)
    }
    Write-Host "  Safety Mode      : DRY_RUN=true (simulated only; no live host mutation executed)" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Explore live UIs:" -ForegroundColor Cyan
    Write-Host "  Operator Console : http://localhost:8000/console"
    Write-Host "  OpenAPI Swagger  : http://localhost:8000/docs"
    Write-Host "  Grafana Ops      : http://localhost:3000/d/incident-platform-ops"
    Write-Host "  Prometheus       : http://localhost:9090"
    Write-Host "  Alertmanager     : http://localhost:9093"
    Write-Host "Stop safely (keeping persistent volumes): .\scripts\stop.ps1" -ForegroundColor Cyan
} finally {
    Pop-Location
}
