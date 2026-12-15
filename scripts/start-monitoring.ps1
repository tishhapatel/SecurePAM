<#
.SYNOPSIS
    Start and verify Prometheus, Grafana, and Wazuh SIEM monitoring containers.
.DESCRIPTION
    Starts Prometheus, Grafana, Wazuh Indexer, Wazuh Manager, and Wazuh Dashboard
    without modifying or removing persistent volumes.
#>
param(
    [switch]$DryRun,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path
    exit 0
}

$ErrorActionPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir "_common.ps1")
$Paths = Get-SecurePamPaths -ScriptDir $ScriptDir
$EnvMap = Read-EnvMap -EnvPath $Paths.EnvFile

$PrometheusPort = Get-EnvOrDefault -EnvMap $EnvMap -Key "PROMETHEUS_PORT" -Default "19090"

Write-Step "Starting Monitoring & Wazuh SIEM Stack"
$composeArgs = Get-SecurePamComposeArgs -Paths $Paths -IncludeProfile
$wave1 = @("prometheus", "grafana", "wazuh-certs-generator", "wazuh-indexer")

if ($DryRun) {
    Write-Info "[dry-run] docker compose $($($composeArgs + @('up', '-d') + $wave1) -join ' ')"
    Write-Info "[dry-run] docker compose $($($composeArgs + @('up', '-d', 'wazuh-manager')) -join ' ')"
    Write-Info "[dry-run] docker compose $($($composeArgs + @('up', '-d', 'wazuh-dashboard')) -join ' ')"
    exit 0
}

& docker compose @($composeArgs + @("up", "-d") + $wave1)
if ($LASTEXITCODE -ne 0) { Write-Fail "Failed starting Prometheus/Grafana/Wazuh Indexer (exit $LASTEXITCODE)" }
if (-not (Wait-ContainerReady -ContainerName "securepam-wazuh-indexer" -TimeoutSeconds 480)) {
    Write-Fail "securepam-wazuh-indexer did not become healthy within 480s"
}
& docker compose @($composeArgs + @("up", "-d", "wazuh-manager"))
if ($LASTEXITCODE -ne 0) { Write-Fail "Failed starting Wazuh Manager (exit $LASTEXITCODE)" }
if (-not (Wait-ContainerReady -ContainerName "securepam-wazuh-manager" -TimeoutSeconds 300)) {
    Write-Fail "securepam-wazuh-manager did not become healthy within 300s"
}
& docker compose @($composeArgs + @("up", "-d", "wazuh-dashboard"))
if ($LASTEXITCODE -ne 0) { Write-Fail "Failed starting Wazuh Dashboard (exit $LASTEXITCODE)" }

foreach ($svc in @(
    @{ Name = "securepam-prometheus"; Timeout = 90 },
    @{ Name = "securepam-grafana"; Timeout = 120 },
    @{ Name = "securepam-wazuh-indexer"; Timeout = 480 },
    @{ Name = "securepam-wazuh-manager"; Timeout = 300 },
    @{ Name = "securepam-wazuh-dashboard"; Timeout = 360 }
)) {
    if (Wait-ContainerReady -ContainerName $svc.Name -TimeoutSeconds $svc.Timeout) {
        Write-Ok "$($svc.Name) healthy"
    } else {
        Write-Warn "$($svc.Name) still initializing"
    }
}

Write-Step "Verifying Endpoints & Wazuh Agents"
$promTarget = Test-HttpEndpoint -Url "http://127.0.0.1:${PrometheusPort}/api/v1/query?query=up" -TimeoutSec 4
if ($promTarget -and $promTarget.StatusCode -eq 200) {
    Write-Ok "Prometheus API query 'up' succeeded on :$PrometheusPort"
} else {
    Write-Warn "Prometheus API not responding cleanly on :$PrometheusPort"
}

$grafHealth = Test-HttpEndpoint -Url "http://127.0.0.1:3003/api/health" -TimeoutSec 4
if ($grafHealth -and $grafHealth.StatusCode -eq 200) {
    Write-Ok "Grafana API healthy on :3003"
} else {
    Write-Warn "Grafana API not ready yet on :3003"
}

$wdStatus = Test-HttpEndpoint -Url "https://127.0.0.1:5601/api/status" -TimeoutSec 5
if ($wdStatus -and ($wdStatus.StatusCode -eq 200 -or $wdStatus.StatusCode -eq 401 -or $wdStatus.StatusCode -eq 302)) {
    Write-Ok "Wazuh Dashboard HTTPS healthy on :5601 (HTTP $($wdStatus.StatusCode))"
} else {
    Write-Warn "Wazuh Dashboard HTTPS not ready on :5601"
}

$agentList = & docker exec securepam-wazuh-manager /var/ossec/bin/agent_control -l 2>$null
if ($LASTEXITCODE -eq 0 -and ($agentList -match "securepam-linux-prod") -and ($agentList -match "securepam-linux-dev")) {
    Write-Ok "Wazuh Linux target agents registered with Manager"
} else {
    Write-Warn "Run .\scripts\setup-demo.ps1 if Linux agents need group/enrollment check"
}
