<#
.SYNOPSIS
    Complete turnkey startup script for the SecurePAM M.Tech demonstration on Windows.
.DESCRIPTION
    Starts core services, SSH/web targets, isolated browser runtime, Prometheus, Grafana, and Wazuh,
    runs idempotent migrations/verifications, and executes final connectivity checks.
    Preserves all persistent Docker volumes and Keycloak/SMTP configuration.
#>
param(
    [switch]$DryRun,
    [switch]$SkipSetup,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path
    exit 0
}

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir "_common.ps1")
$Paths = Get-SecurePamPaths -ScriptDir $ScriptDir
$EnvMap = Read-EnvMap -EnvPath $Paths.EnvFile

$NginxPort      = Get-EnvOrDefault -EnvMap $EnvMap -Key "NGINX_HTTP_PORT" -Default "80"
$PrometheusPort = Get-EnvOrDefault -EnvMap $EnvMap -Key "PROMETHEUS_PORT" -Default "19090"

if ($DryRun) {
    & (Join-Path $ScriptDir "start-securepam.ps1") -DryRun
    & (Join-Path $ScriptDir "start-monitoring.ps1") -DryRun
    if (-not $SkipSetup) { & (Join-Path $ScriptDir "setup-demo.ps1") -DryRun }
    exit 0
}

& (Join-Path $ScriptDir "start-securepam.ps1") -SkipStatus
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipSetup) {
    & (Join-Path $ScriptDir "setup-demo.ps1")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& (Join-Path $ScriptDir "check-demo.ps1")
$rc = $LASTEXITCODE

Write-Step "SecurePAM Demonstration URLs"
Write-Host "  SecurePAM Portal (NGINX) : http://localhost (API HTTPS: https://127.0.0.1)"
Write-Host "  Keycloak OIDC Login      : http://localhost:8080/realms/securepam/account"
Write-Host "  Grafana Dashboards       : http://localhost:3003"
Write-Host "  Prometheus               : http://127.0.0.1:${PrometheusPort}"
Write-Host "  Wazuh Dashboard (HTTPS)  : https://127.0.0.1:5601"
Write-Host "  See DEMO_RUNBOOK.md and .demo-credentials.local.md for demo workflows."

exit $rc
