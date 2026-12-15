<#
.SYNOPSIS
    Gracefully stop all SecurePAM containers while preserving all persistent data volumes.
.DESCRIPTION
    Executes 'docker compose ... stop' (NEVER 'down -v' and never stops unrelated containers).
    All database rows, Keycloak realm users, OpenBao sealed data, SSH host keys,
    Grafana dashboards, and Wazuh alerts remain intact across restarts.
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

$composeArgs = Get-SecurePamComposeArgs -Paths $Paths -IncludeProfile
$stopArgs = $composeArgs + @("stop", "-t", "60")

Write-Step "Stopping SecurePAM Stack (Preserving Volumes)"
if ($DryRun) {
    Write-Info "[dry-run] docker compose $($stopArgs -join ' ')"
    exit 0
}

& docker compose @stopArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "docker compose stop failed with exit $LASTEXITCODE"
}

Write-Ok "All SecurePAM services stopped cleanly; persistent volumes preserved."
Write-Info "Restart anytime with: .\scripts\start-demo.ps1"
