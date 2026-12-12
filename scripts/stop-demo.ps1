<#
.SYNOPSIS
    Stop all SecurePAM demonstration containers cleanly WITHOUT deleting Docker volumes or data.
#>
$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

Write-Host "==> Stopping SecurePAM containers (volumes and database preserved)..." -ForegroundColor Cyan
& docker compose -f (Join-Path $RepoRoot "infrastructure\lab-targets\compose.yml") stop
& docker compose `
    -f (Join-Path $RepoRoot "docker-compose.yml") `
    -f (Join-Path $RepoRoot "docker-compose.keycloak.yml") `
    -f (Join-Path $RepoRoot "infrastructure\wazuh\docker-compose.wazuh.yml") `
    --profile full stop
Write-Host "OK: All containers stopped safely. No volumes or recordings were deleted." -ForegroundColor Green
