<#
.SYNOPSIS
    Start the existing SecurePAM demonstration stack without resetting volumes or data.
#>
param(
    [switch]$WithWazuh
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

$composeArgs = @(
    "-f", (Join-Path $RepoRoot "docker-compose.yml"),
    "-f", (Join-Path $RepoRoot "docker-compose.keycloak.yml")
)
if ($WithWazuh) {
    $composeArgs += @("-f", (Join-Path $RepoRoot "infrastructure\wazuh\docker-compose.wazuh.yml"))
}
$composeArgs += @("--profile", "full", "up", "-d")

Write-Host "==> Starting existing SecurePAM stack (preserving all volumes and state)..." -ForegroundColor Cyan
& docker compose @composeArgs
& docker compose -f (Join-Path $RepoRoot "infrastructure\lab-targets\compose.yml") up -d

& (Join-Path $ScriptDir "check-demo.ps1")
