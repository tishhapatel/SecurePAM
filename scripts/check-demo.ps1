<#
.SYNOPSIS
    Verify actual live application connectivity and health across all SecurePAM services.
#>
$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

Write-Host "`n=== SecurePAM Live Demonstration Health Check ===" -ForegroundColor Cyan

$checks = @(
    @{ Name = "Frontend Portal";     Url = "http://127.0.0.1:3002/" },
    @{ Name = "Backend API /health"; Url = "http://127.0.0.1:8001/health" },
    @{ Name = "Keycloak OIDC Realm"; Url = "http://127.0.0.1:8080/realms/securepam/.well-known/openid-configuration" },
    @{ Name = "OpenBao Vault";       Url = "http://127.0.0.1:8200/v1/sys/health" },
    @{ Name = "Browser Isolation";   Url = "http://127.0.0.1:6090/health" },
    @{ Name = "Lab Web Target";      Url = "http://127.0.0.1:8088/health" },
    @{ Name = "Prometheus";          Url = "http://127.0.0.1:9091/-/healthy" },
    @{ Name = "Grafana";             Url = "http://127.0.0.1:3003/api/health" }
)

foreach ($c in $checks) {
    try {
        $resp = Invoke-WebRequest -Uri $c.Url -TimeoutSec 4 -UseBasicParsing -ErrorAction Stop
        Write-Host ("  [PASS] {0,-22} HTTP {1} ({2})" -f $c.Name, $resp.StatusCode, $c.Url) -ForegroundColor Green
    } catch {
        Write-Host ("  [DOWN] {0,-22} unreachable ({1})" -f $c.Name, $c.Url) -ForegroundColor Yellow
    }
}

# Verify backend auth config reports DEV_MODE=false (real Keycloak OIDC)
try {
    $cfg = Invoke-RestMethod -Uri "http://127.0.0.1:8001/api/v1/auth/config" -TimeoutSec 4 -ErrorAction Stop
    if ($cfg.dev_mode -eq $false) {
        Write-Host "  [PASS] Auth mode              DEV_MODE=false (Keycloak OIDC active: $($cfg.auth_url))" -ForegroundColor Green
    } else {
        Write-Host "  [WARN] Auth mode              DEV_MODE=true (set DEV_MODE=false for live demo!)" -ForegroundColor Red
    }
} catch {
    Write-Host "  [DOWN] Auth mode              cannot query /api/v1/auth/config" -ForegroundColor Yellow
}

# Check local Gmail SMTP secret presence
if (Test-Path (Join-Path $RepoRoot ".smtp.secret")) {
    Write-Host "  [PASS] Gmail SMTP secret      .smtp.secret present (git-ignored)" -ForegroundColor Green
} else {
    Write-Host "  [WARN] Gmail SMTP secret      .smtp.secret missing — run .\scripts\configure-gmail-smtp.ps1" -ForegroundColor Yellow
}

Write-Host "`n--- Container Status ---" -ForegroundColor Cyan
& docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>$null
