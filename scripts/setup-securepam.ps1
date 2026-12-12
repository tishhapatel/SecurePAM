<#
.SYNOPSIS
    Unified, idempotent SecurePAM deployment & setup automation (Windows PowerShell).
.DESCRIPTION
    Supports lightweight `core` profile (lower-memory dev machines), `full` lab profile,
    and hardened HTTPS `prod` profile. Safe to re-run without duplicating users/assets
    or wiping OpenBao/PostgreSQL volumes.
#>
param(
    [ValidateSet("core", "full", "prod")]
    [string]$Profile = "full",
    [switch]$WithWazuh,
    [switch]$WithLabTargets,
    [switch]$SkipProvisioning,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

function Write-Step { param([string]$Msg) Write-Host "`n==> $Msg" -ForegroundColor Cyan }

Write-Step "1/8 Checking prerequisites"
foreach ($bin in @("git", "docker", "python")) {
    if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) {
        throw "Required tool '$bin' is missing from PATH."
    }
}
$dockerOs = & docker info --format '{{.OSType}}' 2>$null
if (-not $dockerOs) {
    throw "Docker daemon is not running. Start Docker Desktop (as Administrator: Start-Service com.docker.service) and re-run."
}
if ($dockerOs -ne "linux") {
    throw "Docker must be configured for Linux containers (detected: $dockerOs)."
}
Write-Host "  OK: Docker Linux engine reachable." -ForegroundColor Green

Write-Step "2/8 Bootstrapping environment & local secrets (idempotent)"
$envArg = if ($Profile -eq "prod") { "production" } else { "development" }
& (Join-Path $ScriptDir "bootstrap-env.ps1") -Environment $envArg
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Step "3/8 Ensuring local TLS certificates for HTTPS"
& (Join-Path $ScriptDir "generate-local-certs.ps1")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Step "4/8 Composing Docker stack ($Profile)"
$composeArgs = @("-f", (Join-Path $RepoRoot "docker-compose.yml"))
if ($Profile -in @("full", "prod")) {
    $composeArgs += @("-f", (Join-Path $RepoRoot "docker-compose.keycloak.yml"))
}
if ($WithWazuh) {
    $composeArgs += @("-f", (Join-Path $RepoRoot "infrastructure\wazuh\docker-compose.wazuh.yml"))
}
if ($Profile -eq "prod") {
    $composeArgs += @("-f", (Join-Path $RepoRoot "docker-compose.prod.yml"))
}
$composeProfile = if ($Profile -eq "core") { @() } else { @("--profile", "full") }

Write-Host "  Validating Docker Compose configuration..." -ForegroundColor DarkGray
& docker compose @composeArgs @composeProfile config -q
if ($LASTEXITCODE -ne 0) { throw "Docker Compose config validation failed." }

if ($DryRun) {
    Write-Host "[dry-run] Validation passed. Exiting without starting containers." -ForegroundColor Yellow
    exit 0
}

Write-Step "5/8 Starting services & running Alembic migrations"
& docker compose @composeArgs @composeProfile up -d --build
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed." }

if ($WithLabTargets) {
    Write-Step "5b/8 Starting isolated laboratory targets (SSH / XRDP / Dynamic Web App)"
    & docker compose -f (Join-Path $RepoRoot "infrastructure\lab-targets\compose.yml") up -d --build
}

if (-not $SkipProvisioning -and $Profile -ne "core") {
    Write-Step "6/8 Waiting for Keycloak & provisioning lab users + RBAC (idempotent)"
    $kcReady = $false
    for ($i = 0; $i -lt 36; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:8080/realms/securepam" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
            if ($r.StatusCode -eq 200) { $kcReady = $true; break }
        } catch {}
        Start-Sleep -Seconds 5
    }
    if ($kcReady) {
        & python (Join-Path $ScriptDir "provision-keycloak-lab.py") --keycloak-url "http://127.0.0.1:8080"
    } else {
        Write-Host "  WARN: Keycloak did not respond on 127.0.0.1:8080 within timeout (if using prod profile, run provision-keycloak-lab.py inside the network)." -ForegroundColor Yellow
    }
}

Write-Step "7/8 Checking service health"
& docker compose @composeArgs @composeProfile ps

Write-Step "8/8 Endpoints"
if ($Profile -eq "prod") {
    Write-Host "  PAM Portal (HTTPS):     https://pam.securepam.test (or https://localhost)" -ForegroundColor Green
    Write-Host "  Keycloak (HTTPS):       https://auth.securepam.test" -ForegroundColor Green
    Write-Host "  Isolated Proxy Origin:  https://proxy.securepam.test" -ForegroundColor Green
} else {
    Write-Host "  Frontend:               http://localhost:3002" -ForegroundColor Green
    Write-Host "  Backend API:            http://localhost:8001/health/detailed" -ForegroundColor Green
    Write-Host "  Keycloak:               http://localhost:8080/realms/securepam" -ForegroundColor Green
    Write-Host "  OpenBao:                http://127.0.0.1:8200" -ForegroundColor Green
    Write-Host "  Prometheus / Grafana:   http://localhost:9091  |  http://localhost:3003" -ForegroundColor Green
    if ($WithWazuh) {
        Write-Host "  Wazuh Dashboard:        https://127.0.0.1:5601" -ForegroundColor Green
    }
}
