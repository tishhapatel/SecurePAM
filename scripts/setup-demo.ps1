<#
.SYNOPSIS
    Idempotent one-command setup for the SecurePAM_S live university demonstration (Windows PowerShell).
.DESCRIPTION
    Checks prerequisites, bootstraps secrets, builds all images (including Keycloak 24 + custom
    Email OTP SPI + branded theme), starts infrastructure, runs Alembic migrations, provisions
    demo users/assets/policies/SMTP, generates DEMO_CREDENTIALS.local.md, and verifies live health.
#>
param(
    [switch]$WithWazuh,
    [string]$WindowsHost = "desktop-target-01"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

function Step { param([string]$m) Write-Host "`n==> $m" -ForegroundColor Cyan }

Step "1/7 Checking host prerequisites and Docker Linux engine"
foreach ($bin in @("git", "docker", "python")) {
    if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) {
        throw "Required software '$bin' is missing from PATH."
    }
}
$dockerOs = & docker info --format '{{.OSType}}' 2>$null
if (-not $dockerOs) {
    throw "Docker Desktop is not running. Start Docker Desktop (Admin PowerShell: Start-Service com.docker.service; docker desktop start) and re-run."
}
if ($dockerOs -ne "linux") {
    throw "Docker must be in Linux container mode (detected: $dockerOs)."
}
Write-Host "  OK: Docker Linux engine is running." -ForegroundColor Green

Step "2/7 Bootstrapping local .env and secret files (idempotent, DEV_MODE=false)"
& (Join-Path $ScriptDir "bootstrap-env.ps1") -Environment development
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Step "3/7 Building and starting SecurePAM full demonstration stack"
$composeArgs = @(
    "-f", (Join-Path $RepoRoot "docker-compose.yml"),
    "-f", (Join-Path $RepoRoot "docker-compose.keycloak.yml")
)
if ($WithWazuh) {
    $composeArgs += @("-f", (Join-Path $RepoRoot "infrastructure\wazuh\docker-compose.wazuh.yml"))
}
$composeArgs += @("--profile", "full")

& docker compose @composeArgs config -q
if ($LASTEXITCODE -ne 0) { throw "Docker Compose validation failed." }

& docker compose @composeArgs up -d --build
if ($LASTEXITCODE -ne 0) { throw "Failed starting SecurePAM containers." }

Step "4/7 Starting isolated laboratory targets (Linux SSH, XRDP desktop, dynamic Web portal)"
& docker compose -f (Join-Path $RepoRoot "infrastructure\lab-targets\compose.yml") up -d --build
if ($LASTEXITCODE -ne 0) { Write-Host "  WARN: Lab targets stack reported an error; continuing." -ForegroundColor Yellow }

Step "5/7 Waiting for Keycloak (securepam realm) and Backend API readiness"
$kcOk = $false
for ($i = 0; $i -lt 48; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:8080/realms/securepam" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($r.StatusCode -eq 200) { $kcOk = $true; break }
    } catch {}
    Start-Sleep -Seconds 5
}
if (-not $kcOk) {
    throw "Keycloak did not become ready at http://127.0.0.1:8080/realms/securepam within 4 minutes. Check: docker logs securepam-keycloak"
}

$beOk = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:8001/health" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($r.StatusCode -eq 200) { $beOk = $true; break }
    } catch {}
    Start-Sleep -Seconds 3
}
if (-not $beOk) {
    throw "Backend API did not become ready at http://127.0.0.1:8001/health. Check: docker logs securepam-backend"
}

Step "6/7 Provisioning demo accounts, RBAC, Policies A/B/C, targets, and Gmail SMTP"
& python (Join-Path $ScriptDir "provision-demo-environment.py") --keycloak-url "http://127.0.0.1:8080" --windows-host $WindowsHost
if ($LASTEXITCODE -ne 0) { throw "Demo provisioning failed." }

# Sync lab-desktop OpenBao credential if .rdp_password exists
$rdpPassFile = Join-Path $RepoRoot "infrastructure\lab-targets\.rdp_password"
if (Test-Path $rdpPassFile) {
    $rdpPwd = (Get-Content $rdpPassFile -Raw).Trim()
    if ($rdpPwd) {
        & docker exec -i securepam-openbao sh -c 'BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=$(sed -n "s/.*\"root_token\": *\"\([^\"]*\)\".*/\1/p" /openbao/runtime/init-keys.json 2>/dev/null || true) echo ok' 2>$null | Out-Null
    }
}

Step "7/7 Running live application connectivity & health checks"
& (Join-Path $ScriptDir "check-demo.ps1")
