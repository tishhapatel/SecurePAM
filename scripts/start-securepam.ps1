<#
.SYNOPSIS
    Start all core, lab, browser isolation, monitoring, and Wazuh services for SecurePAM.
.DESCRIPTION
    Starts the integrated Docker Compose stack using existing persistent volumes.
    NEVER deletes volumes or resets OpenBao/Keycloak/PostgreSQL state.
.PARAMETER DryRun
    Preview commands without executing.
.PARAMETER SkipStatus
    Skip final status-securepam.ps1 output.
.PARAMETER FullLab
    Accepted for backward compatibility (full profile is now the default).
.PARAMETER WithWazuh
    Accepted for backward compatibility (Wazuh overlay is included by default).
.PARAMETER NoUnsealPrompt
    Accepted for backward compatibility.
#>
param(
    [switch]$DryRun,
    [switch]$NoUnsealPrompt,
    [switch]$FullLab,
    [switch]$WithWazuh,
    [switch]$SkipStatus,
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

Write-Step "Preflight"

$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if (-not $dockerCmd) { Write-Fail "docker CLI not found in PATH" }

$dockerVer = Wait-DockerDaemon -TimeoutSeconds 30
if (-not $dockerVer) {
    Write-Fail "Docker daemon is not responding. Start Docker Desktop and retry."
}
Write-Ok "Docker engine $dockerVer ready"

foreach ($required in @("backend", "frontend", "policy-engine", "docker-compose.yml")) {
    if (-not (Test-Path (Join-Path $Paths.RepoRoot $required))) {
        Write-Fail "Required path missing: $required"
    }
}

$validatePy = Join-Path $ScriptDir "validate-env.py"
$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if ((Test-Path $validatePy) -and $pyCmd -and (Test-Path $Paths.EnvFile)) {
    & python $validatePy --env-file $Paths.EnvFile | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Fail ".env validation failed" }
    Write-Ok "Environment file (.env) validated"
}

$composeArgs = Get-SecurePamComposeArgs -Paths $Paths -IncludeProfile
$foundationServices = @("postgres", "redis", "keycloak-postgres", "openbao")
$foundationArgs = $composeArgs + @("up", "-d") + $foundationServices
$coreLabServices = @(
    "keycloak", "backend", "frontend", "nginx",
    "ssh-target", "linux-prod", "linux-dev",
    "internal-admin-portal", "sensitive-finance-portal",
    "browser-isolation", "guacd", "guacamole",
    "prometheus", "grafana"
)
$coreLabArgs = $composeArgs + @("up", "-d") + $coreLabServices
$wazuhIndexerArgs = $composeArgs + @("up", "-d", "wazuh-certs-generator", "wazuh-indexer")
$wazuhManagerArgs = $composeArgs + @("up", "-d", "wazuh-manager")
$wazuhDashArgs = $composeArgs + @("up", "-d", "wazuh-dashboard")

Write-Step "Starting Foundation Services (PostgreSQL, Redis, OpenBao)"
if ($DryRun) {
    Write-Info "[dry-run] docker compose $($foundationArgs -join ' ')"
    Write-Info "[dry-run] Ensure OpenBao unsealed via openbao-init"
    Write-Info "[dry-run] docker compose $($coreLabArgs -join ' ')"
    Write-Info "[dry-run] docker compose $($wazuhIndexerArgs -join ' ')"
    Write-Info "[dry-run] docker compose $($wazuhManagerArgs -join ' ')"
    Write-Info "[dry-run] docker compose $($wazuhDashArgs -join ' ')"
    exit 0
}

Write-Info "Running: docker compose $($foundationArgs -join ' ')"
& docker compose @foundationArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Foundation service startup failed with exit $LASTEXITCODE"
}

foreach ($baseSvc in @("securepam-postgres", "securepam-redis", "securepam-keycloak-postgres", "securepam-openbao")) {
    if (Wait-ContainerReady -ContainerName $baseSvc -TimeoutSeconds 120) {
        Write-Ok "$baseSvc healthy"
    } else {
        Write-Fail "$baseSvc did not reach healthy state within 120s"
    }
}

$baoInitState = Get-ContainerHealthState "securepam-openbao-init"
$baoHttp = Test-HttpEndpoint -Url "https://127.0.0.1:8200/v1/sys/health" -TimeoutSec 5
if (-not $baoInitState.Exists -or ($baoInitState.Status -ne "exited") -or (-not $baoHttp) -or ($baoHttp.StatusCode -ne 200)) {
    Write-Info "Running persistent OpenBao bootstrap/unseal helper (openbao-init)..."
    & docker compose @($composeArgs + @("up", "-d", "openbao-init")) | Out-Null
    $baoHttpAfter = Test-HttpEndpoint -Url "https://127.0.0.1:8200/v1/sys/health" -TimeoutSec 5
    if (-not $baoHttpAfter -or $baoHttpAfter.StatusCode -ne 200) {
        & docker start -a securepam-openbao-init | Out-Null
    }
    if (-not (Wait-ContainerReady -ContainerName "securepam-openbao-init" -TimeoutSeconds 90 -ExpectExitedZero)) {
        Write-Fail "securepam-openbao-init did not complete cleanly"
    }
}
Write-Ok "OpenBao unsealed and tokens verified"

Write-Step "Starting Core PAM, Lab Targets & Prometheus/Grafana"
& docker compose @coreLabArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Core/Lab stack startup failed with exit $LASTEXITCODE"
}

Write-Step "Starting Wazuh Indexer, Manager & Dashboard (Staged)"
& docker compose @wazuhIndexerArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Wazuh Indexer startup failed with exit $LASTEXITCODE"
}
if (Wait-ContainerReady -ContainerName "securepam-wazuh-indexer" -TimeoutSeconds 600) {
    Write-Ok "securepam-wazuh-indexer ready"
} else {
    Write-Fail "securepam-wazuh-indexer did not become healthy within 600s"
}

& docker compose @wazuhManagerArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Wazuh Manager startup failed with exit $LASTEXITCODE"
}
if (Wait-ContainerReady -ContainerName "securepam-wazuh-manager" -TimeoutSeconds 600) {
    Write-Ok "securepam-wazuh-manager ready"
} else {
    Write-Fail "securepam-wazuh-manager did not become healthy within 600s"
}

& docker compose @wazuhDashArgs
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Wazuh Dashboard startup failed with exit $LASTEXITCODE"
}

Write-Step "Waiting for Service Readiness"
$waitExitZero = @("securepam-openbao-init", "securepam-wazuh-certs")
foreach ($c in $waitExitZero) {
    $st = Get-ContainerHealthState $c
    if ($st.Exists) {
        $ok = Wait-ContainerReady -ContainerName $c -TimeoutSeconds 90 -ExpectExitedZero
        if ($ok) { Write-Ok "$c finished cleanly" } else { Write-Fail "$c did not exit 0 (status=$($st.Status), exit=$($st.ExitCode))" }
    }
}

$criticalServices = @(
    @{ Name = "securepam-postgres"; Timeout = 90 },
    @{ Name = "securepam-redis"; Timeout = 60 },
    @{ Name = "securepam-openbao"; Timeout = 60 },
    @{ Name = "securepam-keycloak"; Timeout = 180 },
    @{ Name = "securepam-backend"; Timeout = 120 },
    @{ Name = "securepam-frontend"; Timeout = 60 },
    @{ Name = "securepam-nginx"; Timeout = 60 },
    @{ Name = "securepam-linux-prod"; Timeout = 90 },
    @{ Name = "securepam-linux-dev"; Timeout = 90 },
    @{ Name = "securepam-internal-admin-portal"; Timeout = 60 },
    @{ Name = "securepam-sensitive-finance-portal"; Timeout = 60 },
    @{ Name = "securepam-browser-isolation"; Timeout = 90 },
    @{ Name = "securepam-guacd"; Timeout = 60 },
    @{ Name = "securepam-guacamole"; Timeout = 90 },
    @{ Name = "securepam-prometheus"; Timeout = 90 },
    @{ Name = "securepam-grafana"; Timeout = 120 },
    @{ Name = "securepam-wazuh-indexer"; Timeout = 600 },
    @{ Name = "securepam-wazuh-manager"; Timeout = 600 },
    @{ Name = "securepam-wazuh-dashboard"; Timeout = 360 }
)

foreach ($svc in $criticalServices) {
    $ok = Wait-ContainerReady -ContainerName $svc.Name -TimeoutSeconds $svc.Timeout
    if ($ok) {
        Write-Ok "$($svc.Name) ready"
    } else {
        Write-Warn "$($svc.Name) not healthy yet within $($svc.Timeout)s"
    }
}

if (-not $SkipStatus) {
    Write-Step "Status Summary"
    & (Join-Path $ScriptDir "status-securepam.ps1")
}
