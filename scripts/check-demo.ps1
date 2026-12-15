<#
.SYNOPSIS
    Verify end-to-end health and connectivity of the SecurePAM demonstration environment.
.DESCRIPTION
    Performs read-only checks on containers, HTTP/HTTPS endpoints, OpenBao seal/audit state,
    SSH target reachability & pinned known_hosts, internal web portals, Wazuh agents/rules,
    and Prometheus/Grafana metrics without mutating state or printing secrets.
#>
param(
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

$NginxPort      = Get-EnvOrDefault -EnvMap $EnvMap -Key "NGINX_HTTP_PORT" -Default "80"
$PrometheusPort = Get-EnvOrDefault -EnvMap $EnvMap -Key "PROMETHEUS_PORT" -Default "19090"

& (Join-Path $ScriptDir "status-securepam.ps1")
$statusExit = $LASTEXITCODE

Write-Step "Deep Connectivity & Integration Checks"
$failures = 0

$authCfg = Test-HttpEndpoint -Url "http://127.0.0.1:${NginxPort}/api/v1/auth/config" -TimeoutSec 5
if ($authCfg -and $authCfg.StatusCode -eq 200 -and ($authCfg.Content -match '"dev_mode":false')) {
    Write-Ok "NGINX /api/v1/auth/config live with Keycloak OIDC (dev_mode=false)"
} else {
    Write-Warn "Unexpected /api/v1/auth/config response: code=$($authCfg.StatusCode)"
    $failures++
}

$ngxHttps = Test-HttpEndpoint -Url "https://127.0.0.1/health" -TimeoutSec 5
if ($ngxHttps -and $ngxHttps.StatusCode -eq 200) {
    Write-Ok "NGINX HTTPS :443 TLS /health responding cleanly"
} else {
    Write-Warn "NGINX HTTPS :443 check returned code=$($ngxHttps.StatusCode)"
    $failures++
}

$healthReady = Test-HttpEndpoint -Url "http://127.0.0.1:${NginxPort}/health/ready" -TimeoutSec 6
if ($healthReady -and $healthReady.StatusCode -eq 200 -and ($healthReady.Content -match '"status":"ready"|"status":"healthy"')) {
    Write-Ok "NGINX /health/ready reports ready (PostgreSQL & Redis healthy)"
} else {
    Write-Warn "NGINX /health/ready check failed (code=$($healthReady.StatusCode))"
    $failures++
}

$healthDet = Test-HttpEndpoint -Url "http://127.0.0.1:${NginxPort}/health/detailed" -TimeoutSec 4
if ($healthDet -and $healthDet.StatusCode -eq 401) {
    Write-Ok "/health/detailed requires authentication (HTTP 401 fail-closed)"
} else {
    Write-Warn "/health/detailed unexpected unauthenticated status: code=$($healthDet.StatusCode)"
    $failures++
}

$baoAuditLen = & docker exec securepam-openbao sh -c "wc -l < /openbao/logs/audit.log" 2>$null
if ($LASTEXITCODE -eq 0 -and ([int]$baoAuditLen.Trim() -gt 0)) {
    Write-Ok "OpenBao audit.log active ($($baoAuditLen.Trim()) lines)"
} else {
    Write-Warn "OpenBao audit.log missing or empty"
    $failures++
}

$connCheckPy = @'
import socket, urllib.request
for host, port in (("172.29.0.11", 22), ("172.29.0.12", 22)):
    s = socket.create_connection((host, port), timeout=3)
    banner = s.recv(64).decode(errors="ignore").strip()
    s.close()
    assert banner.startswith("SSH-"), f"Bad SSH banner from {host}: {banner}"
with open("/data/ssh/known_hosts") as f:
    kh = f.read()
assert "172.29.0.11" in kh and "172.29.0.12" in kh, "Missing pinned host key in /data/ssh/known_hosts"
for app_url in ("http://internal-admin-portal:8080/health", "http://sensitive-finance-portal:8080/health"):
    with urllib.request.urlopen(app_url, timeout=3) as r:
        assert r.status == 200
print("OK")
'@
$connRes = $connCheckPy | docker exec -i securepam-backend python - 2>$null
if ($LASTEXITCODE -eq 0 -and $connRes.Trim() -eq "OK") {
    Write-Ok "Backend -> SSH targets (172.29.0.11/.12 + known_hosts) & web portals verified"
} else {
    Write-Warn "Backend -> target connectivity check failed"
    $failures++
}

$isoCheck = docker exec securepam-browser-isolation python3 -c "import urllib.request; assert urllib.request.urlopen('http://sensitive-finance-portal:8080/health', timeout=3).status == 200; print('OK')" 2>$null
if ($LASTEXITCODE -eq 0 -and $isoCheck.Trim() -eq "OK") {
    Write-Ok "Browser Isolation -> Sensitive Finance Portal connectivity verified"
} else {
    Write-Warn "Browser Isolation -> Sensitive Finance Portal check failed"
    $failures++
}

$agents = & docker exec securepam-wazuh-manager /var/ossec/bin/agent_control -l 2>$null
if (($agents -match "securepam-linux-prod.*Active") -and ($agents -match "securepam-linux-dev.*Active")) {
    Write-Ok "Wazuh agents securepam-linux-prod & securepam-linux-dev are Active"
} else {
    Write-Warn "One or both Linux target Wazuh agents are not Active yet"
    $failures++
}

$promUp = Test-HttpEndpoint -Url "http://127.0.0.1:${PrometheusPort}/api/v1/query?query=up%7Bjob%3D%22securepam-backend%22%7D" -TimeoutSec 4
if ($promUp -and $promUp.StatusCode -eq 200 -and ($promUp.Content -match '"1"')) {
    Write-Ok "Prometheus scrape target securepam-backend is UP (1)"
} else {
    Write-Warn "Prometheus scrape target securepam-backend not reporting 1"
    $failures++
}

$grafUser = Get-EnvOrDefault -EnvMap $EnvMap -Key "GRAFANA_ADMIN_USER" -Default "admin"
$grafPass = Get-EnvOrDefault -EnvMap $EnvMap -Key "GRAFANA_ADMIN_PASSWORD" -Default "admin"
$grafProxy = Test-HttpEndpoint -Url "http://127.0.0.1:3003/api/datasources/proxy/uid/prometheus/api/v1/query?query=up" -TimeoutSec 15 -BasicUser $grafUser -BasicPass $grafPass
if ($grafProxy -and $grafProxy.StatusCode -eq 200 -and ($grafProxy.Content -match '"status":"success"')) {
    Write-Ok "Grafana Prometheus datasource proxy responds cleanly"
} else {
    Write-Warn "Grafana datasource proxy check returned HTTP $($grafProxy.StatusCode)"
    $failures++
}

if ($statusExit -ne 0 -or $failures -gt 0) {
    Write-Fail "Verification finished with $failures deep check failure(s) and status exit $statusExit."
}
Write-Ok "All SecurePAM demonstration checks passed."
