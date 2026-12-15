<#
.SYNOPSIS
    SecurePAM status report for Windows environments.
.DESCRIPTION
    READ-ONLY health report for the integrated SecurePAM Docker Compose environment.
    Changes nothing: no start/stop/restart, no writes, no secrets read or printed.
    Every row is a real check (HTTP/TCP protocol response or Docker container state).
.PARAMETER NoColor
    Disable colored ANSI output.
#>
param(
    [switch]$NoColor,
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

$PostgresPort     = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "POSTGRES_HOST_PORT" -Default "5433")
$RedisPort        = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "REDIS_HOST_PORT" -Default "6380")
$BackendPort      = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "BACKEND_PORT" -Default "8001")
$NginxPort        = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "NGINX_HTTP_PORT" -Default "80")
$PrometheusPort   = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "PROMETHEUS_PORT" -Default "19090")
$WazuhIndexerPort = [int](Get-EnvOrDefault -EnvMap $EnvMap -Key "WAZUH_INDEXER_HOST_PORT" -Default "19200")

$global:BadCount = 0

function Write-StateRow {
    param(
        [string]$Name,
        [string]$State,
        [string]$Detail,
        [bool]$Managed = $true
    )

    $padName = $Name.PadRight(36)
    $padState = $State.PadRight(10)

    if ($NoColor) {
        Write-Host "$padName $padState $Detail"
    } else {
        $color = switch ($State.ToLower()) {
            "healthy"  { "Green" }
            "stopped"  { "Red" }
            "sealed"   { "Magenta" }
            "degraded" { "Yellow" }
            default    { "DarkGray" }
        }
        Write-Host -NoNewline $padName
        Write-Host -NoNewline " "
        Write-Host -NoNewline -ForegroundColor $color $padState
        Write-Host " $Detail"
    }

    if ($Managed -and ($State -ne "healthy")) {
        $global:BadCount++
    }
}

function Show-ContainerState {
    param([string]$Label, [string]$ContainerName, [bool]$Managed = $true)
    $st = Get-ContainerHealthState -ContainerName $ContainerName
    if (-not $st.Exists) {
        Write-StateRow $Label "stopped" "container $ContainerName missing" $Managed
    } elseif ($st.Status -eq "running" -and ($st.Health -eq "healthy" -or $st.Health -eq "none")) {
        Write-StateRow $Label "healthy" "$ContainerName ($($st.Health))" $Managed
    } elseif ($st.Status -eq "running") {
        Write-StateRow $Label "degraded" "$ContainerName status=$($st.Status) health=$($st.Health)" $Managed
    } else {
        Write-StateRow $Label "stopped" "$ContainerName status=$($st.Status)" $Managed
    }
}

Write-Host "SecurePAM Status (Windows) - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host ("-" * 88)
Write-Host "Infrastructure"

$dockerVer = & docker info --format '{{.ServerVersion}}' 2>$null
if ($LASTEXITCODE -eq 0 -and $dockerVer) {
    Write-StateRow "Docker engine" "healthy" "engine $($dockerVer.Trim())" $true
} else {
    Write-StateRow "Docker engine" "stopped" "Docker daemon not answering" $true
}

if (Test-TcpPort -Port $PostgresPort) {
    $pg = Get-ContainerHealthState "securepam-postgres"
    Write-StateRow "PostgreSQL :$PostgresPort" $(if ($pg.Health -eq "healthy") { "healthy" } else { "degraded" }) "TCP open, container health=$($pg.Health)" $true
} else {
    Write-StateRow "PostgreSQL :$PostgresPort" "stopped" "port $PostgresPort closed" $true
}

if (Test-TcpPort -Port $RedisPort) {
    $rd = Get-ContainerHealthState "securepam-redis"
    Write-StateRow "Redis :$RedisPort" $(if ($rd.Health -eq "healthy") { "healthy" } else { "degraded" }) "TCP open, container health=$($rd.Health)" $true
} else {
    Write-StateRow "Redis :$RedisPort" "stopped" "port $RedisPort closed" $true
}

$baoHealth = Test-HttpEndpoint -Url "https://127.0.0.1:8200/v1/sys/health" -TimeoutSec 8
if ($baoHealth -and $baoHealth.StatusCode -eq 200) {
    Write-StateRow "OpenBao :8200" "healthy" "initialized and unsealed (HTTP 200)" $true
} elseif ($baoHealth -and $baoHealth.StatusCode -eq 503) {
    Write-StateRow "OpenBao :8200" "sealed" "OpenBao is sealed (HTTP 503)" $true
} elseif (Test-TcpPort -Port 8200) {
    Write-StateRow "OpenBao :8200" "degraded" "port 8200 open, status=$($baoHealth.StatusCode)" $true
} else {
    Write-StateRow "OpenBao :8200" "stopped" "port 8200 closed" $true
}

$kcHttp = Test-HttpEndpoint -Url "http://localhost:8080/realms/securepam" -TimeoutSec 8
if ($kcHttp -and $kcHttp.StatusCode -eq 200) {
    Write-StateRow "Keycloak :8080" "healthy" "realm 'securepam' answers (HTTP 200)" $true
} elseif (Test-TcpPort -Port 8080) {
    Write-StateRow "Keycloak :8080" "degraded" "port 8080 open, HTTP $($kcHttp.StatusCode)" $true
} else {
    Write-StateRow "Keycloak :8080" "stopped" "port 8080 closed" $true
}

Show-ContainerState "Guacamole guacd" "securepam-guacd" $true

$guacHttp = Test-HttpEndpoint -Url "http://127.0.0.1:8081/guacamole/" -TimeoutSec 8
if ($guacHttp -and $guacHttp.StatusCode -eq 200) {
    Write-StateRow "Guacamole web :8081" "healthy" "web app answers (HTTP 200)" $true
} elseif (Test-TcpPort -Port 8081) {
    Write-StateRow "Guacamole web :8081" "degraded" "port 8081 open, HTTP $($guacHttp.StatusCode)" $true
} else {
    Write-StateRow "Guacamole web :8081" "stopped" "port 8081 closed" $true
}

$isoHttp = Test-HttpEndpoint -Url "http://127.0.0.1:6090/health" -TimeoutSec 8
if ($isoHttp -and $isoHttp.StatusCode -eq 200) {
    Write-StateRow "Browser isolation :6090" "healthy" "daemon /health answers OK" $true
} elseif (Test-TcpPort -Port 6090) {
    Write-StateRow "Browser isolation :6090" "degraded" "port 6090 open, HTTP $($isoHttp.StatusCode)" $true
} else {
    Write-StateRow "Browser isolation :6090" "stopped" "port 6090 closed" $true
}

$ngxHttp = Test-HttpEndpoint -Url "http://127.0.0.1:${NginxPort}/health" -TimeoutSec 8
if ($ngxHttp -and $ngxHttp.StatusCode -eq 200) {
    $ngxTls = Test-HttpEndpoint -Url "https://127.0.0.1/health" -TimeoutSec 8
    $tlsNote = if ($ngxTls -and $ngxTls.StatusCode -eq 200) { "/health OK (HTTP + HTTPS)" } else { "/health OK" }
    Write-StateRow "NGINX Gateway :$NginxPort/:443" "healthy" $tlsNote $true
} elseif (Test-TcpPort -Port $NginxPort) {
    Write-StateRow "NGINX Gateway :$NginxPort/:443" "degraded" "port $NginxPort open, HTTP $($ngxHttp.StatusCode)" $true
} else {
    Write-StateRow "NGINX Gateway :$NginxPort/:443" "stopped" "port $NginxPort closed" $true
}

Write-Host "Applications & Lab Targets"

$beHttp = Test-HttpEndpoint -Url "http://127.0.0.1:${BackendPort}/health/ready" -TimeoutSec 8
if ($beHttp -and $beHttp.StatusCode -eq 200) {
    Write-StateRow "Backend API :$BackendPort" "healthy" "/health/ready OK" $true
} elseif (Test-TcpPort -Port $BackendPort) {
    Write-StateRow "Backend API :$BackendPort" "degraded" "port $BackendPort open, HTTP $($beHttp.StatusCode)" $true
} else {
    Write-StateRow "Backend API :$BackendPort" "stopped" "port $BackendPort closed" $true
}

$feHttp = Test-HttpEndpoint -Url "http://127.0.0.1:3002/" -TimeoutSec 8
if ($feHttp -and $feHttp.StatusCode -eq 200) {
    Write-StateRow "Frontend UI :3002" "healthy" "Vite UI responds (HTTP 200)" $true
} elseif (Test-TcpPort -Port 3002) {
    Write-StateRow "Frontend UI :3002" "degraded" "port 3002 open, HTTP $($feHttp.StatusCode)" $true
} else {
    Write-StateRow "Frontend UI :3002" "stopped" "port 3002 closed" $true
}

Show-ContainerState "Linux Prod (SSH)" "securepam-linux-prod" $true
Show-ContainerState "Linux Dev (SSH)" "securepam-linux-dev" $true
Show-ContainerState "Internal Admin Portal" "securepam-internal-admin-portal" $true
Show-ContainerState "Sensitive Finance Portal" "securepam-sensitive-finance-portal" $true

Write-Host "Monitoring & SIEM"

$promHttp = Test-HttpEndpoint -Url "http://127.0.0.1:${PrometheusPort}/-/healthy" -TimeoutSec 8
if ($promHttp -and $promHttp.StatusCode -eq 200) {
    Write-StateRow "Prometheus :$PrometheusPort" "healthy" "/-/healthy OK" $true
} elseif (Test-TcpPort -Port $PrometheusPort) {
    Write-StateRow "Prometheus :$PrometheusPort" "degraded" "port $PrometheusPort open, HTTP $($promHttp.StatusCode)" $true
} else {
    Write-StateRow "Prometheus :$PrometheusPort" "stopped" "port $PrometheusPort closed" $true
}

$grafHttp = Test-HttpEndpoint -Url "http://127.0.0.1:3003/api/health" -TimeoutSec 8
if ($grafHttp -and $grafHttp.StatusCode -eq 200) {
    Write-StateRow "Grafana :3003" "healthy" "/api/health OK" $true
} elseif (Test-TcpPort -Port 3003) {
    Write-StateRow "Grafana :3003" "degraded" "port 3003 open, HTTP $($grafHttp.StatusCode)" $true
} else {
    Write-StateRow "Grafana :3003" "stopped" "port 3003 closed" $true
}

if (Test-TcpPort -Port $WazuhIndexerPort) {
    Show-ContainerState "Wazuh Indexer :$WazuhIndexerPort" "securepam-wazuh-indexer" $true
} else {
    Write-StateRow "Wazuh Indexer :$WazuhIndexerPort" "stopped" "port $WazuhIndexerPort closed" $true
}

Show-ContainerState "Wazuh Manager" "securepam-wazuh-manager" $true

$wdHttp = Test-HttpEndpoint -Url "https://127.0.0.1:5601/api/status" -TimeoutSec 8
if ($wdHttp -and ($wdHttp.StatusCode -eq 200 -or $wdHttp.StatusCode -eq 401 -or $wdHttp.StatusCode -eq 302)) {
    Write-StateRow "Wazuh Dashboard :5601" "healthy" "HTTPS responds (HTTP $($wdHttp.StatusCode))" $true
} elseif (Test-TcpPort -Port 5601) {
    Write-StateRow "Wazuh Dashboard :5601" "degraded" "port 5601 open, HTTPS not ready" $true
} else {
    Write-StateRow "Wazuh Dashboard :5601" "stopped" "port 5601 closed" $true
}

Write-Host ("-" * 88)
if ($global:BadCount -eq 0) {
    Write-Host "All managed components are healthy." -ForegroundColor Green
    exit 0
} else {
    Write-Host "$($global:BadCount) managed component(s) not healthy. Run: .\scripts\start-demo.ps1" -ForegroundColor Yellow
    exit 1
}
