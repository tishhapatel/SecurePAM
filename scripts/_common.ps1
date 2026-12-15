<#
.SYNOPSIS
    Shared helper functions for SecurePAM Windows PowerShell operations scripts.
    Dot-sourced by scripts/*.ps1; never logs or prints secret values from .env.
#>

function Write-Info { param([string]$Msg) Write-Host "  .. $Msg" -ForegroundColor DarkGray }
function Write-Ok   { param([string]$Msg) Write-Host "  OK $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "  !! $Msg" -ForegroundColor Yellow }
function Write-Fail { param([string]$Msg) Write-Host "  XX $Msg" -ForegroundColor Red; exit 1 }
function Write-Step { param([string]$Msg) Write-Host "`n== $Msg" -ForegroundColor Cyan }

function Get-SecurePamPaths {
    param([string]$ScriptDir)
    $repoRoot = Split-Path -Parent $ScriptDir
    return @{
        RepoRoot        = $repoRoot
        ComposeFile     = (Join-Path $repoRoot "docker-compose.yml")
        KeycloakCompose = (Join-Path $repoRoot "docker-compose.keycloak.yml")
        WazuhCompose    = (Join-Path $repoRoot "infrastructure\wazuh\docker-compose.wazuh.yml")
        EnvFile         = (Join-Path $repoRoot ".env")
    }
}

function Read-EnvMap {
    param([string]$EnvPath)
    $map = @{}
    if (-not (Test-Path $EnvPath)) { return $map }
    foreach ($rawLine in Get-Content -Path $EnvPath) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) { continue }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $line.Substring(0, $idx).Trim()
        $val = $line.Substring($idx + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
            if ($val.Length -ge 2) { $val = $val.Substring(1, $val.Length - 2) }
        }
        $map[$key] = $val
    }
    return $map
}

function Get-EnvOrDefault {
    param([hashtable]$EnvMap, [string]$Key, [string]$Default)
    $procVal = [Environment]::GetEnvironmentVariable($Key)
    if (-not [string]::IsNullOrWhiteSpace($procVal)) { return $procVal }
    if ($EnvMap -and $EnvMap.ContainsKey($Key) -and -not [string]::IsNullOrWhiteSpace($EnvMap[$Key])) {
        return $EnvMap[$Key]
    }
    return $Default
}

function Get-SecurePamComposeArgs {
    param([hashtable]$Paths, [switch]$IncludeProfile)
    $argsList = @("-f", $Paths.ComposeFile)
    if ($Paths.KeycloakCompose -and (Test-Path $Paths.KeycloakCompose)) {
        $argsList += @("-f", $Paths.KeycloakCompose)
    }
    if (Test-Path $Paths.WazuhCompose) {
        $argsList += @("-f", $Paths.WazuhCompose)
    }
    if ($IncludeProfile) {
        $argsList += @("--profile", "full")
    }
    return $argsList
}

function Test-TcpPort {
    param([string]$Address = "127.0.0.1", [int]$Port, [int]$TimeoutMs = 1500)
    try {
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $connect = $tcpClient.BeginConnect($Address, $Port, $null, $null)
        $wait = $connect.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $wait) {
            $tcpClient.Close()
            return $false
        }
        $tcpClient.EndConnect($connect)
        $tcpClient.Close()
        return $true
    } catch {
        return $false
    }
}

function Test-HttpEndpoint {
    param(
        [string]$Url,
        [int]$TimeoutSec = 5,
        [string]$BasicUser = "",
        [string]$BasicPass = ""
    )
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($Url)
            $req.Method = "GET"
            $req.KeepAlive = $false
            $req.Timeout = $TimeoutSec * 1000
            $req.ReadWriteTimeout = $TimeoutSec * 1000
            $req.AllowAutoRedirect = $true
            $req.ServerCertificateValidationCallback = { $true }
            if ($BasicUser -and $BasicPass) {
                $pair = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("${BasicUser}:${BasicPass}"))
                $req.Headers["Authorization"] = "Basic $pair"
            }
            $resp = $req.GetResponse()
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $body = $sr.ReadToEnd()
            $sr.Close()
            $code = [int]$resp.StatusCode
            $resp.Close()
            return @{ StatusCode = $code; Content = $body }
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $errResp = $_.Exception.Response
                $code = [int]$errResp.StatusCode
                $body = ""
                try {
                    $sr = New-Object System.IO.StreamReader($errResp.GetResponseStream())
                    $body = $sr.ReadToEnd()
                    $sr.Close()
                } catch {}
                $errResp.Close()
                return @{ StatusCode = $code; Content = $body }
            }
        } catch {}
        if ($attempt -eq 0) { Start-Sleep -Milliseconds 300 }
    }
    return $null
}

function Get-ContainerHealthState {
    param([string]$ContainerName)
    $fmt = '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.ExitCode}}'
    $out = & docker inspect --format $fmt $ContainerName 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $out) {
        return @{ Exists = $false; Status = "missing"; Health = "none"; ExitCode = -1 }
    }
    $parts = ($out.Trim()).Split("|")
    return @{
        Exists   = $true
        Status   = $parts[0]
        Health   = $parts[1]
        ExitCode = [int]$parts[2]
    }
}

function Wait-DockerDaemon {
    param([int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $ver = & docker info --format '{{.ServerVersion}}' 2>$null
        if ($LASTEXITCODE -eq 0 -and $ver) {
            return $ver.Trim()
        }
        Start-Sleep -Seconds 3
    }
    return $null
}

function Wait-ContainerReady {
    param(
        [string]$ContainerName,
        [int]$TimeoutSeconds = 180,
        [switch]$ExpectExitedZero
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $st = Get-ContainerHealthState -ContainerName $ContainerName
        if ($ExpectExitedZero) {
            if ($st.Status -eq "exited" -and $st.ExitCode -eq 0) { return $true }
            if ($st.Status -eq "exited" -and $st.ExitCode -ne 0) { return $false }
        } else {
            if ($st.Status -eq "running" -and ($st.Health -eq "healthy" -or $st.Health -eq "none")) {
                return $true
            }
        }
        Start-Sleep -Seconds 3
    }
    return $false
}
