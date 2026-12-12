<#
.SYNOPSIS
    Idempotent environment and local secret bootstrap for SecurePAM (Windows PowerShell).
.DESCRIPTION
    Generates missing .env configuration and local secret files with cryptographically strong
    random credentials without overwriting already-configured secrets.
#>
param(
    [string]$EnvFile = "",
    [ValidateSet("development", "production")]
    [string]$Environment = "development",
    [switch]$DevMode,
    [switch]$ForceRegenerate
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
if (-not $EnvFile) { $EnvFile = Join-Path $RepoRoot ".env" }
$ExampleFile = Join-Path $RepoRoot ".env.example"

function New-RandomHex {
    param([int]$Bytes = 32)
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return ([System.BitConverter]::ToString($buf) -replace '-', '').ToLowerInvariant()
}

function New-StrongPassword {
    param([int]$Length = 24)
    # Complex password safe for shell, Docker Compose, URLs, and Wazuh API/Indexer (no $, %, #, @, /, :, ?)
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789._-"
    $buf = New-Object byte[] $Length
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    $out = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $Length; $i++) {
        [void]$out.Append($chars[$buf[$i] % $chars.Length])
    }
    return "Sp!" + $out.ToString() + "9a"
}

$Placeholders = @(
    "",
    "change-this",
    "change-this-in-production",
    "change-this-redis-password",
    "change-this-to-a-secure-random-string-in-production",
    "securepam_dev_password",
    "admin",
    "guacadmin",
    "SET_LOCALLY_AFTER_ROTATION"
)

if (-not (Test-Path $EnvFile)) {
    Copy-Item $ExampleFile $EnvFile
    Write-Host "[bootstrap-env] Created $EnvFile from .env.example" -ForegroundColor Green
}

$lines = [System.Collections.Generic.List[string]](Get-Content $EnvFile)
$kv = @{}
foreach ($l in $lines) {
    $t = $l.Trim()
    if ($t -and -not $t.StartsWith("#") -and $t.Contains("=")) {
        $idx = $t.IndexOf("=")
        $kv[$t.Substring(0, $idx).Trim()] = $t.Substring($idx + 1).Trim()
    }
}

function Set-EnvKey {
    param([string]$Key, [string]$Value)
    $kv[$Key] = $Value
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^\s*$([regex]::Escape($Key))\s*=") {
            $lines[$i] = "$Key=$Value"
            return
        }
    }
    $lines.Add("$Key=$Value")
}

function Ensure-Secret {
    param([string]$Key, [scriptblock]$Generator)
    $cur = if ($kv.ContainsKey($Key)) { $kv[$Key] } else { "" }
    if ($ForceRegenerate -or ($Placeholders -contains $cur)) {
        $val = & $Generator
        Set-EnvKey $Key $val
    }
}

# Core secrets
Ensure-Secret "SECRET_KEY" { New-RandomHex 32 }
Ensure-Secret "POSTGRES_PASSWORD" { New-RandomHex 20 }
Ensure-Secret "REDIS_PASSWORD" { New-RandomHex 20 }
Ensure-Secret "KEYCLOAK_DB_PASSWORD" { New-RandomHex 20 }
Ensure-Secret "KEYCLOAK_ADMIN_PASSWORD" { New-StrongPassword 18 }
Ensure-Secret "KEYCLOAK_CLIENT_SECRET" { New-RandomHex 24 }
Ensure-Secret "KEYCLOAK_AUDIT_CLIENT_SECRET" { New-RandomHex 24 }
Ensure-Secret "KEYCLOAK_WEBHOOK_SECRET" { New-RandomHex 32 }
Ensure-Secret "GUACAMOLE_ADMIN_PASSWORD" { New-StrongPassword 18 }
Ensure-Secret "GRAFANA_ADMIN_PASSWORD" { New-StrongPassword 18 }
Ensure-Secret "WAZUH_PASSWORD" { New-StrongPassword 18 }
Ensure-Secret "WAZUH_INDEXER_PASSWORD" { New-StrongPassword 18 }

# Mode and integration defaults
Set-EnvKey "ENVIRONMENT" $Environment
Set-EnvKey "DEV_MODE" ($(if ($DevMode -and $Environment -ne "production") { "true" } else { "false" }))
Set-EnvKey "DEBUG" ($(if ($Environment -eq "production") { "false" } else { "false" }))
Set-EnvKey "KEYCLOAK_URL" ($(if ($kv["KEYCLOAK_URL"]) { $kv["KEYCLOAK_URL"] } else { "http://localhost:8080" }))
Set-EnvKey "KEYCLOAK_INTERNAL_URL" ($(if ($kv["KEYCLOAK_INTERNAL_URL"]) { $kv["KEYCLOAK_INTERNAL_URL"] } else { "http://keycloak:8080" }))
Set-EnvKey "KEYCLOAK_ENFORCE_STEP_UP_MFA" "true"
Set-EnvKey "KEYCLOAK_MFA_SYNC_ENABLED" "true"
Set-EnvKey "KEYCLOAK_USER_SYNC_ENABLED" "true"
Set-EnvKey "RDP_GATEWAY_ENABLED" "true"
Set-EnvKey "BROWSER_ISOLATION_ENABLED" "true"
Set-EnvKey "BROWSER_ISOLATION_TOKEN_FILE" "/run/secrets/isolation_token"
Set-EnvKey "WEB_PROXY_ENABLED" "true"
Set-EnvKey "PROMETHEUS_ENABLED" "true"

# Keep derived URLs synchronized with generated passwords
$pgUser = if ($kv["POSTGRES_USER"]) { $kv["POSTGRES_USER"] } else { "securepam" }
$pgDb = if ($kv["POSTGRES_DB"]) { $kv["POSTGRES_DB"] } else { "securepam" }
$pgHost = if ($kv["POSTGRES_HOST"]) { $kv["POSTGRES_HOST"] } else { "postgres" }
$pgPort = if ($kv["POSTGRES_PORT"]) { $kv["POSTGRES_PORT"] } else { "5432" }
Set-EnvKey "DATABASE_URL" "postgresql+asyncpg://${pgUser}:$($kv['POSTGRES_PASSWORD'])@${pgHost}:${pgPort}/${pgDb}"
$rdHost = if ($kv["REDIS_HOST"]) { $kv["REDIS_HOST"] } else { "redis" }
$rdPort = if ($kv["REDIS_PORT"]) { $kv["REDIS_PORT"] } else { "6379" }
$rdDb = if ($kv["REDIS_DB"]) { $kv["REDIS_DB"] } else { "0" }
Set-EnvKey "REDIS_URL" "redis://:$($kv['REDIS_PASSWORD'])@${rdHost}:${rdPort}/${rdDb}"

# CORS origins covering local dev + HTTPS proxy origin
if (-not $kv["BACKEND_CORS_ORIGINS"] -or $kv["BACKEND_CORS_ORIGINS"] -eq '["http://localhost:3000","http://localhost:5173"]') {
    Set-EnvKey "BACKEND_CORS_ORIGINS" '["http://localhost:3000","http://localhost:3002","http://localhost:5173","https://pam.securepam.test","https://localhost"]'
}

[System.IO.File]::WriteAllLines($EnvFile, $lines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "[bootstrap-env] Updated $EnvFile cleanly (secrets not printed)." -ForegroundColor Green

# Browser isolation bearer token
$IsoTokenFile = Join-Path $RepoRoot "infrastructure\browser-isolation\.isolation_token"
if ($ForceRegenerate -or -not (Test-Path $IsoTokenFile) -or ((Get-Content $IsoTokenFile -Raw -ErrorAction SilentlyContinue).Trim().Length -lt 32)) {
    [System.IO.File]::WriteAllText($IsoTokenFile, (New-RandomHex 32), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "[bootstrap-env] Generated $IsoTokenFile" -ForegroundColor Green
}

# Lab targets secrets (if directory exists)
$LabDir = Join-Path $RepoRoot "infrastructure\lab-targets"
if (Test-Path $LabDir) {
    $LabEnv = Join-Path $LabDir ".env"
    if ($ForceRegenerate -or -not (Test-Path $LabEnv)) {
        $sshPass = New-StrongPassword 16
        [System.IO.File]::WriteAllText($LabEnv, "LAB_SSH_PASSWORD=$sshPass`n", (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "[bootstrap-env] Generated $LabEnv" -ForegroundColor Green
    }
    $RdpPassFile = Join-Path $LabDir ".rdp_password"
    if ($ForceRegenerate -or -not (Test-Path $RdpPassFile)) {
        [System.IO.File]::WriteAllText($RdpPassFile, (New-StrongPassword 16), (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "[bootstrap-env] Generated $RdpPassFile" -ForegroundColor Green
    }
}

# Validate final .env
$py = Get-Command python -ErrorAction SilentlyContinue
if ($py) {
    & python (Join-Path $ScriptDir "validate-env.py") --env-file $EnvFile
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
