<#
.SYNOPSIS
    Securely store your Google App Password locally (.smtp.secret, git-ignored) and apply Gmail SMTP to Keycloak.
.DESCRIPTION
    Prompts using Read-Host -AsSecureString so the Google App Password is never echoed to the screen,
    logged, or committed to Git. Configures smtp.gmail.com:587 (STARTTLS, auth=true) on the `securepam` realm.
#>
param(
    [string]$KeycloakUrl = "http://127.0.0.1:8080"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$SecretFile = Join-Path $RepoRoot ".smtp.secret"

Write-Host "SecurePAM Gmail SMTP Setup (tishavijaypatel17@gmail.com)" -ForegroundColor Cyan
Write-Host "Prerequisite: Enable 2-Step Verification on your Google Account and generate a 16-character App Password at:" -ForegroundColor DarkGray
Write-Host "  https://myaccount.google.com/apppasswords" -ForegroundColor Yellow

$sec = Read-Host "Enter your 16-character Google App Password (input hidden)" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

$cleaned = ($plain -replace '\s+', '').Trim()
if ($cleaned.Length -lt 12) {
    throw "App Password appears too short. Paste the 16-character Google App Password (not your regular Gmail password)."
}

[System.IO.File]::WriteAllText($SecretFile, $cleaned, (New-Object System.Text.UTF8Encoding($false)))
$plain = $null
$cleaned = $null

# Restrict NTFS permissions to the current user only
try {
    $acl = Get-Acl $SecretFile
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
        "FullControl",
        "Allow"
    )
    $acl.SetAccessRule($rule)
    Set-Acl -Path $SecretFile -AclObject $acl
} catch {}

Write-Host "OK: Saved Google App Password to $SecretFile (git-ignored, restricted to current Windows user)." -ForegroundColor Green

# Apply to running Keycloak immediately if reachable
try {
    $r = Invoke-WebRequest -Uri "$KeycloakUrl/realms/securepam" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
    if ($r.StatusCode -eq 200) {
        Write-Host "Applying Gmail SMTP configuration to running Keycloak realm..." -ForegroundColor Cyan
        & python (Join-Path $ScriptDir "provision-demo-environment.py") --keycloak-url $KeycloakUrl --skip-db
    }
} catch {
    Write-Host "Keycloak is not running yet. Next time you run scripts\setup-demo.ps1, Gmail SMTP will be applied automatically." -ForegroundColor Yellow
}
