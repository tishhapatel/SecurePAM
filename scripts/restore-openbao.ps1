<#
.SYNOPSIS
    Restore SecurePAM OpenBao KV v2 secrets from an encrypted/protected JSON backup.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile,
    [string]$Container = "securepam-openbao"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupFile)) { Write-Error "Backup file not found: $BackupFile"; exit 1 }
if (-not $env:BAO_TOKEN) { Write-Error "Set BAO_TOKEN (writer or admin token) before restoring OpenBao."; exit 1 }

$data = Get-Content -Path $BackupFile -Raw | ConvertFrom-Json
$restored = 0
foreach ($prop in $data.PSObject.Properties) {
    $key = $prop.Name
    $entry = $prop.Value
    $payload = if ($entry.data -and $entry.data.data) { $entry.data.data } else { $entry }
    $jsonBody = $payload | ConvertTo-Json -Compress
    $jsonBody | docker exec -i -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt -e BAO_TOKEN=$env:BAO_TOKEN $Container bao kv put "secret/securepam/assets/$key" - >/dev/null
    if ($LASTEXITCODE -ne 0) { Write-Error "Failed to restore secret $key"; exit 1 }
    $restored++
}
Write-Host "Restored $restored OpenBao secret(s) from $BackupFile."
