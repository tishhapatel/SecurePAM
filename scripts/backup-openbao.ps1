<#
.SYNOPSIS
    Back up SecurePAM OpenBao KV v2 secret paths (requires explicit root/backup token in BAO_TOKEN).
#>
param(
    [string]$Container = "securepam-openbao",
    [string]$OutDir = ".\backups\openbao"
)
$ErrorActionPreference = "Stop"
if (-not $env:BAO_TOKEN) {
    Write-Error "Set BAO_TOKEN in environment before backing up OpenBao secrets."
    exit 1
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$dest = Join-Path $OutDir "openbao-kv-$ts.json"
$keys = @("ssh-lab", "win11-lab", "kali")
$export = @{}
foreach ($k in $keys) {
    $raw = docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt -e BAO_TOKEN=$env:BAO_TOKEN $Container bao kv get -format=json "secret/securepam/assets/$k" 2>$null
    if ($LASTEXITCODE -eq 0 -and $raw) {
        $export[$k] = ($raw | ConvertFrom-Json).data.data
    }
}
$export | ConvertTo-Json -Depth 5 | Set-Content -Path $dest -Encoding UTF8
Write-Host "Backed up $($export.Count) OpenBao secret(s) to $dest (protect file permissions!)."
