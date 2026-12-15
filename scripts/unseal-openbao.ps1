<#
.SYNOPSIS
    Unseal persistent SecurePAM OpenBao manually using Shamir unseal shares.
#>
param(
    [string]$Container = "securepam-openbao",
    [Parameter(Mandatory = $true)] [string]$Key1,
    [Parameter(Mandatory = $true)] [string]$Key2
)
$ErrorActionPreference = "Stop"
docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt $Container bao operator unseal $Key1 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "First unseal key rejected"; exit 1 }
docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt $Container bao operator unseal $Key2 | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Error "Second unseal key rejected"; exit 1 }
docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt $Container bao status
