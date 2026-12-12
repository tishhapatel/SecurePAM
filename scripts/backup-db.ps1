<#
.SYNOPSIS
    Back up SecurePAM PostgreSQL database to a compressed custom dump.
#>
param(
    [string]$Container = "securepam-postgres",
    [string]$OutDir = ".\backups\postgres"
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$dest = Join-Path $OutDir "securepam-db-$ts.sql"
docker exec $Container pg_dump -U "${env:POSTGRES_USER:-securepam}" -d "${env:POSTGRES_DB:-securepam}" --clean --if-exists > $dest
if ($LASTEXITCODE -ne 0) {
    Write-Error "pg_dump failed"
    exit 1
}
Write-Host "PostgreSQL backup written to $dest"
