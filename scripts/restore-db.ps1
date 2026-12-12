<#
.SYNOPSIS
    Restore SecurePAM PostgreSQL database from a SQL backup (DESTRUCTIVE: drops and recreates objects in the dump).
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupFile,
    [string]$Container = "securepam-postgres"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupFile)) { Write-Error "Backup file not found: $BackupFile"; exit 1 }
$pgUser = if ($env:POSTGRES_USER) { $env:POSTGRES_USER } else { "securepam" }
$pgDb = if ($env:POSTGRES_DB) { $env:POSTGRES_DB } else { "securepam" }
Get-Content -Path $BackupFile -Raw | docker exec -i $Container psql -U $pgUser -d $pgDb
if ($LASTEXITCODE -ne 0) { Write-Error "PostgreSQL restore failed"; exit 1 }
Write-Host "PostgreSQL restored from $BackupFile."
