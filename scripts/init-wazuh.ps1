<#
.SYNOPSIS
    Verify Wazuh active ossec.conf collection and import SecurePAM saved objects into Wazuh Dashboard.
#>
param(
    [string]$DashboardUrl = "https://127.0.0.1:5601",
    [string]$NdjsonPath = ""
)
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir "_common.ps1")
$Paths = Get-SecurePamPaths -ScriptDir $ScriptDir
$EnvMap = Read-EnvMap -EnvPath $Paths.EnvFile

if (-not $NdjsonPath) {
    $NdjsonPath = Join-Path $Paths.RepoRoot "infrastructure\wazuh\dashboards\securepam-wazuh-dashboard.ndjson"
}

Write-Step "Checking Wazuh Manager active localfile configuration"
docker exec securepam-wazuh-manager grep -q "/data/logs/securepam-siem.json" /var/ossec/etc/ossec.conf
if ($LASTEXITCODE -ne 0) {
    Write-Fail "/data/logs/securepam-siem.json is missing from /var/ossec/etc/ossec.conf"
}
Write-Ok "/data/logs/securepam-siem.json is loaded in active ossec.conf"

Write-Step "Checking Wazuh Manager decoder & rules"
docker exec securepam-wazuh-manager test -s /var/ossec/etc/decoders/securepam_decoder.xml
if ($LASTEXITCODE -ne 0) { Write-Fail "securepam_decoder.xml missing in Wazuh Manager" }
docker exec securepam-wazuh-manager test -s /var/ossec/etc/rules/securepam_rules.xml
if ($LASTEXITCODE -ne 0) { Write-Fail "securepam_rules.xml missing in Wazuh Manager" }
Write-Ok "Custom decoder and rules (100100-100120) present."

if (Test-Path $NdjsonPath) {
    $user = Get-EnvOrDefault -EnvMap $EnvMap -Key "WAZUH_INDEXER_USER" -Default "admin"
    $pass = Get-EnvOrDefault -EnvMap $EnvMap -Key "WAZUH_INDEXER_PASSWORD" -Default ""
    if (-not $pass) {
        Write-Fail "WAZUH_INDEXER_PASSWORD not configured in environment or .env"
    }
    Write-Info "Importing SecurePAM Wazuh Dashboard NDJSON into $DashboardUrl..."
    $resp = & curl.exe -sk -u "${user}:${pass}" -H "osd-xsrf: true" -F "file=@$NdjsonPath" "$DashboardUrl/api/saved_objects/_import?overwrite=true"
    if ($LASTEXITCODE -ne 0 -or ($resp -notmatch '"success":true')) {
        Write-Warn "Wazuh Dashboard saved objects import response: $resp"
        exit 1
    }
    Write-Ok "Wazuh Dashboard saved objects imported cleanly."
}
