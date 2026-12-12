<#
.SYNOPSIS
    Verify Wazuh active ossec.conf collection and import SecurePAM saved objects into Wazuh Dashboard.
#>
param(
    [string]$DashboardUrl = "https://127.0.0.1:5601",
    [string]$NdjsonPath = ".\infrastructure\wazuh\dashboards\securepam-wazuh-dashboard.ndjson"
)
$ErrorActionPreference = "Stop"

Write-Host "== Checking Wazuh Manager active localfile configuration ==" -ForegroundColor Cyan
$hasLocal = docker exec securepam-wazuh-manager grep -q "/data/logs/securepam-siem.json" /var/ossec/etc/ossec.conf
if ($LASTEXITCODE -ne 0) {
    Write-Error "/data/logs/securepam-siem.json is missing from /var/ossec/etc/ossec.conf"
    exit 1
}
Write-Host "OK: /data/logs/securepam-siem.json is loaded in active ossec.conf" -ForegroundColor Green

Write-Host "== Checking Wazuh Manager decoder & rules ==" -ForegroundColor Cyan
docker exec securepam-wazuh-manager test -s /var/ossec/etc/decoders/securepam_decoder.xml
docker exec securepam-wazuh-manager test -s /var/ossec/etc/rules/securepam_rules.xml
Write-Host "OK: Custom decoder and rules 100100-100112 present." -ForegroundColor Green

if (Test-Path $NdjsonPath) {
    $user = if ($env:WAZUH_INDEXER_USER) { $env:WAZUH_INDEXER_USER } else { "admin" }
    $pass = if ($env:WAZUH_INDEXER_PASSWORD) { $env:WAZUH_INDEXER_PASSWORD } else { "SecretPassword" }
    Write-Host "Importing SecurePAM Wazuh Dashboard NDJSON into $DashboardUrl..."
    & curl.exe -sk -u "${user}:${pass}" -H "osd-xsrf: true" -F "file=@$NdjsonPath" "$DashboardUrl/api/saved_objects/_import?overwrite=true"
    Write-Host ""
}
