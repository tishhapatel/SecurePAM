<#
.SYNOPSIS
    Configure a dedicated Windows Server / Windows 11 Pro RDP target host for SecurePAM.
    Run inside an elevated PowerShell prompt ONLY on the designated lab target VM (requires user approval).
#>
param(
    [string]$GatewaySubnet = "172.20.0.0/16",
    [string]$LocalUser = "pamwin",
    [string]$WazuhManagerIp = ""
)

Write-Host "== SecurePAM Windows Target Setup (Dry Checklist / Guided) ==" -ForegroundColor Cyan
Write-Host "1. Enabling RDP & enforcing Network Level Authentication (NLA)..."
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name "UserAuthentication" -Value 1

Write-Host "2. Configuring Windows Firewall for RDP restricted to gateway subnet ($GatewaySubnet)..."
New-NetFirewallRule -DisplayName "SecurePAM-RDP-Gateway-Only" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress $GatewaySubnet -Action Allow -ErrorAction SilentlyContinue

Write-Host "3. Enabling Audit Process Creation (Event 4688 + Command Line) and PowerShell ScriptBlock Logging (Event 4104)..."
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

if ($WazuhManagerIp) {
    Write-Host "4. Configure Wazuh Agent pointing to manager $WazuhManagerIp (4.9.2 MSI) to stream Security 4688 & PowerShell 4104."
}
Write-Host "Done. Export the RDP TLS server certificate thumbprint for SecurePAM RDP_CERT_FINGERPRINT." -ForegroundColor Green
