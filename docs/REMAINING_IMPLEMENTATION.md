# SecurePAM — Remaining Action Plan & Operational Runbook

**Updated:** December 11, 2026  
**Branch:** `feat/complete-pam-integration`

---

## 1. Completed Code & Configuration Scope (Phases 1–12)

All application features, policy/risk integration, scheduled lifecycle/retention workers, OpenBao audit & rotation, `STANDARD_PROXY` HTTP/WS gateway, Browser Isolation FFmpeg MP4 wiring & `<video>` player, Prometheus custom metrics + alerts + 8 Grafana dashboards, Wazuh Manager/Indexer/Dashboard/Agent stack + 12 detection rules, Redis authentication, 7 Compose profiles, and cross-platform scripts are implemented on `feat/complete-pam-integration`.

---

## 2. Remaining Live Runtime & External Infrastructure Actions

These actions require either starting Docker Desktop on the host or provisioning external OS targets (cannot execute cleanly while Docker Desktop is stopped or without a licensed Windows image):

### Action 1 — Start Docker Desktop & Validate Multi-Container Runtime
1. Start **Docker Desktop** on Windows and verify `docker info` succeeds.
2. Validate Compose profiles without modifying `sentinel-*` containers:
   ```powershell
   python scripts/validate-env.py --env-file .env
   docker compose --profile full up -d --build
   .\scripts\status-securepam.ps1
   ```
3. Re-run live container-dependent tests (`REDIS_URL` set with `REDIS_PASSWORD`):
   - `backend`: `test_rate_limit.py`, `test_ssh_ticket.py`, `test_credential_failures.py`, `test_web_isolation.py`, `test_ssh_session_endpoints.py`
   - Linux container POSIX subset: `pytest -k "test_write_transcript_is_private_exclusive_and_hashed or storage_unavailable or test_audit_reader_secret_can_come_from_a_protected_file"`
   - Live browser & API verification scripts: `scripts/playwright_e2e.py` and `POST /api/v1/sessions/web/launch` -> MP4 recording playback.

### Action 2 — Launch Wazuh SIEM Stack & Verify Alert Rules
1. Start the Wazuh stack:
   ```powershell
   docker compose -f docker-compose.yml -f infrastructure/wazuh/docker-compose.wazuh.yml --profile security-monitoring up -d
   ```
2. Trigger SecurePAM events (failed auth, high-risk request, SSH command, self-approval block) and confirm `rules/securepam_rules.xml` (`100100`–`100112`) fire alerts in Wazuh Dashboard (`https://localhost:5601`).

### Action 3 — Provision Windows Server RDP Lab VM (Human/VM Prerequisite)
1. Provision a Windows Server 2022 or Windows 11 Pro lab VM reachable by the `guacd` gateway subnet (`172.29.0.0/24`).
2. Transfer and run `scripts/windows-target-setup.ps1` as Administrator on the target VM to configure:
   - RDP + mandatory NLA
   - Trusted server certificate (`RDP_IGNORE_CERT=false` on backend once fingerprint/CA is installed)
   - Security Event `4688` (process command-line auditing) + PowerShell `4104` (Script Block Logging)
   - Windows Firewall restricting RDP port `3389` to the SecurePAM gateway IP only
   - Optional Wazuh Agent enrollment forwarding Windows logs to Wazuh Manager.
3. For standalone Ubuntu target VMs, run `sudo bash scripts/linux-target-setup.sh <GATEWAY_IP> <WAZUH_MANAGER_IP>`.
