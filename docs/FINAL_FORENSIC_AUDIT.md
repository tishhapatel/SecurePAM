# SecurePAM — Final Forensic Audit (Current Source Code Baseline)

**Audit Date:** December 12, 2026  
**Audited Branch:** `feat/complete-pam-integration`  
**Execution Principle:** Inspected actual source code, Dockerfiles, Compose files, health probes, and scripts directly. Historical documents are preserved untouched.

---

## 1. Host & Runtime Daemon Baseline at Audit Start
- **Host PostgreSQL (`securepam_test`):** Active and used by backend unit/DB suites.
- **Docker Desktop (`C:\Program Files\Docker\Docker\Docker Desktop.exe`):** Installed on host, **currently stopped** (`//./pipe/dockerDesktopLinuxEngine` unavailable). Consequently, live containers (`redis`, `keycloak`, `openbao`, `guacd`, `ssh-target`, `browser-isolation`, `nginx`, `prometheus`, `grafana`, `wazuh-*`) cannot be runtime-probed until Docker Desktop is started.
- **External Windows RDP Lab VM:** Not present on host network (`UNKNOWN` / human prerequisite).

---

## 2. Concrete Source-Level Discrepancies & Defects Uncovered During Audit

### Finding A — OpenBao Uses In-Memory Dev Mode in `docker-compose.yml` (`L2`)
- **Evidence:** [docker-compose.yml](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/docker-compose.yml#L196-L241) launches `openbao/openbao:2.7.1` in dev mode (`BAO_DEV_ROOT_TOKEN_ID`) without mounting `openbao_data:/openbao/file` or executing [bao-local.hcl](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/infrastructure/openbao/bao-local.hcl). Secrets and client tokens evaporate whenever the container is recreated. Additionally, backup scripts exist without corresponding restore automation.

### Finding B — Wazuh Collection File Is Mounted Where Wazuh Manager Never Reads It (`L2`)
- **Evidence:** [docker-compose.wazuh.yml](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/infrastructure/wazuh/docker-compose.wazuh.yml#L55-L64) mounts `./config/ossec_securepam.conf` to `/var/ossec/etc/localfile_securepam.conf:ro`. Wazuh reads `/var/ossec/etc/ossec.conf`, not `localfile_securepam.conf`, so SecurePAM's `/data/logs/securepam-siem.json` is never tailed unless wired into active `ossec.conf` (and `siem_logs` declared for overlay consistency).
- **Decoder/Rules:** [securepam_decoder.xml](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/infrastructure/wazuh/decoders/securepam_decoder.xml) (`^\{"securepam":`) and [securepam_rules.xml](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/infrastructure/wazuh/rules/securepam_rules.xml) (`100100`–`100112`) match the format produced by [siem.py](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/backend/app/core/siem.py#L44), but runtime delivery to Wazuh Indexer has never executed.

### Finding C — Conflated SIEM Health & Insecure `verify=False` TLS Check (`L2`)
- **Evidence:** [health.py](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/backend/app/api/v1/health.py#L313-L368):
  1. `_check_siem()` reports `service="siem", status="healthy"` solely because `SIEM_EVENT_LOG_PATH` is writable when `WAZUH_ENABLED=false`, masking an undeployed Wazuh Manager/Indexer.
  2. Line `322` calls `httpx.Client(timeout=3.0, verify=False, trust_env=False)` against `WAZUH_URL`, violating strict TLS verification requirements.
  3. `/health/detailed` does not separately report `siem_sink`, `wazuh_api`, `wazuh_indexer`, `wazuh_ingestion`, `gateway_web_proxy`, `prometheus`, and `grafana`.

### Finding D — Background Prometheus Metrics Updater Has Awaited/Signature Bugs (`L2`)
- **Evidence:** [main.py](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/backend/app/main.py#L86-L101) inside `_recording_reconcile_loop()`:
  - Line `90`: calls `_check_idp().status` without `await` (`_check_idp` is `async def`), raising `AttributeError`.
  - Line `92`: calls `_check_ssh_gateway()` without passing `db: AsyncSession`, raising `TypeError`.
  - Both exceptions are silently swallowed by `except Exception: logger.exception("pam_metrics_update_failed")`, preventing real gauge population when running `PROMETHEUS_ENABLED=true`.

### Finding E — Stale Comments in SSH Modules (`L3`)
- **Evidence:** [ssh_sessions.py](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/backend/app/api/v1/ssh_sessions.py#L10-L12) and [ssh_gateway.py](file:///c:/Users/SAHIL/Downloads/SecurePAM_fnCyber/SecurePAM_fnCyber/SecurePAM/backend/app/services/ssh_gateway.py#L5-L58) still describe placeholder behavior even though live `AsyncSSHTerminalGateway` and `TerminalRecorder` are operational.
