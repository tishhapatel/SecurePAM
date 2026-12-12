# SecurePAM — Security Gap Analysis (Post-Implementation Update)

**Updated:** December 11, 2026  
**Branch:** `feat/complete-pam-integration`

---

## 1. High-Severity Security Gaps — Remediation Status

| ID | Gap Description | Remediation Implemented | Verification Status |
|---|---|---|---|
| **GAP-01** | Browser isolation recording silently degraded & lacked shared volume (`L2`) | Installed `ffmpeg` in `browser-isolation` Dockerfile; shared `recording_data` volume (`/recordings` <-> `/data/recordings`); fail-closed `RECORDING_UNAVAILABLE` check in `daemon.py` & `browser_isolation.py`; `<video>` playback in `Recordings.tsx` | **MITIGATED (Code/Unit Verified via `test_browser_isolation_recording.py` + `test_isolation_probe.py`)**; live container MP4 test awaits Docker start |
| **GAP-02** | Missing `STANDARD_PROXY` reverse proxy & DNS-rebinding protection (`L0`) | Implemented `web_proxy.py` + `web_proxy_gateway.py` with `resolve_and_pin_host()`, private/metadata CIDR blocking, active `JITGrant` validation, external redirect blocking, HTTP/WS audit, & response security headers | **MITIGATED (`test_web_proxy_gateway.py` + frontend build/tests pass)**; live NGINX/target E2E awaits Docker start |
| **GAP-03** | Lazy JIT & approval expiration left detached grants active (`L1–L2`) | Implemented `reconcile_expired_grants()` in `lifecycle_scheduler.py` running in background loop (`_recording_reconcile_loop`), expiring `JITGrant`, closing live sessions, and expiring overdue `APPROVAL_REQUIRED` requests | **RESOLVED (`test_lifecycle_scheduler.py` passes inside `179`-test suite)** |
| **GAP-04** | Redis unauthenticated in Docker Compose (`L2`) | Enabled `--requirepass ${REDIS_PASSWORD:-securepam_redis_dev}` in `docker-compose.yml` + authenticated `REDIS_URL` in Compose & `.env.example` | **MITIGATED (Config ready)**; live container auth check awaits Docker start |
| **GAP-05** | In-memory OpenBao dev server lacked audit log, rotation & backups (`L2`) | Enabled file audit log in `init-lab.sh`; added `bao-local.hcl` Raft/file config; implemented `POST /assets/{id}/credential/rotate`; created `scripts/backup-openbao.{ps1,sh}` | **MITIGATED (`test_credential_rotation.py` + `test_openbao_token_verifier.py` pass)**; live persistence check awaits Docker start |

---

## 2. Medium-Severity Security Gaps — Remediation Status

| ID | Gap Description | Remediation Implemented | Verification Status |
|---|---|---|---|
| **GAP-06** | Parallel divergent policy evaluators (`L2`) | `PolicyEvaluator.evaluate_access()` now invokes `securepam_policy_engine.evaluate_policies()` directly | **RESOLVED (`101` `policy-engine` tests + `test_policy_engine.py` pass)** |
| **GAP-07** | Missing OIDC auth failure audits, logout & step-up MFA checks (`L2`) | Added `_audit_auth_failure()` (`AUTH_FAILURE`), `check_step_up_mfa()` (`acr`/`amr`/`auth_time`), `POST /api/v1/auth/logout`, `sync_keycloak_user_status()`, and dynamic `/auth/config` frontend init | **RESOLVED (Unit/DB verified via `test_keycloak_lifecycle.py` & `test_oidc_provider.py`)**; live Keycloak container run pending Docker start |
| **GAP-08** | Unverified production RDP TLS & absent Windows lab target (`L0/L3`) | Created `scripts/windows-target-setup.ps1` enforcing NLA, TLS certificate thumbprint export (`RDP_IGNORE_CERT=false`), & firewall restrictions | **EXTERNAL VM PREREQUISITE** (requires licensed Windows Server VM provisioning by user) |
| **GAP-09** | Missing Wazuh Manager/Indexer ingestion & rules (`L0/L2`) | Created `docker-compose.wazuh.yml`, `ossec_securepam.conf`, `securepam_decoder.xml`, 12 detection rules (`100100`–`100112`), and NDJSON dashboard (YAML/XML validated) | **CONFIGURED**; live Wazuh Indexer alert verification awaits Docker start |
| **GAP-10** | Missing recording retention enforcement worker (`L2`) | Implemented `reconcile_recording_retention()` in `lifecycle_scheduler.py` honoring `RECORDING_RETENTION_DAYS` (`DELETED` + unlinking + audit) | **RESOLVED (`test_lifecycle_scheduler.py` passes)** |
| **GAP-11** | macOS-only Bash script, legacy PS1 names & Compose profile gaps (`L2`) | Unified 7 Compose profiles + legacy aliases in `docker-compose.yml`, updated `start-securepam.ps1`, added `start-securepam-linux.sh`, `backup-db.{ps1,sh}`, and `validate-env.py` | **MITIGATED (`validate-env.py` passes)**; full profile startup verification awaits Docker start |
