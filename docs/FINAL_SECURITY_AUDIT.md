# SecurePAM — Final Security Audit Report

**Audit Date:** December 12, 2026  
**Branch:** `feat/complete-pam-integration`

---

## 1. Security Controls Verified Present in Source Code
- **Authorization & RBAC (`backend/app/core/deps.py`):** Default-deny `PermissionChecker` enforces PostgreSQL `roles` / `permissions` on every route; token role claims are ignored.
- **JWT & Step-Up MFA (`backend/app/auth/oidc_provider.py`, `deps.py`):** Validates RS256 signature via JWKS, issuer, audience, expiry, `sub`, writes `AUTH_FAILURE` `AuditLog` entries before raising `401`, and enforces `acr`/`amr`/`auth_time` on `check_step_up_mfa()`.
- **Self/Duplicate Approval & JIT Enforcement (`access_decision.py`, `jit_service.py`, `lifecycle_scheduler.py`):** Requester != Approver enforced server-side; scheduled worker revokes lapsed grants/sessions cleanly.
- **Secret Isolation (`credential_service.py`, `openbao.py`):** Raw passwords/keys never serialized to HTTP responses or PostgreSQL/Redis, redacted in SIEM (`siem.py`) & transcripts (`command_transcript.py`), and explicitly wiped (`credential.wipe()`).
- **SSRF & DNS Rebinding (`ssrf.py`, `web_proxy_gateway.py`, `browser_isolation/daemon.py`):** Private/loopback/metadata CIDRs blocked post-DNS-resolution with connection-time IP pinning (`_resolve_dns`) and TLS `sni_hostname` preservation.
- **Redis Auth (`docker-compose.yml`):** Enabled `--requirepass ${REDIS_PASSWORD}` for ticket and rate-limit isolation.

## 2. Security Findings — Remediation Status (Dec 12, 2026 Update)
1. **SEC-01 (Medium — TLS Bypass in `health.py`):** **FIXED** — Removed `verify=False` completely; replaced with `_tls_verify_arg()` (`WAZUH_CA_CERT` CA bundle or strict `True`), verified via `test_wazuh_health_check_uses_strict_tls_and_verifies_ingestion` (`59`-test run).
2. **SEC-02 (High — Dev In-Memory OpenBao in Primary Compose):** **CONFIG FIXED (Live Restart Test Pending Docker Start)** — Replaced dev in-memory OpenBao in `docker-compose.yml` with persistent `file` backend (`bao-local.hcl`), Shamir init/unseal (`init-persistent.sh`), file audit device, and scoped `app-token`/`writer-token` issuance.
3. **SEC-03 (Medium — Deceptive SIEM Health Signal):** **FIXED** — Split `siem_sink`, `wazuh_api`, `wazuh_indexer`, and `wazuh_ingestion`; writable JSON file alone now surfaces `siem: degraded` rather than `healthy`.
4. **SEC-04 (Informational — Non-Root & Privilege Boundaries):** `browser-isolation` enforces `read_only: true`, `user: 1000:1000`, `cap_drop: [ALL]`, `no-new-privileges:true`, matching `appuser` UID 1000 for `/data/recordings/web` sharing (`backend/Dockerfile`). Verify live container runtime cleanly once Docker Desktop runs.
