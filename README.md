# SecurePAM

Self-hosted, risk-adaptive Privileged Access Management (PAM) platform for small and medium-sized organizations and academic security demonstrations.

SecurePAM enforces the full privileged access lifecycle:
**Keycloak OIDC + TOTP MFA -> Database-Backed RBAC -> Policy & Risk Evaluation -> Approval (with Separation of Duties) -> Just-In-Time (JIT) Grant -> OpenBao Credential Injection -> Live Recorded Gateway Session (SSH / RDP / Isolated Standard Web Proxy / Isolated Browser) -> Forced Revocation/Expiry Teardown -> Hash-Chained Audit Trail & Wazuh SIEM / Prometheus / Grafana Observability.**

> **Scope & Status Note:** SecurePAM is a self-hosted, laboratory-validated PAM platform designed for demonstrating core PAM security controls and SME-oriented development. It is not a turnkey multi-region enterprise HA product; see [Known Limitations](#known-limitations).

---

## Architecture

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, TanStack Query, xterm.js, guacamole-common-js, noVNC |
| **Backend Control Plane** | Python 3.12, FastAPI, SQLAlchemy (async), Alembic, Pydantic, AsyncSSH, HTTPX, PyJWT (`RS256`) |
| **Identity & MFA** | Keycloak 24 (OIDC Authorization Code + PKCE `S256`, TOTP MFA, custom OTP audit + HMAC webhook SPI) |
| **Secrets Vault** | OpenBao 2.7 (persistent file storage, Shamir unseal, KV v2, least-privilege AppRole reader/writer policies) |
| **Session Gateways** | AsyncSSH (SSH + `.cast` recording), Apache Guacamole `guacd` (RDP + `.guac` recording), Isolated Standard Web Proxy (dedicated `proxy.securepam.test` origin, single-use bootstrap cookie, per-session cookie jar), Isolated Browser (Chromium + Xvfb + x11vnc + FFmpeg MP4) |
| **Data & Cache** | PostgreSQL 16 (hash-chained append-only `audit_logs`, row-locked approvals, partial unique active JIT index), Authenticated Redis 7 |
| **Ingress & TLS** | NGINX 1.27 (HTTPS termination, isolated origins `pam.securepam.test`, `auth.securepam.test`, `proxy.securepam.test`, trusted client IP forwarding) |
| **SIEM & Monitoring** | Wazuh 4.9 (Manager, Indexer, Dashboard, custom decoder & rules `100100–100116`), Prometheus, Grafana (8 provisioned dashboards) |

---

## Required Host Software

1. **Git**: <https://git-scm.com/downloads>
2. **Docker Desktop** with Docker Compose v2 (Linux containers): <https://www.docker.com/products/docker-desktop/>
3. **WSL2 + Ubuntu LTS** (on Windows): `wsl --install`
4. **Python 3.10–3.12** (host helper scripts): <https://www.python.org/downloads/>
5. **Node.js 20/22 LTS** (optional host frontend tests): <https://nodejs.org/en/download>
6. **mkcert** (recommended for browser-trusted local HTTPS): <https://github.com/FiloSottile/mkcert>
7. **TOTP Authenticator App**: Microsoft Authenticator, Google Authenticator, or Aegis.
8. **Optional Windows RDP Target VM**: Licensed Windows Pro/Enterprise or Windows Server evaluation VM (<https://www.microsoft.com/en-us/evalcenter/>) with Sysmon (<https://learn.microsoft.com/sysinternals/downloads/sysmon>). Windows 11 Home cannot host inbound RDP natively; use a VM or the lightweight Docker XRDP lab target.

---

## Quick Start (Reproducible, Idempotent Setup)

### 1. Start Docker Desktop (Windows prerequisite)
Ensure Docker Desktop is running in Linux container mode. If the Docker service is stopped on Windows, run in an **Administrator PowerShell**:
```powershell
Start-Service com.docker.service
docker desktop start
```

### 2. Run the Unified Setup Script

#### Windows PowerShell
```powershell
# Lightweight core profile (PostgreSQL, Redis, Backend, Frontend):
.\scripts\setup-securepam.ps1 -Profile core

# Full laboratory profile (adds Keycloak, OpenBao, SSH/RDP/Web gateways, NGINX, Prometheus, Grafana):
.\scripts\setup-securepam.ps1 -Profile full -WithLabTargets

# Full laboratory + Wazuh SIEM:
.\scripts\setup-securepam.ps1 -Profile full -WithWazuh -WithLabTargets

# Hardened HTTPS deployment profile (ENVIRONMENT=production, DEV_MODE=false, isolated proxy origin):
.\scripts\setup-securepam.ps1 -Profile prod -WithWazuh
```

#### Linux / WSL2 Bash
```bash
./scripts/setup-securepam.sh full
WITH_WAZUH=1 WITH_LAB_TARGETS=1 ./scripts/setup-securepam.sh full
WITH_WAZUH=1 ./scripts/setup-securepam.sh prod
```

Running setup repeatedly is idempotent: it preserves existing strong secrets in `.env`, does not reinitialize OpenBao, and does not duplicate users, assets, or recordings.

---

## Environment Configuration & Secrets

Run `scripts/bootstrap-env.ps1` (or `.sh`) directly to generate `.env`, `infrastructure/browser-isolation/.isolation_token`, and `infrastructure/lab-targets/.env` with random high-entropy credentials, validated via `scripts/validate-env.py`.

Never commit `.env`, `*.key`, `*.crt`, `*.secret`, or `infrastructure/openbao/runtime/`.

---

## Service URLs

### Full Lab Profile (`-Profile full`)
| Service | URL |
| --- | --- |
| SecurePAM Portal | `http://localhost:3002` |
| Backend API & Health | `http://localhost:8001/health/detailed` |
| Keycloak (`securepam` realm) | `http://localhost:8080/realms/securepam` |
| OpenBao (loopback only) | `http://127.0.0.1:8200` |
| Prometheus | `http://localhost:9091` |
| Grafana | `http://localhost:3003` |
| Wazuh Dashboard (`-WithWazuh`) | `https://127.0.0.1:5601` |

### Secured HTTPS Profile (`-Profile prod`)
Add to your hosts file (`C:\Windows\System32\drivers\etc\hosts` or `/etc/hosts`):
```text
127.0.0.1 pam.securepam.test auth.securepam.test proxy.securepam.test
```
| Origin | Purpose |
| --- | --- |
| `https://pam.securepam.test` | SecurePAM Portal & API (strict CSP, `X-Frame-Options: DENY`) |
| `https://auth.securepam.test` | Keycloak OIDC & TOTP MFA |
| `https://proxy.securepam.test` | Isolated Standard Web Proxy origin (prevents proxied scripts from accessing PAM portal tokens) |

---

## Keycloak Identity & MFA Setup

- Sanitized realm import: `infrastructure/keycloak/realm-import/securepam-realm.json` (zero committed users, passwords, signing keys, or confidential secrets; PKCE `S256`, brute-force protection, TOTP policy, `CONFIGURE_TOTP` default action, `securepam-otp-audit` SPI listener).
- Provision laboratory accounts (`lab-admin`, `lab-operator`, `lab-approver`, `lab-auditor`) and map their Keycloak `sub` IDs into PostgreSQL RBAC tables:
  ```bash
  python scripts/provision-keycloak-lab.py --keycloak-url http://127.0.0.1:8080
  ```
- Generated passwords are written strictly to the git-ignored `.lab-users.secret` file (mode `0600`).
- Users enroll TOTP authenticators through Keycloak's trusted QR-code flow (`Settings -> Configure TOTP MFA`), and Keycloak pushes real-time `LOGIN_ERROR` / `UPDATE_TOTP` / `REMOVE_TOTP` events over HMAC-SHA256 to `POST /api/v1/auth/keycloak-events`.

---

## OpenBao Initialization & Manual Unseal

OpenBao runs with persistent file storage (`openbao_data`), Shamir threshold `2 of 3`, file audit logging, KV v2, and least-privilege AppRole identities (`securepam-reader` and `securepam-writer`) with short-lived renewable tokens.
- If Shamir shares are moved offline after first boot, unseal manually with:
  ```powershell
  .\scripts\unseal-openbao.ps1
  ```
- Never copy the bootstrap root token into `OPENBAO_TOKEN`.

---

## Laboratory Target Setup

- **Linux SSH Target**: Included in `docker-compose.yml` (`ssh-target`, `172.29.0.10:22`, strict host-key verification via `known_hosts`) and `infrastructure/lab-targets/compose.yml`. For standalone Ubuntu VMs, run `scripts/linux-target-setup.sh`.
- **Windows RDP Target**: Run `scripts/windows-target-setup.ps1` on a licensed Windows Pro/Enterprise or Windows Server evaluation VM to enable NLA, firewall restrictions, and Sysmon/Event logging. For lightweight Docker testing on Windows Home, `infrastructure/lab-targets/compose.yml` includes an isolated XFCE/XRDP target (`lab-desktop-target:3389`).
- **Internal Web Application Target**: `infrastructure/lab-targets/web/app.py` provides a real internal portal with HTML login form, HttpOnly session cookies, 302 redirects, protected dashboard, CSRF-checked settings form, static CSS/JS, and WebSocket endpoint (`/ws/status`).

---

## Key PAM Capabilities

- **Genuine Credential Rotation**: `POST /api/v1/assets/{id}/credential/rotate` rotates Linux SSH passwords on the actual target via AsyncSSH, verifies login with the new password, updates OpenBao with KV v2 CAS, and rolls back or quarantines on failure. Windows RDP rotation returns `501` unless HTTPS WinRM remoting is explicitly configured (vault-only rotation is disabled).
- **Tamper-Evident Audit Chain**: Every `audit_logs` entry is sequentially numbered and SHA-256 hash-chained (`GET /api/v1/audit/integrity/verify`, `POST /api/v1/audit/integrity/checkpoint`). SIEM emission uses transactional `after_commit` hooks. Apply `infrastructure/postgres/init-audit-roles.sql` to enforce append-only triggers and separate migration/runtime DB roles.
- **Emergency Break-Glass**: `/api/v1/break-glass` enforces mandatory justification, step-up MFA, dual authorization by two distinct approvers, hard-capped duration (<= 60 min), mandatory recording, CRITICAL SIEM alerts, and post-access review.
- **Notifications, Leases & Reports**: `/api/v1/notifications`, `/api/v1/credential-leases`, and formula-safe CSV/PDF auditor reports at `/api/v1/reports/{access_requests|approvals|sessions|risk_events|credential_rotations|audit_integrity}?format=csv|pdf`.

---

## Backup & Disaster Recovery

See [docs/SECUREPAM_DISASTER_RECOVERY_RUNBOOK.md](docs/SECUREPAM_DISASTER_RECOVERY_RUNBOOK.md).
- Database backup/restore: `scripts/backup-db.ps1` / `.sh` and `scripts/restore-db.ps1` / `.sh`
- OpenBao backup/restore: `scripts/backup-openbao.ps1` / `.sh` and `scripts/restore-openbao.ps1` / `.sh`

---

## Troubleshooting

- **Docker pipe not found on Windows**: Start `com.docker.service` from an elevated PowerShell and launch Docker Desktop.
- **Keycloak realm not imported**: Keycloak only imports `securepam-realm.json` into a fresh database; it will not overwrite an existing `securepam` realm.
- **Standard Web Proxy 403 on `pam.securepam.test`**: Expected in production profile — proxied web sessions must load through the isolated `proxy.securepam.test` origin.
- **Credential quarantined (409)**: Reconcile target and vault credentials manually via `PUT /api/v1/assets/{id}/credential`.

---

## Known Limitations

- Single-node Docker Compose deployment (no multi-node HA, Kubernetes, or multi-tenancy).
- Automated Windows RDP target password rotation is disabled (returns `501`) in the default local lab profile until an HTTPS WinRM/PowerShell remoting target is configured.
- A database SHA-256 hash chain with append-only triggers and external checkpoints provides tamper *evidence*, not absolute tamper-proofness against a compromised host root/DB superuser.
- Frontend `npm audit` retains major-version-only advisories in `react-router-dom` (6.x -> 7.x) and dev-only build/test tools (`vite` 5.x -> 8.x, `vitest` 2.x -> 5.x) intentionally not force-upgraded to avoid breaking React Router v6 / Vite 5 compatibility.
- Complex SPAs requiring deep client-side URL rewriting or non-standard authentication should be routed via **Isolated Browser (`ISOLATED_BROWSER`)** mode instead of `STANDARD_PROXY`.

---

## License & Attribution

Preserves original SecurePAM collaborative authorship and licensing (see [LICENSE](LICENSE)).
