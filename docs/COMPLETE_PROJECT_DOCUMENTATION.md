# SecurePAM — Complete Project Documentation

**Version:** 0.2.0 (`DEV_MODE=false` — Complete Phases 1–12 Integration on `feat/complete-pam-integration`)  
**Updated:** December 11, 2026  

---

## 1. Executive Summary

**SecurePAM** is a Risk-Adaptive Privileged Access Management (PAM) platform designed to eliminate standing credentials and direct infrastructure access. Operators and administrators never receive raw server passwords or direct network routes to target hosts. Every privileged connection follows a strict, fail-closed pipeline:

```text
Authenticate (Keycloak OIDC PKCE + TOTP MFA + Step-Up acr/auth_time)
  -> Authorize (SecurePAM Internal PostgreSQL RBAC)
  -> Asset / Registered Web App Selection (SSRF & DNS-Rebinding Guarded)
  -> Access Request (Justification + Duration)
  -> Unified Policy Engine (securepam_policy_engine) + Explainable Dynamic Risk Score
  -> Human Approval Workflow (when policy or risk requires it; self/duplicate prevented)
  -> Scheduled Just-in-Time (JIT) Grant (Background expiry & orphan session termination)
  -> Vault Credential Checkout (OpenBao KV v2, audit-enabled, never exposed to client)
  -> Protocol Gateway Session:
       SSH (AsyncSSH + known_hosts) | RDP (Guacamole/guacd)
       Standard Web (IP-Pinned STANDARD_PROXY) | Isolated Browser (Chromium/noVNC + FFmpeg MP4)
  -> Forensic Session Recording (Asciicast / Guac / MP4 + SHA-256 + Retention Cleanup)
  -> Centralized Audit + Admin Asset Activity + Wazuh SIEM Stack + Prometheus/Grafana
```

### Core Architectural Principles

1. **Identity and Authorization are Strictly Separated:** Keycloak verifies *who the user is* (RS256 OIDC + TOTP MFA + step-up claims). SecurePAM's own PostgreSQL RBAC tables (`roles`, `permissions`, `user_roles`, `role_permissions`) decide *what the user can do*; token role claims are never trusted directly.
2. **Fail-Closed Security:** Missing recording storage or missing `ffmpeg` when recording is required (`RECORDING_UNAVAILABLE`), sealed/unavailable OpenBao vault, expired JIT grants, unverified SSH host keys (`known_hosts`), SSRF/metadata/DNS-rebinding destinations, or unapproved targets immediately refuse or terminate sessions rather than degrading silently.
3. **Full Auditability & Telemetry:** Every access decision, OIDC 401 auth failure (`AUTH_FAILURE`), logout (`AUTH_LOGOUT`), credential rotation, terminal command, MFA sync failure, and HTTP proxy request is persisted to PostgreSQL (`audit_logs`, `asset_activities`, `risk_events`, `recordings`) and written to the SIEM JSON log (`/data/logs/securepam-siem.json`) for Wazuh rule evaluation (`100100`–`100112`).

---

## 2. System Architecture

```mermaid
flowchart LR
    User["User Browser (Chrome)"] -->|"HTTP/WS :80"| Nginx["NGINX Reverse Proxy"]
    User -->|"OIDC + TOTP MFA :8080"| KC["Keycloak 24.0"]
    User -->|"HTTP :3002"| FE["React + Vite Frontend"]

    Nginx -->|"/"| FE
    Nginx -->|"/api/*, /health"| BE["FastAPI Backend (:8001)"]
    FE -->|"REST /api/v1 + WebSocket"| BE

    BE -->|"SQLAlchemy Async :5433"| PG[("PostgreSQL 16")]
    BE -->|"requirepass Tickets / Rate Limit :6380"| Redis[("Redis 7")]
    BE -->|"App/Writer Tokens :8200"| Bao["OpenBao 2.7.1 KV v2"]
    BE -->|"AsyncSSH + known_hosts :22"| SSH["Lab SSH Target (172.29.0.10)"]
    BE -->|"Guacamole Protocol :4822"| Guacd["guacd 1.5.5"]
    BE -->|"IP-Pinned HTTP/WS Relay"| WebProxy["STANDARD_PROXY Gateway"]
    BE -->|"Token Auth :6090"| Iso["Browser Isolation + FFmpeg MP4"]
    BE -->|"SIEM JSON Sink"| SIEM["Wazuh Stack (Manager/Indexer/12 Rules)"]

    KC --> KCDB[("Keycloak Postgres")]
    Prom["Prometheus (:9091 + alerts.yml)"] -->|"/metrics"| BE
    Grafana["Grafana (:3003)"] -->|"8 Dashboards"| Prom
```

---

## 3. Complete Technology Stack & Integrated Components

### 3.1 Core Infrastructure & Gateways
| Category | Tool / Technology | Version / Image | Role in SecurePAM |
|---|---|---|---|
| **Database** | PostgreSQL | `postgres:16-alpine` | System of record for RBAC, assets, apps, policies, dynamic `AppSetting` risk config, requests, JIT grants, sessions, recordings, audit logs, risk events, and `asset_activities` |
| **IdP Database** | PostgreSQL | `postgres:16-alpine` | Dedicated backing store for Keycloak (`securepam-keycloak-postgres`) |
| **Cache & Broker** | Redis | `redis:7-alpine` | Password-authenticated (`--requirepass`) API rate limiting and atomic single-use WebSocket session tickets |
| **Identity Provider** | Keycloak | `quay.io/keycloak/keycloak:24.0` | OIDC/OAuth2 PKCE provider (`securepam` realm) with browser-enforced TOTP MFA (`CONFIGURE_TOTP`), step-up claim checks (`acr`/`amr`/`auth_time`), logout termination, and custom Maven `keycloak-extension` JAR (`1.0.0`, Java 17) |
| **Secrets Vault** | OpenBao | `openbao/openbao:2.7.1` | KV v2 secrets store (`secret/securepam/assets/*`) with scoped `securepam-read`/`securepam-writer` policies, file audit logging (`init-lab.sh`), `bao-local.hcl`, automated rotation API (`POST /credential/rotate`), and backup scripts |
| **SSH Gateway & Target** | `asyncssh` + OpenSSH | `asyncssh==2.24.1` / `alpine:3.20` | FastAPI AsyncSSH WebSocket proxy with strict `known_hosts` verification, xterm.js PTY UI, asciicast capture, automatic `AssetActivity` command logging, and lab target `securepam-ssh-target` (`172.29.0.10:22`) |
| **RDP Gateway** | Apache Guacamole + `guacd` | `guacamole/guacd:1.5.5`, `guacamole/guacamole:1.5.5` | Protocol proxy (`:4822`) and Guacamole UI (`:8081/guacamole/`) for monitored RDP connections |
| **Standard Web Gateway** | `STANDARD_PROXY` Relay | `backend/app/api/v1/web_proxy.py` + `web_proxy_gateway.py` | Application-ID-scoped HTTP & WebSocket proxy enforcing SSRF/DNS-rebinding IP pinning (`_resolve_dns`), active JIT validation, external redirect blocking, security headers, and `StandardWebClient.tsx` viewer |
| **Browser Isolation** | Isolated Chromium + FFmpeg | `infrastructure/browser-isolation/` | Disposable remote Chromium (`:6090`, VNC `5910-5917`) sharing `recording_data` (`/recordings` <-> `/data/recordings`), fail-closed `RECORDING_UNAVAILABLE` check, finalized `-movflags +faststart` MP4 with SHA-256 verification & `<video>` playback |
| **Reverse Proxy** | NGINX | `nginx:1.27-alpine` | Unified `:80` entrypoint routing `/`, `/health`, and `/api/` (REST + WebSocket upgrades) using Docker DNS (`resolver 127.0.0.11 valid=10s`) |

### 3.2 Application Frameworks & Decoupled Packages
- **Backend (`backend/`):** Python `3.12.4`, FastAPI `0.143.0`, Starlette `1.7.0`, Uvicorn `0.30.6`, SQLAlchemy `2.0.35` (async), `asyncpg 0.32.0`, Alembic `1.13.2`, Pydantic `2.9.2`, `python-jose 3.5.0`, `cryptography 50.0.2`, `httpx 0.27.2`, `structlog 24.4.0`, `prometheus_client` / `prometheus-fastapi-instrumentator 8.1.0`.
- **Policy Engine (`policy-engine/`):** Decoupled package `securepam-member5-policy-engine` (`2.0.0`), directly invoked by `PolicyEvaluator.evaluate_access()` (`backend/app/policies/evaluator.py`) as the single deterministic policy engine (`101` unit tests).
- **Frontend (`frontend/`):** Node.js `v24.14.0` (host) / `node:20-alpine` (container), React `18.3.1`, TypeScript `5.6.2`, Vite `5.4.21`, Tailwind CSS `3.4.12`, TanStack React Query `5.56.2`, `keycloak-js 26.2.4`, `@xterm/xterm 5.5.0`, `guacamole-common-js 1.5.0`, `@novnc/novnc 1.7.0`, Recharts `2.12.7`.

### 3.3 SIEM, Observability, Target Hardening & Operations
| Category | Files / Components | Purpose |
|---|---|---|
| **Wazuh SIEM Stack** | `infrastructure/wazuh/docker-compose.wazuh.yml`, `config/ossec_securepam.conf`, `decoders/securepam_decoder.xml`, `rules/securepam_rules.xml`, `dashboards/securepam-wazuh-dashboard.ndjson` | Containerized Wazuh Manager, Indexer, Dashboard (`4.9.2`), agent localfile JSON collection, custom JSON decoder, 12+ detection rules (`100100`–`100112`), and prebuilt Wazuh dashboard |
| **Prometheus & Alerts** | `backend/app/core/metrics.py`, `infrastructure/prometheus/prometheus.yml`, `infrastructure/prometheus/alerts.yml` | Custom PAM & subsystem health gauges/counters (`active_sessions`, `access_requests`, `jit_grants`, `approvals`, `risk`, `gateway_failures`) + 7 alert rules |
| **Grafana Dashboards** | `infrastructure/grafana/provisioning/dashboards/securepam-*.json` | **8** provisioned dashboards (`overview`, `access`, `sessions`, `gateways`, `auth`, `approvals`, `risk`, `infra`) |
| **Endpoint & Ops Automation** | `scripts/windows-target-setup.ps1`, `scripts/linux-target-setup.sh`, `scripts/start-securepam.ps1`, `scripts/start-securepam-linux.sh`, `scripts/backup-{db,openbao}.{ps1,sh}`, `scripts/validate-env.py` | Target hardening (`auditd`, Event ID `4688`, PowerShell `4104`, NLA/TLS, firewall rules), cross-platform startup scripts, DB/Vault backups, and `.env` preflight checks |

---

## 4. Docker Compose Profiles (`docker-compose.yml`)

Services are cleanly segmented across 7 standard profiles (while preserving backward-compatible `lab`, `monitoring`, and `proxy` aliases):
- **`core`**: `postgres`, `redis` (`--requirepass`), `backend`, `frontend`
- **`identity-vault`**: `keycloak-postgres`, `keycloak`, `openbao`, `openbao-init`
- **`remote-access`**: `guacd`, `guacamole`, `ssh-target`
- **`web-access`**: `nginx`, `browser-isolation` (sharing `recording_data` volume)
- **`observability`**: `prometheus` (with `alerts.yml`), `grafana` (8 dashboards)
- **`security-monitoring`**: paired with `infrastructure/wazuh/docker-compose.wazuh.yml` (`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`)
- **`full`**: enables the complete platform stack cleanly (validated via `docker compose --profile full config --quiet` -> exit code `0`).

---

## 5. Key API Endpoints & Frontend Modules

### 5.1 Backend API Routers (`backend/app/api/v1/router.py`)
- `health`: `/health`, `/health/detailed` (monitors `database`, `redis`, `identity_provider`, `vault`, `gateway_ssh`, `gateway_rdp`, `gateway_web`, `recording_storage`, `siem`), `/metrics` (Prometheus).
- `auth`: `/api/v1/auth/config` (`dev_mode`, `auth_url`, `base_url`, `logout_url`, `client_id`, `realm`), token validation, `POST /api/v1/auth/logout`, OIDC 401 `AUTH_FAILURE` auditing, `check_step_up_mfa()`.
- `assets`, `applications`, `policies`: Soft-delete CRUD with strict SSRF checks (`app/core/ssrf.py`) and server-side sorting/pagination (`app/core/pagination.py`).
- `access_requests`, `approvals`, `jit_grants`: Unified policy + dynamic risk evaluation managed by `AccessDecisionService`; background reconciliation (`lifecycle_scheduler.py`) automatically expires lapsed grants/approvals, terminates orphaned sessions, and purges expired recordings (`RECORDING_RETENTION_DAYS`).
- `credential_refs`, `asset_credentials`: OpenBao secret path binding (`ssh-lab`, `win11-lab`, `kali`), live check (`POST /credential-ref/check`), and secret rotation (`POST /credential/rotate`).
- `ssh_sessions`, `rdp_sessions`, `web_sessions`, `web_proxy`, `sessions`, `session_admin`: Protocol-specific launch & WebSocket/HTTP relays, one-time Redis tickets, and `STANDARD_PROXY` launch + IP-pinned `/http` & `/ws` endpoints.
- `recordings` & `asset_activity`: Authorized SHA-256 verified playback (`TERMINAL` cast, Guacamole RDP, MP4 `<video>`) and automatic SSH command capture into `asset_activities` (`GET/POST /api/v1/asset-activity`).
- `system_settings`: Session policy limits + dynamic risk weights/thresholds (`GET/PUT /api/v1/settings/risk-policy`).

---

## 6. Latest Test & Verification Status (December 11, 2026)

- **Backend Core & Phase Regression Suite (18 test modules):** **179 passed, 0 failed** (`pytest` against native Windows PostgreSQL `securepam_test`).
- **Additional Core & Security Backend Suite (16 test modules):** **222 passed** (13 failures / 5 errors occurred solely in Redis-socket ticket tests inside `test_rdp_gateway.py` & `test_ssh_security_components.py` due to stopped Docker Desktop / Redis on `localhost:6379`). Similarly, 3 tests in `test_credential_failures.py` (`13 passed, 3 failed`) require live Redis.
- **Policy Engine:** **101 tests passed** (`pytest -q`, exit code `0`).
- **Frontend:** `npm run lint` (`0` warnings/errors), `npm run typecheck` (`0` errors), `npm run test` (**9 files / 77 tests passed**), and production `npm run build` (`vite build` succeeded).
- **Compose & Config Validation:** `validate-env.py --env-file .env` (`DEV_MODE=false`, `20` keys -> exit `0`), `docker compose --profile full config --quiet` (exit `0`), and `docker-compose.wazuh.yml` (`--profile security-monitoring` -> exit `0`).

### Remaining Runtime & External Infrastructure Actions
1. **Docker Desktop Restart Required for Live Runtime E2E:** Start Docker Desktop (`//./pipe/dockerDesktopLinuxEngine` is currently stopped) and launch `docker compose --profile full up -d --build` + `infrastructure/wazuh/docker-compose.wazuh.yml` to run live Redis-ticket tests, Keycloak/OpenBao/SSH/Browser-Isolation FFmpeg MP4 creation, Grafana scraping, and Wazuh SIEM alert verification.
2. **External Windows Server RDP Lab VM:** Provision a licensed Windows Server / Win11 Pro VM and run `scripts/windows-target-setup.ps1` as Administrator (NLA, trusted TLS cert, firewall restriction, Security Event `4688`, PowerShell `4104`, Wazuh Agent).
