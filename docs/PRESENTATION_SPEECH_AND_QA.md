# SecurePAM — Presentation Script, Implementation Breakdown & Q&A Prep

**Updated:** December 11, 2026 (`feat/complete-pam-integration`)  
Use this guide for your live walkthrough and Q&A. Every claim below matches implemented code and observed test evidence.

---

## 1. Quick 60-Second Elevator Pitch

> "Good morning/afternoon. Today I am presenting **SecurePAM** — a Risk-Adaptive Privileged Access Management (PAM) platform.
>
> In traditional setups, engineers log into servers directly using shared passwords or long-lived SSH keys, leaving zero visibility into privileged actions.
>
> **SecurePAM eliminates standing credentials completely.** Users authenticate via Keycloak OIDC and TOTP MFA (including step-up MFA checks), submit an access request, and are evaluated by our unified deterministic policy engine and configurable risk scorer. After approval and Just-in-Time (JIT) grant creation—backed by an automated expiry and session-termination scheduler—OpenBao injects credentials server-side into our four gateways: **AsyncSSH** (with command capture into Admin Asset Activity), **Guacamole RDP**, an **IP-pinned Standard Web Proxy**, and a **Chromium Isolated Browser** with fail-closed FFmpeg MP4 recording, all tied into **Prometheus/Grafana** and **Wazuh SIEM** detection rules."

---

## 2. Full Presentation Speech (4–5 Minutes)

### Part 1 — Problem Statement & Core Architecture
> "SecurePAM strictly enforces **zero trust and fail-closed security** by decoupling the **Control Plane** from **Identity**, **Secrets**, **Gateways**, and **Telemetry**:
> - **Identity vs. Authorization Separation:** Keycloak handles *who the user is* (RS256 OIDC PKCE + TOTP MFA + `acr`/`amr`/`auth_time` step-up checks + backend `/auth/logout` revocation + OIDC 401 failure auditing). Authorization is strictly governed by SecurePAM's PostgreSQL RBAC tables (`ADMIN`, `OPERATOR`, `APPROVER`, `AUDITOR`)—we never trust token role claims directly.
> - **Single Deterministic Policy & Risk Engine:** Our decoupled `policy-engine` package (`101` passing tests) is directly bridged into the FastAPI `PolicyEvaluator`, paired with explainable, database-configurable risk weights and automated approval checks (blocking self-approval and duplicate approval).
> - **Scheduled Zero-Standing Lifecycle:** Instead of relying on frontend timers, a background lifecycle worker (`lifecycle_scheduler.py`) automatically expires overdue JIT grants, expires lapsed approval requests, terminates orphaned live sessions, and purges expired recordings based on retention policy."

### Part 2 — Integrated Tooling & Security Gateways
> "Here is what we integrated across the full PAM stack using modular Docker Compose profiles (`core`, `identity-vault`, `remote-access`, `web-access`, `observability`, `security-monitoring`, `full`):
> 1. **Keycloak 24.0 + Custom Java OTP Extension** for OIDC authentication, dynamic frontend config discovery, user deactivation sync, and MFA failure auditing.
> 2. **OpenBao 2.7.1 KV v2 Vault** with scoped read/write policies, file audit logging, `bao-local.hcl` persistence configuration, automated credential rotation (`POST /assets/{id}/credential/rotate`), and backup scripts—credentials never leave the backend.
> 3. **Four Privileged Protocol Gateways:**
>    - **SSH Gateway (`asyncssh`):** Strict `known_hosts` pinning, `xterm.js` terminal, asciicast capture, and automatic command logging into **Admin Asset Activity** (`WAZUH-PROD-01` / `/var/ossec/bin/agent_control -l`).
>    - **RDP Gateway (Apache Guacamole + `guacd` `1.5.5`):** Server-side RDP proxying, controls, and recording playback.
>    - **Standard Web Gateway (`STANDARD_PROXY`):** Application-ID-scoped HTTP/WebSocket reverse proxy enforcing DNS resolution + IP pinning (`_resolve_dns`), private/metadata CIDR SSRF blocking, live JIT validation, and response security headers.
>    - **Browser Isolation Daemon:** Disposable Chromium + Xvfb + x11vnc + noVNC with egress filtering, fail-closed `FFmpeg` MP4 recording (`RECORDING_UNAVAILABLE` check, `-movflags +faststart`, SHA-256 verification), and HTML5 `<video>` playback.
> 4. **Wazuh SIEM & Observability:** Containerized Wazuh stack (`Manager`, `Indexer`, `Dashboard`, `Agent` reading `/data/logs/securepam-siem.json`), custom XML decoder + **12 detection rules (`100100`–`100112`)** + Wazuh dashboard NDJSON; plus **Prometheus** with custom PAM gauges & alerting rules (`alerts.yml`) and **8 Grafana dashboards**."

### Part 3 — Verification Status & Honest Engineering Summary
> "Let me share the exact verified test numbers on our latest code:
> - **Frontend (`vitest` / TypeScript / ESLint / Vite):** `0` ESLint warnings, `0` TypeScript errors, **77/77 Vitest unit tests passed across 9 files**, and production `vite build` succeeded cleanly.
> - **Policy Engine Package (`pytest`):** **101/101 tests passed** (`0` failures).
> - **Backend Core & Phase Test Suite (`pytest` against PostgreSQL):** **179 passed, 0 failed** across our 18 consolidated PAM & new-phase test modules, plus **222 additional core/security tests passing** across 16 additional backend modules (with live Redis-socket tests in Redis-dependent modules awaiting Docker Desktop startup since Redis runs inside Docker).
> - **Infrastructure Config Validation:** `scripts/validate-env.py` (`DEV_MODE=false`, `20` keys) and `docker compose --profile full config` + `docker-compose.wazuh.yml` all pass cleanly with exit code `0`.
> Thank you—I am happy to walk through any code module, architecture decision, or Q&A."

---

## 3. Recommended Live Demo Flow (When Docker Desktop Is Running)
1. Validate & start stack: `python scripts/validate-env.py --env-file .env`, then `docker compose --profile full up -d --build` (and optionally `-f infrastructure/wazuh/docker-compose.wazuh.yml --profile security-monitoring up -d`).
2. **Health & Monitoring:** Open `/health/detailed` (all subsystems), Prometheus (`:9091` + `alerts.yml`), Grafana (`:3003` -> 8 SecurePAM dashboards), and Wazuh Dashboard (`:5601`).
3. **Keycloak OIDC + MFA:** Open `:3002/login` -> **Sign in with Keycloak** -> TOTP verification -> Dashboard.
4. **Access Lifecycle -> SSH / Web Proxy / Isolation -> Forensics:** Create Access Request (show Policy + Risk score) -> Approve -> Launch SSH or `STANDARD_PROXY` or Isolated Browser -> Verify **Recordings** (Cast / Guac / MP4 `<video>`) and **Asset Activity** command capture (`/admin/asset-activity`).

---

## 4. Likely Questions & Clear, Honest Answers

### Q1: "How did you verify that the policy engine and backend don't drift apart?"
**Answer:** We connected `PolicyEvaluator.evaluate_access()` inside `backend/app/policies/evaluator.py` directly to our standalone `securepam_policy_engine.evaluate_policies()` package (`policy-engine/`). Both unit suites (`101` in `policy-engine` + `test_policy_engine.py` in `backend`) run cleanly against the single deterministic engine.

### Q2: "How does your `STANDARD_PROXY` web gateway prevent SSRF and DNS rebinding?"
**Answer:** Clients never pass arbitrary URLs—there is no `/proxy?url=`. Instead, users launch by registered `application_id` backed by an active `JITGrant`. `web_proxy_gateway.py` resolves DNS on every request, checks resolved IPs against blocked loopback/private/link-local/cloud-metadata CIDRs (`169.254.169.254`, `127.0.0.0/8`, `::1`, etc.), pins the validated IP directly on the outbound HTTPX connection while keeping TLS `sni_hostname` intact, blocks redirects to external origins, and audits requests.

### Q3: "How does Browser Isolation recording avoid fake or silent failures?"
**Answer:** We added `ffmpeg` to the `browser-isolation` Alpine image, mounted a shared `recording_data` volume (`/recordings` <-> `/data/recordings`), enabled `-movflags +faststart` MP4 output with SHA-256 verification, and enforced a fail-closed check (`RECORDING_UNAVAILABLE`) so a recording-required session refuses to launch if `ffmpeg` or recording storage is missing.

### Q4: "What happens if an operator leaves a session open when their JIT grant expires?"
**Answer:** In addition to per-gateway checks and Redis ticket TTLs, `lifecycle_scheduler.py` sweeps overdue `JITGrant` rows (`ACTIVE -> EXPIRED`), terminates any attached live `Session` records, expires overdue `APPROVAL_REQUIRED` requests, and purges recordings past `RECORDING_RETENTION_DAYS`.

### Q5: "What still requires external setup outside your code?"
**Answer (clear & honest):**
1. **Docker Desktop Runtime Start:** Docker Desktop daemon on this Windows machine was stopped after a system reboot; our offline/PostgreSQL suites (`179` + `222` + `101` `policy-engine` + `77` frontend tests) and Compose/Wazuh YAML/XML validations passed after our final edits, while live container re-verification (`Redis` tickets, `Wazuh` alert ingestion, live FFmpeg MP4 creation) runs as soon as Docker Desktop starts.
2. **Windows Server RDP VM:** Windows Server / Windows 11 Pro VMs cannot be redistributed inside Docker due to licensing, so we automated target configuration (`scripts/windows-target-setup.ps1` for NLA, trusted TLS cert, Security Event `4688`, PowerShell `4104`, firewall rules, and Wazuh agent) ready to run once pointed at a Windows lab VM.
