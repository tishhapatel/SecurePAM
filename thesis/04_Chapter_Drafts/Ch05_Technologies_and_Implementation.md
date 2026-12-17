# Chapter 5: Technologies and System Implementation

## 5.1 Implementation Philosophy and Codebase Structure

SecurePAM is implemented as a modular, container-native repository organized around strict functional separation:
- `backend/app/`: Asynchronous FastAPI `0.143` control plane structured into `api/v1/` (18 domain routers), `auth/` (`oidc_provider.py`), `core/` (`deps.py`, `ssrf.py`, `siem.py`, `metrics.py`), `models/` (21 SQLAlchemy 2.0 ORM models), `policies/` (policy evaluator bridge), `risk/` (`engine.py`), `secret_providers/` (`openbao.py`, `writer.py`), and `services/` (decision orchestration, JIT lifecycle, SSH/Web/RDP gateways, MITRE analyzer).
- `policy-engine/securepam_policy_engine/`: Independently installable Python package (`securepam-member5-policy-engine==2.0.0`) with zero FastAPI runtime dependencies, enabling isolated unit verification (`101` pytest cases).
- `frontend/src/`: Production React `18.3.1` + TypeScript `5.6.2` + Vite `5.4.21` Single-Page Application comprising 16 sidebar routes, OIDC PKCE provider (`KeycloakProvider.tsx`), TanStack Query caching, `xterm.js` terminal emulator, `noVNC` RFB client, and `Guacamole-JS` RDP player.
- `keycloak-extension/`: Custom Java 17 Maven module compiled into Keycloak's optimized provider image containing `EmailOtpAuthenticator.java`, `EmailOtpAuthenticatorFactory.java`, `SecurePamOtpEventListenerProvider.java`, and the FreeMarker template `email-otp.ftl`.
- `infrastructure/`: Declarative Docker Compose overlays, hardened Dockerfiles, OpenBao HCL policies and initialization scripts, NGINX reverse proxy configuration, Linux SSH target images, Chromium browser isolation daemon (`daemon.py`), Wazuh decoders and 31 custom rules (`securepam_rules.xml`), Prometheus scrape/alert rules, and 8 Grafana provisioning dashboards.
- `scripts/`: Turnkey Windows PowerShell lifecycle automation (`setup-demo.ps1`, `start-demo.ps1`, `stop-demo.ps1`, `check-demo.ps1`, `init-wazuh.ps1`).

## 5.2 Backend Control Plane and API Implementation

FastAPI was selected for its native Python `asyncio` event loop, enabling a single backend container (`128.3 MiB` resident memory) to multiplex REST API queries alongside concurrent bidirectional WebSocket streams for SSH terminals, noVNC isolated browsers, and Guacamole tunnels without thread-pool starvation (Ramírez, 2024). **Table 5.1** summarizes the principal REST and WebSocket API surfaces verified in production mode.

**Table 5.1: Core SecurePAM Backend API Endpoints and Authorization Requirements**

| Functional Group | Primary Endpoints | Required Permission / Auth | Backing Service / Module |
| :--- | :--- | :--- | :--- |
| **Auth & Session** | `GET /api/v1/auth/config`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout` | Public config; Bearer RS256 JWT | `OIDCTokenValidator`, `deps.py` |
| **Users & Roles** | `GET/POST/PATCH /api/v1/users`, `GET /api/v1/roles` | `users:read`, `users:manage` (`_refuse_self`) | `api/v1/users.py`, PostgreSQL RBAC |
| **Inventory** | `GET/POST/PUT /api/v1/assets`, `GET/POST/PUT /api/v1/applications` | `assets:read/manage`, `applications:read/manage` | `api/v1/assets.py`, `applications.py` |
| **Vault Refs** | `GET/POST /api/v1/credential-refs`, `POST /api/v1/assets/{id}/credential/*` | `vault:read/manage` (`ADMIN` only) | `OpenBaoSecretProvider`, `OpenBaoSecretWriter` |
| **Policies & Risk** | `GET/POST/PUT/DELETE /api/v1/policies`, `GET/PUT /api/v1/settings/risk-policy` | `policies:read/manage`, `settings:manage` | `PolicyEvaluator`, `RiskEngine` |
| **Access & JIT** | `POST /api/v1/access-requests`, `POST /api/v1/approvals/{id}/decide`, `POST /api/v1/jit-grants/{id}/revoke` | `requests:create`, `approvals:decide` (SoD enforced) | `AccessDecisionService`, `JITService` |
| **SSH Gateway** | `POST /api/v1/sessions/ssh/launch`, `WS /api/v1/sessions/ssh/{id}/ws` | Active `JITGrant` + First-Frame Redis Ticket | `ssh_sessions.py`, `AsyncSSH` |
| **Web Gateways** | `POST /api/v1/sessions/web-proxy/launch`, `POST .../browser-session`, `POST /api/v1/sessions/web/launch`, `WS /api/v1/sessions/web/{id}/ws` | Active `JITGrant` + HttpOnly Cookie / RFB Ticket | `web_proxy.py`, `web_sessions.py`, `daemon.py` |
| **RDP Gateway** | `POST /api/v1/sessions/rdp/launch`, `WS /api/v1/sessions/rdp/{id}/ws` | Active `JITGrant` + First-Frame Ticket | `rdp_sessions.py`, `guacd:4822` |
| **Forensics & Ops** | `GET /api/v1/recordings/{id}/stream`, `GET /api/v1/asset-activity`, `GET /api/v1/audit/`, `GET /health/detailed`, `GET /metrics` | `recordings:read`, `audit:read` (`ADMIN`/`AUDITOR`) | `recordings.py`, `audit.py`, `metrics.py` |

## 5.3 Frontend Single-Page Application and NGINX Ingress

The React 18 frontend compiles into static production assets served via `nginx:1.27-alpine` behind the primary `securepam-nginx` reverse proxy. Upon unauthenticated navigation to `http://localhost/`, `KeycloakProvider.tsx` fetches `GET /api/v1/auth/config` and presents the OIDC login entry point shown in **Figure 5.1**, initiating Authorization Code + PKCE `S256` against Keycloak without ever handling raw user passwords inside JavaScript. Once authenticated, the SPA renders role-filtered navigation across Overview, Access, Inventory, Oversight, and Administration sections (**Figure 5.2**), while backend `PermissionChecker` guards independently enforce authorization so hidden UI links cannot be bypassed via direct API calls.

![Figure 5.1: Live SecurePAM Federated OIDC Login Portal (http://localhost/login)](D:/SecurePAM_Thesis/07_Project_Screenshots/UI_01_SecurePAM_OIDC_Login.png)

![Figure 5.2: Live SecurePAM Production Portal Navigation and Asset Activity Interface](D:/SecurePAM_Thesis/07_Project_Screenshots/UI_02_SecurePAM_Portal_Navigation.png)

## 5.4 Keycloak 24.0 Custom Java 17 SPIs and Dual-MFA Configuration

Two custom Java 17 extensions compiled via Maven are packaged directly into Keycloak's optimized container (`start --optimized`):

1. **`SecurePamOtpEventListenerProvider` (`securepam-otp-audit`):** Hooks into Keycloak's `EventListenerProvider` SPI to record structured OTP and Email OTP failure telemetry (`invalid_user_credentials`, `invalid_email_otp`) into Keycloak's event store, enabling the backend's 60-second `keycloak_mfa_sync` job to import authentication failures into PostgreSQL `audit_logs` and Wazuh SIEM.
2. **`EmailOtpAuthenticator` (`securepam-email-otp`):** Implements Keycloak's `Authenticator` interface to provide out-of-band six-digit email verification:
   - Generates a uniform 6-digit OTP via `java.security.SecureRandom`.
   - Computes a per-challenge salted `SHA-256` hash (`Base64(salt) + ":" + SHA256(salt || otp)`) stored exclusively inside Keycloak's server-side `AuthenticationSessionModel` auth notes alongside `expiresAt` (`+300 s`), `attempts` (ceiling `5`), and `lastSentAt` (`30 s` cooldown).
   - Resolves the destination strictly from `user.getEmail()` (never from HTTP form parameters) and masks the displayed address in `email-otp.ftl` (e.g., `u***r@organization.example`).
   - Sends the verification email through Keycloak's configured SMTP provider (`smtp.gmail.com:587`, STARTTLS enabled, `From Display Name = SecurePAM Security`, Google App Password stored encrypted inside Keycloak's database).
   - *Verified Implementation Note:* Lines `170–174` of `EmailOtpAuthenticator.java` define a fixed subject (`"SecurePAM Verification Code"`) and body template; customizing the email prose further would require recompiling the Java SPI, which was intentionally deferred to preserve unmodified source integrity.

To preserve both MFA methods without weakening security, an administrative realm browser flow (`SecurePAM Browser MFA`) was bound to `securepam`, keeping `OTP Form` (Microsoft Authenticator RFC 6238 TOTP) as the primary default authenticator while exposing `SecurePAM Email OTP Authenticator` as a selectable `ALTERNATIVE` via *"Try another way"*. All five personalized accounts (`tisha.admin`, `tisha.operator`, `tisha.approver`, `tisha.auditor`, `tisha.viewer`) were updated in place in Keycloak, preserving their immutable UUID (`sub`), unique Base32 TOTP secrets, existing passwords, and PostgreSQL role associations.

## 5.5 OpenBao 2.7.1 TLS Vaulting and Policy Separation

OpenBao `2.7.1` runs with Raft integrated storage (`infrastructure/openbao/bao-local.hcl`) over internal-CA TLS (`https://openbao:8200`). On initialization, `init-persistent.sh` executes Shamir 2-of-3 initialization, enables the KV v2 secrets engine at `secret/`, enables file auditing at `/openbao/logs/audit.log`, installs two minimally privileged HCL policies, and mints two non-root tokens using `-no-default-policy`:
- `securepam-app.hcl` $\rightarrow$ `app-token`: Grants `capabilities = ["read"]` exclusively on `secret/data/securepam/*`.
- `securepam-writer.hcl` $\rightarrow$ `writer-token`: Grants `capabilities = ["create", "update"]` exclusively on `secret/data/securepam/*`.

Both tokens are mounted read-only into `securepam-backend` at `/run/openbao/`. Runtime verification confirmed `app-token` receives `HTTP 403` on writes or `/v1/sys/*` probes, `writer-token` receives `HTTP 403` on reads, and every checkout appends a verifiable HMAC-hashed entry to `/openbao/logs/audit.log`.

## 5.6 Core Algorithms: Risk Scoring, Access Decision, SSH Revocation, and MITRE Analysis

To document SecurePAM's deterministic decision logic rigorously, **Algorithms 5.1 through 5.4** formalize the exact algorithms implemented in `backend/app/risk/engine.py`, `backend/app/services/access_decision.py`, `backend/app/api/v1/ssh_sessions.py`, and `backend/app/services/ssh_command_analyzer.py`.

### Algorithm 5.1: Deterministic 10-Factor Risk Assessment (`evaluate_risk`)
```text
Algorithm 5.1: Deterministic Risk Evaluation (backend/app/risk/engine.py)
Input:  RiskContext ctx (env, criticality, is_sensitive_app, user_roles, timestamp_utc,
        source_ip_known, failed_login_count, prior_target_count, duration_min)
        RiskConfiguration cfg (calibrated weights w_1..w_10, thresholds 30/55/80)
Output: RiskResult (score, level, triggered_factors[])

1:  score <- 0; factors <- []
2:  if ctx.env == "production" then
3:      score <- score + cfg.w_PRODUCTION_ASSET (+25); append("PRODUCTION_ASSET")
4:  if ctx.criticality == "critical" then
5:      score <- score + cfg.w_CRITICAL_ASSET (+25); append("CRITICAL_ASSET")
6:  else if ctx.criticality == "high" then
7:      score <- score + cfg.w_HIGH_CRITICALITY (+15); append("HIGH_CRITICALITY")
8:  if ctx.is_sensitive_app then
9:      score <- score + cfg.w_SENSITIVE_APPLICATION (+20); append("SENSITIVE_APPLICATION")
10: if "ADMIN" in ctx.user_roles then
11:     score <- score + cfg.w_HIGH_PRIVILEGE_ROLE (+15); append("HIGH_PRIVILEGE_ROLE")
12: if not is_utc_business_hours(ctx.timestamp_utc) then
13:     score <- score + cfg.w_OUTSIDE_BUSINESS_HOURS (+15); append("OUTSIDE_BUSINESS_HOURS")
14: if not ctx.source_ip_known then
15:     score <- score + cfg.w_UNKNOWN_CONTEXT (+25); append("UNKNOWN_CONTEXT")
16: if ctx.failed_login_count >= 3 then
17:     score <- score + cfg.w_REPEATED_AUTH_FAILURE (+35); append("REPEATED_AUTH_FAILURE")
18: if ctx.prior_target_count == 0 then
19:     score <- score + cfg.w_UNUSUAL_ACCESS_PATTERN (+25); append("UNUSUAL_ACCESS_PATTERN")
20: if ctx.duration_min > 120 then
21:     score <- score + cfg.w_LONG_DURATION (+10); append("LONG_DURATION")
22: level <- classify(score, med=30, high=55, crit=80)
23: return RiskResult(score, level, factors)
```

### Algorithm 5.2: Combined Policy + Risk Access Decision (`AccessDecisionService._decide`)
```text
Algorithm 5.2: Policy-Authoritative Risk-Adaptive Access Decision
Input:  AccessRequest req, User actor, Target target, Optional[Policy] policy
Output: DecisionStatus in {DENIED, APPROVAL_REQUIRED, APPROVED}, effective_duration

1:  if policy is None then
2:      pol_res <- ConservativeFailSafe(require_approval=True, require_mfa=True, max_dur=60)
3:  else
4:      pol_res <- PolicyEvaluator.evaluate_access(policy, actor.roles, target, req.duration)
5:  risk_res <- evaluate_risk(build_context(req, actor, target))
6:  effective_duration <- min(req.duration, pol_res.max_session_duration)
7:  if pol_res.denied then
8:      emit_audit("POLICY_EVALUATED", result="DENIED"); return (DENIED, 0)
9:  if risk_res.level == "CRITICAL" and policy is None then
10:     return (DENIED, 0)
11: if pol_res.require_approval or risk_res.level in {"HIGH", "CRITICAL"} then
12:     create_approval(req.id, expires_in=24h)
13:     return (APPROVAL_REQUIRED, effective_duration)
14: issue_jit_grant(req.id, actor.id, duration=effective_duration)
15: return (APPROVED, effective_duration)
```

### Algorithm 5.3: SSH Session Launch, Ticket Consumption, and 1-Second Live JIT Revocation
```text
Algorithm 5.3: Brokered SSH Session with Strict Host-Key Pinning & Live Revocation
Input:  WebSocket ws, session_id
Output: Finalized Recording + SHA-256 Digest + Post-Session MITRE Analysis

1:  accept(ws); frame <- receive_json_with_timeout(ws, 10s)
2:  if frame.type != "auth" then close(ws, 1008); return
3:  ticket_meta <- redis.GETDEL("ssh_ticket:" + frame.ticket)
4:  if ticket_meta is None or ticket_meta.session_id != session_id then close(ws, 1008); return
5:  verify_active_jit_grant(ticket_meta.grant_id); verify_recording_writable()
6:  known_hosts <- load_flock_pinned_known_hosts("/data/ssh/known_hosts")
7:  cred <- OpenBaoSecretProvider.fetch_tls(asset.vault_path)   // in-memory only
8:  ssh_conn <- asyncssh.connect(asset.ip, asset.port, cred, known_hosts=known_hosts)
9:  discard(cred); recorder <- start_asciicast_and_transcript(session_id)
10: spawn_parallel:
      (a) relay_pty_io(ws, ssh_conn, recorder, mask_passwords=True)
      (b) jit_auth_monitor():
            while ssh_conn.is_open:
                sleep(1.0)
                if not db_grant_is_active_and_unexpired(ticket_meta.grant_id):
                    close(ws, 1008, "JIT grant revoked or expired")
                    ssh_conn.close(); break
11: finally:
12:     sha256 <- finalize_recording(recorder); persist_recording(session_id, sha256)
13:     commands <- recorder.extract_unmasked_commands()
14:     _record_ssh_commands_as_activity(session_id, asset.id, commands) // Algorithm 5.4
```

### Algorithm 5.4: Post-Session MITRE ATT&CK SSH Command Analyzer
```text
Algorithm 5.4: Ordered Deterministic MITRE ATT&CK Command Classifier
Input:  command_str (from finalized TranscriptTracker; password prompts excluded)
Output: CommandThreatAnalysis (suspicious, severity, primary_mitre_id, all_matches[])

1:  if command_str is empty or len(command_str) > 4096 then return Benign
2:  matches <- []
3:  for rule in COMMAND_THREAT_RULES (11 ordered pre-compiled PCRE rules) do:
4:      if rule.regex.search(command_str) matches then
5:          append(matches, (rule.mitre_id, rule.tactic, rule.severity, rule.description))
6:  if matches is empty then return Benign
7:  primary <- highest_severity_match(matches)   // CRITICAL > HIGH > MEDIUM
8:  persist_asset_activity(asset_id, session_id, command_str, primary)
9:  siem.emit("SSH_COMMAND", details={mitre_primary: primary.mitre_id, ...})
10: return CommandThreatAnalysis(True, primary.severity, primary.mitre_id, matches)
```

Crucially, as evident in Step 11–14 of **Algorithm 5.3**, the MITRE ATT&CK analyzer executes **post-session** inside the WebSocket `finally` handler rather than inline before keystroke forwarding. This architectural choice guarantees zero typing latency for legitimate administrators and eliminates partial-keystroke false alarms (e.g., backspace edits or tab completion), at the trade-off of detective alerting rather than inline command blocking.

## 5.7 Wazuh SIEM Rules, Prometheus Metrics, and Grafana Provisioning

SecurePAM embeds 31 custom Wazuh XML rules (`100100`–`100130`) inside `infrastructure/wazuh/rules/securepam_rules.xml`:
- **Baseline & Lifecycle (`100100`, `100113`, `100116–100119`):** Levels 3–5 tracking baseline SIEM JSON ingestion, login/logout, access requests, approvals, JIT grants, and session start/end.
- **Security Violations (`100101–100105`, `100107–100110`, `100114–100115`, `100120`):** Levels 6–12 detecting single and burst (`3` in `300s`, `T1110`) auth/MFA failures, RBAC denials (`T1078`), self-approval attempts (Level 9), expired JIT timeouts, unauthorized OpenBao access (`T1555`), high/critical risk escalations, gateway denials, SHA-256 recording tampering (Level 12, `T1070`), and repeated SSRF/destination violations (`T1090`).
- **Endpoint Telemetry (`100111–100112`):** Level 7 rules matching Windows Event ID `4688`/`4104` (`T1059.001`) and Linux `auditd`/`sudo`/`sshd` PAM activity (`T1059.004`).
- **Fine-Grained MITRE ATT&CK Linux Rules (`100121–100130`):** Levels 11–13 keying directly on `securepam.details.mitre_primary` for `T1003.008`, `T1548.001`, `T1548.003`, `T1098.004`, `T1070.003`/`T1070.004`, `T1059.004`, `T1053.003`, `T1136.001`, `T1543.002`, and `T1562.001`.

Alongside SIEM correlation, Prometheus `v2.51.0` scrapes `backend:8000/metrics` every 15 seconds to track 16 live subsystem probes (`securepam_service_up`), request/grant/recording totals, risk score averages, and 7 alert rules (`alerts.yml`), feeding 8 declarative Grafana `10.4.0` dashboards.

## 5.8 Engineering Deployment Challenges and Non-Destructive Remediations

Deploying a 23-container Zero-Trust stack in strict production mode on a commodity Windows 11/WSL2 workstation surfaced five genuine operational engineering challenges. **Table 5.2** documents each root cause and its clean, non-destructive resolution (preserving original project security guarantees without weakening controls).

**Table 5.2: Observed Deployment Engineering Challenges and Verified Remediations**

| # | Affected Component | Observed Symptom & Root Cause | Verified Remediation & Outcome |
| :-: | :--- | :--- | :--- |
| 1 | **Asset Activity Route (`/api/v1/asset-activity`)** | Live browser E2E audit returned `HTTP 500` because ORM model `AssetActivity` (`asset_activities`) lacked an Alembic schema migration in the upstream repository. | Authored and applied explicit Alembic migration `e5f6a7b8c9d0_asset_activities.py` (user-approved); `/api/v1/asset-activity` and all 16/16 frontend routes returned `HTTP 200` with `0` console errors. |
| 2 | **Prometheus Host Port (`9090`)** | Windows Hyper-V / HNS reserved ephemeral port exclusion range blocked host binding on TCP `9090`. | Mapped Prometheus loopback exposure cleanly to `127.0.0.1:19090 -> 9090` in local `.env` without altering tracked Compose files; Prometheus targets verified `UP`. |
| 3 | **Wazuh Indexer & Dashboard TLS Cert Filenames** | First-boot `wazuh-certs` generated host-named PEMs whereas `opensearch.yml` and `opensearch_dashboards.yml` referenced slightly different certificate aliases inside the runtime volume. | Added non-destructive runtime volume certificate aliases inside `securepam_wazuh_certs` (zero source-code modification); Wazuh Indexer (`:19200`) and Dashboard (`:5601`) started healthy with full TLS. |
| 4 | **Wazuh Manager Custom Rules Volume Mount** | `manager-entrypoint.sh` initialized before custom rules persisted on first volume bootstrap. | Applied verified runtime initialization order via `init-wazuh.ps1`; all 31 rules (`100100–100130`) loaded cleanly and persisted across cold stack restarts. |
| 5 | **Keycloak Admin vs. User Email Uniqueness** | Assigning the same primary organizational email address to both `kcadmin` and `tisha.admin` triggered Keycloak's realm-unique email constraint during SMTP configuration. | Assigned an RFC-compliant plus-addressing alias (`admin+kcadmin@organization.example`) strictly to the infrastructure admin account, isolating all five PAM user emails cleanly; `testSMTPConnection` returned `HTTP 204`. |
