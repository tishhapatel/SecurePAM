# Chapter 4: Proposed System Design and Architecture

## 4.1 Proposed SecurePAM Framework

SecurePAM is architected as a modular, containerized Zero-Trust and Risk-Adaptive Privileged Access Management framework that separates identity verification, authorization decision-making, secret storage, protocol enforcement, and forensic observability into independently verifiable trust zones. Rather than exposing administrative protocols directly to enterprise workstations, SecurePAM interposes a unified control and brokering plane between human operators and protected targets. Every privileged interaction traverses five mandatory security gates: (1) federated OIDC PKCE + MFA authentication, (2) internal PostgreSQL RBAC and Separation of Duties enforcement, (3) combined deterministic risk scoring and decoupled policy evaluation, (4) time-bounded Just-in-Time (JIT) lease issuance with least-privilege OpenBao credential checkout, and (5) continuous session recording coupled with post-session MITRE ATT&CK analysis and Wazuh SIEM correlation.

## 4.2 High-Level Seven-Layer Architecture

**Figure 4.1** presents the complete multi-layer SecurePAM system architecture verified in the operational deployment, organized across seven cohesive layers:

1. **User and Endpoint Layer (External Trust Zone):** Five personalized human roles (`ADMIN`, `OPERATOR`, `APPROVER`, `AUDITOR`, `VIEWER`) interact solely via a standard HTTPS/HTTP web browser rendering the React Single-Page Application (`xterm.js`, `noVNC`, `Guacamole-JS`), assisted out-of-band by Microsoft Authenticator (RFC 6238 TOTP) or individual registered email mailboxes (Email OTP).
2. **Ingress and Presentation Layer:** NGINX `1.27-alpine` terminates HTTP (`:80`) and internal-PKI HTTPS (`:443`) on loopback (`127.0.0.1`), enforcing `X-Frame-Options: SAMEORIGIN`, canonicalizing host headers, routing static assets to the React/Vite container (`:3002`), and proxying `/api/*`, `/health`, and WebSocket upgrades to the FastAPI control plane.
3. **Identity and Dual-MFA Layer:** Keycloak `24.0` (backed by its dedicated PostgreSQL 16 database) manages the `securepam` realm, enforces OAuth 2.0 Authorization Code + PKCE (`S256`), executes the custom `SecurePAM Browser MFA` flow (RFC 6238 TOTP primary + custom Java 17 `securepam-email-otp` SPI over Gmail STARTTLS `:587`), signs RS256 JWTs, and emits authentication events via `securepam-otp-audit`.
4. **Application Control Plane (Policy Decision Point):** FastAPI `0.143` orchestrates RS256 JWKS validation, internal PostgreSQL RBAC lookups, Redis rate limiting, the decoupled `PolicyEvaluator` (`v2.0.0`), the deterministic 10-factor `RiskEngine`, `AccessDecisionService`, JIT grant reconciliation, and the post-session MITRE ATT&CK SSH command analyzer.
5. **Credential Vault and Persistence Layer:** OpenBao `2.7.1` (Raft storage, internal-CA TLS, Shamir 2-of-3 unseal, HMAC file audit log) stores target secrets behind split read-only (`app-token`) and write-only (`writer-token`) non-root tokens. PostgreSQL 16 persists 21 relational tables, Redis 7 manages atomic single-use WebSocket tickets (`GETDEL`) and rate counters, and a dedicated recording volume stores asciicast, transcript, and MP4 files with SHA-256 digests.
6. **Privileged Access Gateways and Isolated Targets (Policy Enforcement Points):** Four protocol gateways mediate upstream connectivity: AsyncSSH (with pinned `known_hosts`) to isolated Ubuntu targets (`linux-prod`, `linux-dev`), Standard Web Proxy (with IP-pinned SSRF protection) to `internal-admin-portal`, hardened Read-Only Chromium Browser Isolation (`:6090`) with FFmpeg MP4 capture to `sensitive-finance-portal`, and Apache Guacamole `1.5.5` / `guacd` (`:4822`) prepared for Windows RDP targets.
7. **Security Monitoring, SIEM, and Observability Layer:** Structured JSON audit records stream via `/data/logs/securepam-siem.json` alongside encrypted OSSEC Linux agent telemetry (`:1514`) into Wazuh Manager `4.9.2` (31 custom rules `100100–100130`), indexed in OpenSearch `2.13` (`Wazuh Indexer`) and visualized in Wazuh Dashboard (`:5601`). Concurrently, Prometheus `v2.51.0` scrapes `/metrics` every 15 seconds to drive 7 alert rules and 8 provisioned Grafana `10.4.0` dashboards (`:3003`).

![Figure 4.1: SecurePAM — Complete Multi-Layer Zero-Trust & Risk-Adaptive PAM System Architecture](D:/SecurePAM_Thesis/05_Architecture_Diagrams/SecurePAM_Complete_System_Architecture.png)

## 4.3 Detailed Technical Architecture and Data Flows

To analyze trust boundaries and data movement systematically, **Figure 4.2** depicts the Level 0 System Context Data Flow Diagram (DFD-0) illustrating external entities interacting with the SecurePAM boundary, while **Figure 4.3** decomposes the internal platform into five core processes (`1.0` Identity & RBAC, `2.0` Risk & Policy Evaluation, `3.0` Dual-Control Approval & JIT Issuance, `4.0` Protocol Gateways & Vault Checkout, and `5.0` Recording, MITRE Analysis & SIEM Telemetry) and five persistent data stores (`D1`–`D5`). **Figure 4.4** maps these logical components onto the physical Docker Compose deployment and three isolated virtual networks (`securepam-net`, `ssh-lab-net`, and `wazuh-agent-net`).

![Figure 4.2: SecurePAM System Context Diagram (Data Flow Diagram — Level 0)](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_2_Context_DFD0.png)

![Figure 4.3: SecurePAM Data Flow Diagram — Level 1 (Core Processes & Data Stores)](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_3_DFD_Level1.png)

![Figure 4.4: SecurePAM Docker Compose Deployment & Network Segmentation Architecture](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_4_Docker_Network_Deployment.png)

## 4.4 Authentication and Dual-MFA Architecture

SecurePAM delegates primary user authentication to Keycloak `24.0` using OAuth 2.0 Authorization Code flow with mandatory PKCE `S256` (Sakimura et al., 2015) and OpenID Connect Core 1.0 (Sakimura et al., 2014). Direct Resource Owner Password Credentials grants are disabled (`directAccessGrantsEnabled=false`) and verified to return `HTTP 400`, preventing legacy password-proxying anti-patterns.

As illustrated in **Figure 4.5**, authentication executes through the custom realm browser flow `SecurePAM Browser MFA`:

1. **Primary Factor & Brute-Force Protection:** The user enters their personalized username and password. Keycloak's brute-force protector enforces lockout after `failureFactor = 5` consecutive invalid attempts (with a 60-second lockout wait).
2. **Selectable Dual-MFA Sub-Flow (`REQUIRED`):** Upon password validation, Keycloak invokes a required MFA selection sub-flow containing two `ALTERNATIVE` authenticators:
   - **Method A (Primary Default — Microsoft Authenticator TOTP):** Implements standards-based RFC 6238 TOTP (M'Raihi et al., 2011) with `HmacSHA1`, $d = 6$ digits, time step $X = 30\,\text{s}$, look-ahead window $1$, and replay protection (`otpPolicyCodeReusable = false`). Formally, given a user's unique Base32 secret $K$ and UNIX timestamp $t$ (with epoch $T_0 = 0$), the discrete time counter $T$ and six-digit code $\text{TOTP}(K, t)$ are computed as:

$$T = \left\lfloor \frac{t - T_0}{X} \right\rfloor, \qquad X = 30\,\text{s} \tag{4.1}$$

$$\text{TOTP}(K, t) = \text{DynamicTruncate}\!\left(\text{HMAC-SHA1}(K, T)\right) \bmod 10^{6} \tag{4.2}$$

   Critically, Microsoft Authenticator functions strictly as a standards-compliant RFC 6238 TOTP client—not as Microsoft Entra ID federation or proprietary cloud push authentication.
   - **Method B (Alternative via "Try another way" — Custom Email OTP SPI):** Implemented in `EmailOtpAuthenticator.java`, this custom Java 17 Keycloak SPI generates a cryptographically random 6-digit OTP via `SecureRandom`, stores only its salted SHA-256 digest in Keycloak's server-side `AuthenticationSessionNote` bound to the active user and authentication session, enforces a 5-minute TTL, a 30-second resend cooldown, and a 5-attempt ceiling, and dispatches the code strictly to `user.getEmail()` via Gmail SMTP (`smtp.gmail.com:587`, STARTTLS, sender display name `SecurePAM Security`). Unauthenticated users cannot supply or alter the recipient email address.
3. **Token Validation & Event Sync:** Following MFA completion, the SPA exchanges the authorization code and `code_verifier` for an RS256-signed JWT (`aud = securepam-app`). FastAPI's `OIDCTokenValidator` verifies signature, issuer, audience, and expiry against cached JWKS, while `securepam-otp-audit` and `keycloak_mfa_sync` synchronize `LOGIN`, `LOGIN_ERROR`, and `invalid_email_otp` failures into PostgreSQL `audit_logs` and Wazuh SIEM.

![Figure 4.5: Keycloak OIDC Authorization Code + PKCE (S256) & Dual-MFA Authentication Workflow](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_5_Keycloak_Dual_MFA_Flow.png)

## 4.5 Authorization, RBAC, and Separation of Duties Architecture

A deliberate Zero-Trust architectural safeguard in SecurePAM is **authoritative internal authorization**: FastAPI ignores `realm_access.roles` claims inside incoming OIDC tokens. As shown in **Figure 4.6**, `get_current_user()` maps the cryptographically verified JWT `sub` claim exclusively to `users.external_id` in PostgreSQL, verifies `is_active = true`, and loads permissions from `user_roles` and `role_permissions`.

Five system roles enforce strict least privilege (`ADMIN` = 39 permissions, `AUDITOR` = 12, `APPROVER` = 9, `OPERATOR` = 7, `VIEWER` = 2). Every API route declares explicit `PermissionChecker("resource:action")` dependencies, and dynamic Separation of Duties (SoD) rules prevent:
- **Self-Approval:** `AccessDecisionService.approve()` compares `approval.request.user_id == approver.id` and refuses with `HTTP 403` while emitting `SELF_APPROVAL_BLOCKED` (Wazuh Rule `100103`, Level 9).
- **Administrative Self-Tampering:** `PATCH /api/v1/users/{id}` invokes `_refuse_self()`, preventing an administrator from unilaterally altering their own privilege flags or deactivating themselves.

![Figure 4.6: Decoupled Identity & Internal PostgreSQL RBAC Authorization Flow](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_6_RBAC_Authorization.png)

## 4.6 Deterministic Risk Engine and Policy Engine Architecture

SecurePAM couples two independent decision modules inside `AccessDecisionService` (**Figure 4.7**):

1. **Decoupled Policy Evaluation Engine (`securepam-member5-policy-engine v2.0.0`):** Evaluates the target's assigned `Policy` record against requester roles, asset type, environment, protocol, business hours, allowed weekdays, and `deny_access` overrides. If the requested duration $T_{\text{req}}$ exceeds the policy cap $T_{\text{max}}$, the engine deterministically clamps the effective lease: $T_{\text{eff}} = \min(T_{\text{req}}, T_{\text{max}})$. If a target has no assigned policy, the engine fails safe into a conservative baseline requiring manual approval and MFA.
2. **Deterministic 10-Factor Risk Engine (`backend/app/risk/engine.py`):** Computes a transparent, auditable additive risk score $S_{\text{risk}}(r)$ for access request $r$ over $N = 10$ binary contextual indicators $I_i(r) \in \{0, 1\}$ with Loghub-calibrated weights $w_i$:

$$S_{\text{risk}}(r) = \sum_{i=1}^{10} w_i \cdot I_i(r) \tag{4.3}$$

where the calibrated factor weights deployed in production `.env` are defined in **Table 4.1**. The resulting numeric score maps monotonically onto four risk tiers $L(r)$ governed by thresholds $\tau_{\text{med}} = 30$, $\tau_{\text{high}} = 55$, and $\tau_{\text{crit}} = 80$:

$$L(r) = \begin{cases} \text{LOW}, & S_{\text{risk}}(r) < 30 \\ \text{MEDIUM}, & 30 \le S_{\text{risk}}(r) < 55 \\ \text{HIGH}, & 55 \le S_{\text{risk}}(r) < 80 \\ \text{CRITICAL}, & S_{\text{risk}}(r) \ge 80 \end{cases} \tag{4.4}$$

**Table 4.1: Deterministic Risk Engine Factors, Trigger Conditions, and Default vs. Loghub-Calibrated Weights**

| $i$ | Risk Factor Code | Trigger Condition ($I_i(r) = 1$) | Default Weight | Calibrated Weight ($w_i$) |
| :---: | :--- | :--- | :---: | :---: |
| 1 | `PRODUCTION_ASSET` | Target environment is `production` | 25 | **25** |
| 2 | `CRITICAL_ASSET` | Target criticality is `critical` | 25 | **25** |
| 3 | `HIGH_CRITICALITY` | Target criticality is `high` (mutually exclusive with `critical`) | 15 | **15** |
| 4 | `SENSITIVE_APPLICATION` | Target is a web application with `ISOLATED_BROWSER` or `high`/`critical` criticality | 20 | **20** |
| 5 | `HIGH_PRIVILEGE_ROLE` | Requester holds `ADMIN` or privileged administrative role | 15 | **15** |
| 6 | `OUTSIDE_BUSINESS_HOURS` | Request timestamp falls outside UTC `09:00–17:00` or on weekends | 15 | **15** |
| 7 | `UNKNOWN_CONTEXT` | Source IP absent or unrecognized / non-baseline network context | 15 | **25** |
| 8 | `REPEATED_AUTH_FAILURE` | Requester's recent `failed_login_count >= 3` | 25 | **35** |
| 9 | `UNUSUAL_ACCESS_PATTERN` | First-time request by user for target (`prior_target_request_count == 0`) or abnormal burst | 15 | **25** |
| 10 | `LONG_DURATION` | Requested session duration exceeds long-duration threshold ($> 120$ min) | 10 | **10** |

### Combined Decision Rule and Worked Numerical Examples
Within `AccessDecisionService._decide()`, policy denials are strictly authoritative; risk assessment can *escalate* scrutiny (from auto-approve to approval-required, or deny critical risk when unassigned) but can **never downgrade or bypass a policy denial**:

$$\text{Decision}(r) = \begin{cases} \text{DENIED}, & \text{PolicyDeny}(r) \lor \bigl(L(r)=\text{CRITICAL} \land \neg\text{HasPolicy}(r)\bigr) \\ \text{APPROVAL\_REQUIRED}, & \text{PolicyReqApproval}(r) \lor L(r) \in \{\text{HIGH}, \text{CRITICAL}\} \\ \text{APPROVED (Auto-JIT)}, & \neg\text{PolicyReqApproval}(r) \land L(r) \in \{\text{LOW}, \text{MEDIUM}\} \end{cases} \tag{4.5}$$

- **Worked Example A (Routine Development SSH Request):** Operator (`tisha.operator`) requests 15-minute SSH access to `Development Linux Server` (`development`, `low` criticality) during business hours with prior access history and 0 failed logins from a known context. Triggered factors: none ($S_{\text{risk}} = 0 \rightarrow \text{LOW}$). Because the development policy permits auto-approval, `Decision = APPROVED` and an immediate 15-minute `JITGrant` is created.
- **Worked Example B (First-Time Production SSH Maintenance):** Operator requests 10-minute SSH access to `Ubuntu Production Server` (`production`, `critical`) during business hours on first access ($I_1=1, I_2=1, I_9=1$). Score: $S_{\text{risk}} = 25 + 25 + 25 = 75 \rightarrow \text{HIGH}$. Both the production policy and the `HIGH` risk tier enforce `APPROVAL_REQUIRED`; the operator cannot self-approve (`HTTP 403`) and must await `tisha.approver`.
- **Worked Example C (Anomalous Off-Hours Brute-Force Attempt):** Unknown-context login after 4 failed attempts requesting first-time access to a production asset outside business hours ($I_1=1, I_6=1, I_7=1, I_8=1, I_9=1$). Score: $S_{\text{risk}} = 25 + 15 + 25 + 35 + 25 = 125 \rightarrow \text{CRITICAL}$ (capped at 100 in display metrics). Request is immediately escalated or denied and triggers Wazuh Rule `100107` (Level 8).

![Figure 4.7: Deterministic Risk Engine & Policy Engine Combined Authorization Matrix](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_7_Risk_Policy_Decision.png)

## 4.7 Just-in-Time (JIT) Access Lifecycle Architecture

**Figure 4.8** defines the finite-state machine governing access requests and `JITGrant` leases. Every request enters `PENDING`, transitioning immediately to `DENIED`, `APPROVAL_REQUIRED` (24-hour approval TTL), or `ACTIVE` (auto-approved). Upon independent approval, a `JITGrant` is persisted with immutable `starts_at` and `expires_at` timestamps. Dual enforcement guarantees zero stale sessions:
1. **Background Lifecycle Scheduler (60-second interval):** `lifecycle_scheduler.py` expires overdue pending approvals and lapsed `JITGrant` rows, emitting `JIT_EXPIRED` SIEM alerts.
2. **Real-Time WebSocket Monitor (1-second interval):** Every active SSH and Isolated Browser session runs an asynchronous `jit_auth_monitor` coroutine polling grant status every second; manual revocation (`POST /api/v1/jit-grants/{id}/revoke`) or lease expiration immediately closes the WebSocket with code `1008` (Policy Violation) and terminates the upstream SSH/Chromium process.

![Figure 4.8: Access Request, Approval & Just-in-Time (JIT) Grant State Machine](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_8_JIT_Grant_Lifecycle.png)

## 4.8 Credential Vault Architecture (OpenBao)

SecurePAM isolates all target passwords and SSH keys inside **OpenBao 2.7.1** configured with Raft integrated persistence (`openbao_data`), internal-CA TLS (`https://openbao:8200`), Shamir 2-of-3 secret sharing (Shamir, 1979), and mandatory HMAC-hashed file audit logging (`/openbao/logs/audit.log`). As depicted in **Figure 4.9**, `openbao-init` provisions two strictly segregated non-root policies with `-no-default-policy`:
- **`app-token` (Read-Only):** Permitted only `read` capability on `secret/data/securepam/*`; any `write`, `delete`, or `sys/*` call returns `HTTP 403`.
- **`writer-token` (Write-Only):** Permitted only `create`/`update` when an administrator registers or rotates credentials; `read` calls return `HTTP 403`.

During session launch, the FastAPI backend validates the active `JITGrant`, checks out the credential via `app-token` over verified TLS (`ca.crt`), authenticates directly to the upstream target inside backend memory, and discards the secret reference without ever transmitting it to the browser. As critically noted in Section 8.5, `openbao-init` stores `init-keys.json` (mode `0600`) inside the local Docker volume `securepam_openbao_runtime` to support unattended lab restarts; enterprise deployments must replace this lab convenience with Cloud KMS or HSM auto-unseal.

![Figure 4.9: OpenBao 2.7.1 Least-Privilege TLS Credential Retrieval & Audit Architecture](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_9_OpenBao_Vault_Flow.png)

## 4.9 Privileged Session Gateways (SSH, Web Proxy, Browser Isolation, RDP)

### SSH Gateway (`AsyncSSHTerminalGateway`)
As traced in **Figure 4.10**, launching an SSH session validates the user's active `JITGrant`, enforces `MAX_CONCURRENT_SESSIONS = 2`, confirms recording storage writability, and mints a single-use Redis ticket bound to `(session_id, user_id, asset_id)`. The browser connects to `WS /api/v1/sessions/ssh/{id}/ws` and sends the ticket inside the **first JSON WebSocket frame** (`{"type":"auth","ticket":"..."}`) rather than as a URL query parameter—preventing ticket leakage into NGINX access logs or browser history. The backend atomically consumes the ticket via Redis `GETDEL`, validates the target's SSH host key against a `flock`-synchronized `/data/ssh/known_hosts` file, fetches the target credential from OpenBao, establishes the `AsyncSSH` PTY channel, streams asciicast frames and command transcripts, and runs the post-session MITRE ATT&CK analyzer in the `finally` cleanup block.

![Figure 4.10: Privileged SSH Gateway Launch, Host-Key Verification, Recording & Revocation Flow](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_10_SSH_Gateway_Flow.png)

### Dual-Mode Web Application Access (`STANDARD_PROXY` vs. `ISOLATED_BROWSER`)
**Figure 4.11** contrasts SecurePAM's two web access tiers:
- **Mode 1 (`STANDARD_PROXY`):** Used for medium-risk internal web tools (e.g., `internal-admin-portal`). Mints a path-scoped `HttpOnly` signed session cookie, verifies the active `JITGrant` on every proxied HTTP request, resolves DNS once and pins the validated IP address (`ssrf.py`) to defeat DNS-rebinding and SSRF attacks, and blocks unauthorized external redirects. It does not inject web-form credentials automatically.
- **Mode 2 (`ISOLATED_BROWSER`):** Used for high-risk portals (e.g., `sensitive-finance-portal`). Spawns an ephemeral Xvfb + Chromium + `x11vnc` instance inside the hardened `securepam-browser-isolation` container (`read_only: true`, `cap_drop: ALL`, `no-new-privileges: true`, `mem_limit: 3g`). An internal egress proxy denies any navigation to non-registered hosts (verified blocking `accounts.google.com:443`), `ClientMessageFilter` governs clipboard/download constraints, pixels stream over RFB `003.008` to `noVNC`, and FFmpeg records continuous `-movflags +faststart` MP4 video hashed with SHA-256.

![Figure 4.11: Dual-Mode Privileged Web Application Access (Standard Proxy vs. Isolated Browser)](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_11_Web_Access_Architecture.png)

### RDP Gateway (`Apache Guacamole + guacd`)
**Figure 4.12** illustrates the clientless RDP architecture connecting `Guacamole-JS`, FastAPI `rdp_sessions.py`, OpenBao credential checkout, and `securepam-guacd:4822` with `RDP_IGNORE_CERT=false` and NLA enforced. While `guacd` and `guacamole` containers are running healthy and covered by automated tests, the dashed external Windows Pro/Server VM node honestly indicates that live RDP target execution awaits a licensed Windows Pro/Server VM outside the Windows 11 Home host.

![Figure 4.12: Apache Guacamole RDP Gateway Architecture (Live Windows Target Pending VM)](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_12_RDP_Guacamole_Architecture.png)

## 4.10 Session Recording Architecture

All privileged SSH and isolated browser sessions enforce mandatory recording when required by policy (`require_recording = true`, fail-closed if storage is unwritable). SSH sessions produce both asciicast v2 replay streams (`.cast`) and plaintext command transcripts captured by `TranscriptTracker` (which automatically masks sensitive password prompts such as `sudo` password entry so secrets are never written to transcripts). Isolated browser sessions produce H.264 MP4 files (`-movflags +faststart`) for instant seeking inside the React `<video>` player. Upon session termination, the backend computes and stores the file's `SHA-256` digest in PostgreSQL `recordings.sha256_hash`; any subsequent mismatch on playback emits `RECORDING_INTEGRITY_FAILED` (Wazuh Rule `100109`, Level 12). Playback access is restricted exclusively to `ADMIN` and `AUDITOR` roles.

## 4.11 Security Monitoring and Observability Architecture

**Figure 4.13** traces the end-to-end SIEM telemetry pipeline. Post-session MITRE ATT&CK findings from `ssh_command_analyzer.py`, Keycloak authentication/MFA events synced every 60 seconds, RBAC denials, approval decisions, and JIT lifecycle transitions are written as secret-redacted JSON objects into `/data/logs/securepam-siem.json`. Wazuh Manager `4.9.2` tails this file alongside OSSEC agent telemetry from `linux-prod` and `linux-dev` (`:1514`), evaluating 31 custom rules (`100100–100130`) before indexing via Filebeat TLS into OpenSearch (`Wazuh Indexer`).

Complementing security telemetry, **Figure 4.14** depicts the operational observability pipeline: FastAPI's 60-second maintenance loop updates 6 custom Prometheus metric families (`securepam_service_up`, `securepam_access_requests_count`, `securepam_jit_grants_count`, `securepam_recordings_count`, `securepam_risk_score_avg`, and HTTP request histograms) scraped every 15 seconds by Prometheus `v2.51.0` (`:19090`) and visualized across 8 provisioned Grafana `10.4.0` dashboards (`:3003`).

![Figure 4.13: Post-Session MITRE ATT&CK Command Analysis & Wazuh 4.9.2 SIEM Event Pipeline](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_13_MITRE_Wazuh_Pipeline.png)

![Figure 4.14: Prometheus v2.51.0 & Grafana 10.4.0 Observability Architecture](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_14_Prometheus_Grafana.png)

## 4.12 Relational Database Architecture (21 Tables)

SecurePAM's application database runs on PostgreSQL 16 managed via Alembic migrations (current head `e5f6a7b8c9d0`). **Figure 4.15** renders the complete Entity-Relationship Diagram spanning all 21 tables across five logical domains:
1. **Identity & RBAC (`5` tables):** `users` (keyed by UUID `id` and unique `external_id` = Keycloak `sub`), `roles`, `permissions`, `user_roles`, and `role_permissions`.
2. **Inventory, Policy & Vault References (`4` tables):** `policies`, `assets`, `applications`, and `vault_refs` (storing *metadata and vault paths only*—never raw secrets).
3. **Governance & JIT Workflow (`3` tables):** `access_requests` (persisting `risk_score`, `risk_level`, JSON `risk_factors`), `approvals`, and `jit_grants`.
4. **Privileged Sessions & Forensics (`4` tables):** `sessions`, `session_events`, `recordings` (`sha256_hash`, `format`, `file_path`), and `asset_activities` (MITRE command detections linked to `asset_id` and `session_id`).
5. **Security Audit, Risk & Operations (`5` tables):** `audit_logs`, `risk_events`, `risk_findings`, `app_settings`, and `notifications` (plus `alembic_version` metadata).

![Figure 4.15: SecurePAM Relational Database Entity-Relationship Architecture (21 PostgreSQL Tables)](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_15_Database_ERD.png)

## 4.13 Network Segmentation and Deployment Architecture

As illustrated earlier in **Figure 4.4**, SecurePAM isolates traffic across three dedicated Docker bridge networks:
- **`securepam_securepam-net`:** Hosts control-plane, ingress, vault, web portals, and observability containers. Host-published ports bind strictly to `127.0.0.1` (zero `0.0.0.0` exposure).
- **`securepam_ssh-lab-net` (`172.29.0.0/24`):** Isolates Linux SSH targets (`linux-prod` at `172.29.0.11`, `linux-dev` at `172.29.0.12`, `ssh-target` at `172.29.0.10`) with **zero host-published SSH ports**. Only the dual-homed `securepam-backend` container can reach port 22, structurally preventing direct SSH bypass from workstations.
- **`securepam_wazuh-agent-net`:** Separates encrypted OSSEC endpoint telemetry (`:1514` / `:1515`) between Linux targets and `wazuh.manager`.

## 4.14 Security Threat Model (STRIDE Analysis)

Using the STRIDE methodology (Shostack, 2014), **Figure 4.16** defines four primary security trust boundaries and **Table 4.2** documents concrete threats, implemented SecurePAM mitigations, and candid residual risks.

![Figure 4.16: SecurePAM STRIDE Threat Model & Security Trust Boundaries](D:/SecurePAM_Thesis/05_Architecture_Diagrams/Fig_4_16_STRIDE_Trust_Boundaries.png)

**Table 4.2: STRIDE Threat Model, Implemented Controls, and Residual Risks**

| STRIDE Category | Concrete Threat Scenario | Trust Boundary | Implemented SecurePAM Mitigation | Honest Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | Stolen password or OAuth code interception; unauthorized user claiming another identity. | TB1 $\rightarrow$ TB2 | OIDC PKCE `S256`, direct password grant refused, mandatory Dual MFA (RFC 6238 TOTP / Email OTP), brute-force lockout (`5` failures), RS256 JWKS verification. | TOTP and Email OTP remain vulnerable to real-time adversary-in-the-middle (AiTM) phishing compared to FIDO2/WebAuthn. |
| **Tampering** | Privilege escalation via JWT claim manipulation; SSH MITM host spoofing; tampering with recorded evidence. | TB2 $\rightarrow$ TB4 | Internal PostgreSQL RBAC ignores JWT roles; `flock`-pinned `known_hosts` rejects unknown/changed SSH keys; SHA-256 recording hashing + Wazuh Rule `100109`. | Local host root compromise could still alter unshipped recording files before off-host WORM archival. |
| **Repudiation** | Administrator denies executing destructive commands or approving a risky session. | TB2 $\rightarrow$ TB3 | Immutable PostgreSQL `audit_logs`, OpenBao HMAC `audit.log`, Keycloak event sync, asciicast/MP4 recordings, and off-container Wazuh OpenSearch indexing. | Post-session transcript analysis relies on gateway-side capture; out-of-band console access outside PAM bypasses recording. |
| **Information Disclosure** | Leakage of target SSH passwords to browser; WebSocket ticket leaked in URL logs; SSRF reading internal metadata. | TB1 $\rightarrow$ TB3 | Split `app-token`/`writer-token` OpenBao TLS checkout strictly in backend memory; first-frame WS ticket with atomic Redis `GETDEL`; DNS-pinned SSRF guard; `TranscriptTracker` password masking. | Lab `openbao-init` stores `init-keys.json` in Docker volume (`0600`) for auto-unseal; production requires KMS/HSM. |
| **Denial of Service** | Brute-force flooding of login/API endpoints; memory exhaustion via excessive browser isolation containers. | TB1 $\rightarrow$ TB4 | Redis rate limiting, Keycloak brute-force lockout, `MAX_CONCURRENT_SESSIONS=2`, per-container `mem_limit: 3g` on browser isolation, 24h approval TTL. | Single-host Docker deployment lacks multi-node high availability and hardware DDoS scrubbing. |
| **Elevation of Privilege** | Operator self-approves own production request; escaped Chromium process accesses host kernel; compromised `app-token` modifies vault secrets. | TB2 $\rightarrow$ TB4 | Server-side self-approval block (`HTTP 403` + Rule `100103`), `_refuse_self` admin guard, read-only `cap_drop: ALL` Chromium sandbox + egress filter, OpenBao `app-token` write denied (`403`). | Post-session MITRE analyzer alerts after commands execute rather than blocking destructive keystrokes inline. |
