# Chapter 3: Research Methodology and Requirements Analysis

## 3.1 Research Methodology

Developing and validating a security-critical cybersecurity platform requires a structured methodology that bridges formal theoretical models with verifiable engineering artifacts. This study adopts the **Design Science Research (DSR)** paradigm formalized by Hevner et al. (2004), augmented with iterative prototype hardening and quantitative experimental evaluation. Under DSR, knowledge is generated through the systematic design, construction, and rigorous evaluation of an innovative socio-technical IT artifact addressing an identified organizational problem—in this case, the inability of small and medium-sized organizations to adopt Zero-Trust, risk-adaptive Privileged Access Management without enterprise licensing budgets.

Following Hevner et al.'s (2004) seven DSR guidelines, the research proceeded through six disciplined phases (illustrated earlier in **Figure 1.1**):

1. **Problem Relevance & Operational Grounding:** Identified the operational security deficit in SMB privileged infrastructure through breach telemetry (Verizon, 2024; IBM Security, 2024) and comparative gap analysis of commercial versus open-source PAM tools.
2. **Artifact Design & Architectural Decomposition:** Formulated a decoupled seven-layer Zero-Trust architecture separating identity federation, internal RBAC, deterministic risk scoring, policy evaluation, TLS credential vaulting, multi-protocol gateways, and SIEM telemetry.
3. **Iterative Prototype Integration & Security Hardening:** Deployed the full 23-container SecurePAM stack in production configuration (`ENVIRONMENT=production`, `DEV_MODE=false`), applying non-destructive operational hardening (internal-CA TLS, split least-privilege OpenBao tokens, personalized five-role identities, dual-MFA Keycloak browser flow, and custom Wazuh rules).
4. **Rigorous Multi-Dimensional Evaluation:** Validated the operational artifact across five independent verification planes: (a) unmodified automated unit and integration test suites (`1,084` collected cases), (b) external benchmark corpora (Loghub OpenSSH `2,082` events and Red Canary Atomic Red Team `95` commands), (c) live positive and negative authentication/RBAC/gateway security testing, (d) live runtime latency and 23-container memory profiling, and (e) controlled cold-restart persistence verification.
5. **Empirical Feedback & Calibration:** Benchmark findings directly informed calibration of the deterministic risk weights (`RISK_WEIGHT_*` parameters) and expansion of the SSH MITRE ATT&CK ruleset from legacy rule `100106` to 11 ordered rules mapped to Wazuh rules `100121`–`100130`.
6. **Critical Research Communication:** Documented verified capabilities alongside explicit security limitations, residual risks, and reproducible operational procedures so other researchers and SMB engineers can audit and extend the work transparently.

## 3.2 Research Design

The experimental research design enforces strict separation between **production-style operational verification** and **isolated automated testing**:

- **Controlled Laboratory Environment:** All privileged targets (Ubuntu production and development SSH servers, internal administration portal, sensitive finance web portal) operate within isolated Docker bridge networks (`securepam-net`, `ssh-lab-net`, `wazuh-agent-net`) bound exclusively to host loopback (`127.0.0.1`), preventing unintended external exposure.
- **Zero-Tampering Integrity Discipline:** Automated test suites were executed directly against dedicated isolated test environments (`conftest.py` fail-closed guards) without modifying assertions or skipping failing checks to inflate pass rates.
- **Reproducibility:** All quantitative benchmarks (Atomic Red Team, Loghub OpenSSH, 10-trial live API latency sweeps, `docker stats` memory snapshots, and Wazuh alert tallies) were collected via scripted, deterministic pipelines archived in JSON format for auditability.

## 3.3 Functional Requirements

**Table 3.1** specifies the twenty-one core functional requirements derived from Zero Trust principles and SMB administrative workflows, mapped directly to their verified implementation status in SecurePAM.

**Table 3.1: Functional Requirements Specification and Verification Mapping**

| ID | Domain | Functional Requirement Specification | Verified Implementation Status |
| :--- | :--- | :--- | :--- |
| FR-01 | Authentication | Authenticate all users via federated OIDC Authorization Code + PKCE (`S256`) and RS256 JWKS validation; refuse direct password grants and `DEV_MODE` bypasses. | Implemented & Verified |
| FR-02 | Multi-Factor Auth | Enforce MFA via standards-based RFC 6238 TOTP (Microsoft Authenticator) and support user-selectable Email OTP over authenticated Gmail STARTTLS to each user's registered email. | Implemented & Verified *(5-inbox live confirmation noted)* |
| FR-03 | User Management | Synchronize federated identities by immutable Keycloak UUID (`sub` $\rightarrow$ `external_id`), preserve account history across username updates, and prevent admin self-modification. | Implemented & Verified |
| FR-04 | Role Management | Enforce internal PostgreSQL RBAC across 5 system roles (`ADMIN`, `OPERATOR`, `APPROVER`, `AUDITOR`, `VIEWER`) with granular `resource:action` permissions, ignoring JWT role claims. | Implemented & Verified |
| FR-05 | Asset Management | Register infrastructure targets (SSH/RDP) with hostname, IP, port, environment (`development`, `production`), criticality (`low`–`critical`), and assigned access policy. | Implemented & Verified |
| FR-06 | Application Mgmt | Register internal web applications specifying URL, environment, criticality, and access mode (`STANDARD_PROXY` or `ISOLATED_BROWSER`). | Implemented & Verified |
| FR-07 | Access Requests | Allow operators to submit time-bounded privileged access requests specifying target, protocol, requested duration, and business justification. | Implemented & Verified |
| FR-08 | Risk Assessment | Compute an explainable deterministic risk score (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) from 10 contextual factors on every access request. | Implemented & Verified |
| FR-09 | Policy Evaluation | Evaluate target-assigned policies (allowed roles, protocols, environments, business hours, max duration, MFA/recording flags) with conservative fail-safe defaults. | Implemented & Verified |
| FR-10 | Dual-Control Approval | Require independent `APPROVER`/`ADMIN` review for elevated requests; strictly block self-approval (`HTTP 403`) and expire stale approvals after 24 hours. | Implemented & Verified |
| FR-11 | JIT Grant Lifecycle | Issue time-bounded `JITGrant` leases (`starts_at` $\rightarrow$ `expires_at`), support manual revocation, and automatically expire lapsed grants via background reconciliation. | Implemented & Verified |
| FR-12 | Credential Vaulting | Store target credentials exclusively in OpenBao KV v2 over internal-CA TLS using separated read-only and write-only non-root tokens; never expose secrets to browsers. | Implemented & Verified |
| FR-13 | SSH Access | Broker interactive browser-based SSH terminals via WebSockets with first-frame single-use Redis tickets, pinned `known_hosts` host-key verification, and 1-second live revocation. | Implemented & Verified |
| FR-14 | RDP Access | Provide clientless RDP brokering via Apache Guacamole (`guacd`) with NLA/TLS certificate verification (`RDP_IGNORE_CERT=false`). | Implemented & Unit-Tested *(Live Windows VM Pending)* |
| FR-15 | Standard Web Proxy | Proxy medium-risk internal web portals via `STANDARD_PROXY` enforcing path-scoped HttpOnly cookies, SSRF/DNS-rebinding IP pinning, external redirect blocking, and live JIT checks. | Implemented & Verified |
| FR-16 | Browser Isolation | Launch hardened read-only, capability-dropped Chromium sandboxes (`ISOLATED_BROWSER`) with strict destination egress filtering, clipboard/download controls, and RFB/noVNC streaming. | Implemented & Verified |
| FR-17 | Session Monitoring | Display active privileged sessions in real time, enforce per-user concurrency limits (`MAX_CONCURRENT_SESSIONS=2`), and terminate upstream connections upon revocation. | Implemented & Verified |
| FR-18 | Session Recording | Record SSH sessions in asciicast + masked command transcripts and isolated web sessions as `-movflags +faststart` MP4 video, generating SHA-256 integrity digests upon finalization. | Implemented & Verified |
| FR-19 | Command Analysis | Analyze finalized SSH command transcripts against MITRE ATT&CK Linux sub-techniques and persist findings to `asset_activities` and `audit_logs`. | Implemented & Verified *(Post-session)* |
| FR-20 | Audit & SIEM | Emit secret-redacted structured JSON audit events to PostgreSQL and Wazuh 4.9.2 SIEM, ingesting Keycloak authentication events and Linux endpoint agent logs. | Implemented & Verified |
| FR-21 | Observability | Expose real-time PAM counters, API latency histograms, and 16 subsystem health probes via `/metrics` for Prometheus scraping and Grafana dashboard visualization. | Implemented & Verified |

## 3.4 Non-Functional Requirements

To ensure practical viability for SMBs, SecurePAM was evaluated against twelve non-functional requirements:

- **Security:** Defense-in-depth across transport (TLS), authentication (PKCE + Dual MFA), authorization (internal RBAC + SoD), secret isolation (split-token OpenBao), SSRF/MITM prevention, and container hardening (`cap_drop: ALL`, read-only rootfs on isolation sandbox).
- **Availability & Reliability:** Automated Docker health checks on all 21 runtime containers, deterministic dependency ordering (`start-demo.ps1`), and persistent named volumes surviving host or stack restarts without state loss.
- **Maintainability & Modularity:** Strict separation of concerns across decoupled containers and standalone packages (e.g., `securepam-member5-policy-engine v2.0.0`, custom Keycloak SPI JARs).
- **Usability:** Browser-native access (`xterm.js`, `noVNC`, `Guacamole-JS`) requiring zero client-side SSH/RDP software installation on operator laptops.
- **Performance:** Sub-100 ms median API response times for interactive control-plane queries, sub-millisecond deterministic risk and command evaluation, and sub-second live WebSocket session revocation.
- **Auditability:** Cryptographic SHA-256 hashes for recordings, immutable Keycloak/OpenBao/PostgreSQL/Wazuh audit trails, and explainable factor-level risk rationales.
- **Cost-Effectiveness & Deployment Feasibility:** Zero recurring software licensing fees and full-stack execution within under 4 GiB active RAM on commodity workstation or entry-level server hardware.
- **Interoperability:** Strict adherence to open protocols (OIDC, OAuth 2.0, RFC 6238 TOTP, RFC 4251 SSH, RFB 003.008, Prometheus OpenMetrics, JSON SIEM schemas).

## 3.5 Hardware Requirements: Tested vs. Recommended Specifications

A key objective of this research is proving SMB deployment feasibility on modest hardware without concealing resource constraints. **Table 3.2** clearly distinguishes the actual tested commodity laptop environment from recommended production SMB server specifications.

**Table 3.2: Actual Tested Environment vs. Recommended SMB Production Hardware Specifications**

| Resource Component | Actual Tested Lab Specification (Verified) | Minimum Recommended SMB Production Host |
| :--- | :--- | :--- |
| **Host Operating System** | Windows 11 Home (Build 26300, x64) + WSL2 Ubuntu | Ubuntu Server 22.04 / 24.04 LTS (Native Linux Docker Host) |
| **Processor (CPU)** | Intel Core i5-1340P (12 Cores / 16 Threads); 4 vCPUs allocated to WSL2 | 8 vCPUs (x86_64 modern multi-core server CPU) |
| **System Memory (RAM)** | 15.63 GiB Host RAM; `.wslconfig` capped at **6 GiB RAM + 4 GiB Swap** (Measured active usage: **2,805.24 MiB** across 23 containers) | 16 GiB RAM (32 GiB recommended for concurrent browser isolation sessions & multi-month Wazuh retention) |
| **Storage** | NVMe SSD (persistent Docker virtual disk volumes) | 250–500 GiB NVMe/SSD (sized for MP4 recordings & OpenSearch SIEM indices) |
| **Virtualization / Runtime** | Docker Desktop 4.101.0 (Engine 29.10.1, Compose v5.8.1) via WSL2 | Native Docker Engine + Docker Compose v2 (or Kubernetes for HA) |
| **Laboratory Target Infra** | Containerized Ubuntu `linux-prod`/`linux-dev`, 2 internal web portals; Windows RDP VM pending Windows Pro/Server host | Isolated management VLAN with production Linux/Windows servers & internal web portals |

## 3.6 Software Requirements and Technology Stack Inventory

**Table 3.3** catalogs the exact software versions, licensing models, integration roles, and engineering selection rationales verified across the deployed SecurePAM stack.

**Table 3.3: Complete Verified SecurePAM Software and Technology Stack Inventory**

| Technology | Verified Version | Category | Role in SecurePAM | Selection Rationale & Alternatives Considered | License |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FastAPI / Uvicorn** | `0.143.x` / Python `3.11` (container), `3.10.11` (host) | Backend API & WS | Async control plane, OIDC/RBAC middleware, Risk/Policy orchestration, SSH/Web/RDP WS gateways | Native `asyncio` concurrency for simultaneous SSH/VNC WebSockets + automatic OpenAPI typing (vs. Django/Flask). | MIT |
| **SQLAlchemy + Alembic** | `2.0.x` (asyncpg) | ORM & Migrations | 21 relational tables, schema version control (head `e5f6a7b8c9d0`) | Mature async PostgreSQL driver and repeatable schema migration history. | MIT |
| **React + TypeScript + Vite** | `18.3.1` / `5.6.2` / `5.4.21` | Frontend SPA | 16-route PAM web portal, TanStack Query state, `xterm.js`, `noVNC`, `Guacamole-JS` | Strict compile-time typing and rich ecosystem for browser terminal/VNC rendering (vs. Angular/Vue). | MIT |
| **NGINX** | `1.27-alpine` | Reverse Proxy | Ingress TLS termination, loopback canonicalization, WS upgrade proxy, security headers | Low footprint (`7.55 MiB`), robust WebSocket proxying, dynamic Docker DNS resolution. | BSD-2-Clause |
| **Keycloak** | `24.0` (`--optimized`) | Identity Provider | `securepam` realm, OIDC PKCE S256, RS256 JWKS, TOTP MFA, custom Java 17 Email OTP & Audit SPIs | Full-featured CNCF IdP supporting extensible Java SPIs without commercial SaaS lock-in (vs. Auth0/Okta). | Apache 2.0 |
| **PostgreSQL** | `16` (2 instances) | Relational DB | Primary PAM state (`postgres_data`) and isolated Keycloak identity DB (`keycloak_postgres_data`) | ACID durability, JSONB risk metadata, strict FK referential integrity (`44.8 MiB` + `37.4 MiB`). | PostgreSQL |
| **Redis** | `7` (`requirepass`) | In-Memory Store | Atomic single-use WS tickets (`GETDEL`) and distributed API rate limiting | Sub-millisecond atomic ticket consumption preventing URL/replay leakage (`8.69 MiB`). | BSD/SSPL-compat image |
| **OpenBao** | `2.7.1` (Raft) | Secrets Vault | TLS-encrypted KV v2 target credential store, Shamir 2-of-3, split RO/WO policies, HMAC audit log | Truly open-source Linux Foundation fork of HashiCorp Vault preserving MPL-2.0 freedom. | MPL-2.0 |
| **AsyncSSH** | `2.24.1` | SSH Protocol | Async upstream SSH client with strict `known_hosts` pinning and PTY multiplexing | Native `asyncio` integration with FastAPI WebSockets (vs. blocking Paramiko threads). | EPL-2.0 |
| **Chromium + Xvfb + x11vnc + FFmpeg** | Containerized (`browser-isolation`) | Browser Isolation | Ephemeral read-only isolated browser sandbox, egress filter proxy, faststart MP4 video recorder | Full DOM isolation and forensic video capture without proprietary RBI appliances. | BSD / GPL / LGPL |
| **Apache Guacamole + `guacd`** | `1.5.5` | RDP Gateway | Clientless HTML5 RDP protocol translation and graphical session recording | Industry-standard open-source clientless RDP daemon (`10.99 MiB` `guacd`). | Apache 2.0 |
| **Wazuh Stack** | `4.9.2` (Manager, Indexer, Dashboard) | SIEM / XDR | JSON audit ingestion, 31 custom PAM/ATT&CK rules (`100100–100130`), Linux endpoint agents | Complete open-source SIEM/XDR with native MITRE ATT&CK tagging and OpenSearch backend. | GPLv2 / Apache 2.0 |
| **Prometheus & Grafana** | `v2.51.0` / `10.4.0` | Observability | 15s `/metrics` scraping, 7 alert rules, 8 pre-provisioned PAM operational dashboards | Lightweight cloud-native telemetry (`64.1 MiB` + `55.3 MiB`) with declarative provisioning. | Apache 2.0 / AGPLv3 |

## 3.7 System Actors and Use Case Analysis

SecurePAM enforces strict role segregation across five personalized human roles and four automated system actors, summarized in **Table 3.4**. To safeguard personal privacy in this dissertation, personal Gmail addresses used in the live testbed are represented by sanitized institutional placeholder aliases (`*.example`).

**Table 3.4: System Actors, Personalized Roles, Permission Counts, and Authorized Use Cases**

| Actor / Role | Personalized Username | Display Name | Sanitized Email Alias | Internal Permissions | Primary Authorized Use Cases |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ADMIN** | `tisha.admin` | Tisha Admin | `tisha.admin@organization.example` | 39 permissions | User/role governance (non-self), asset/app/vault registration, policy & risk threshold configuration, emergency session revocation, full audit & settings oversight. |
| **OPERATOR** | `tisha.operator` | Tisha Operator | `tisha.operator@organization.example` | 7 permissions | View assigned inventory, submit JIT access requests, cancel pending requests, launch authorized SSH/Web/Isolated sessions, view own sessions/grants. |
| **APPROVER** | `tisha.approver` | SecurePAM Approver | `tisha.approver@organization.example` | 9 permissions | Review pending access requests with computed risk factors, approve or reject requests (self-approval blocked), revoke active grants if operational risk changes. |
| **AUDITOR** | `tisha.auditor` | SecurePAM Auditor | `tisha.auditor@organization.example` | 12 permissions | Read-only forensic oversight: inspect audit logs, replay SSH asciicast/transcripts and isolated web MP4 recordings, review MITRE ATT&CK `asset_activities`, inspect risk findings. |
| **VIEWER** | `tisha.viewer` | SecurePAM Viewer | `tisha.viewer@organization.example` | 2 permissions | Strictly read-only dashboard and basic inventory visibility; denied all request creation, approvals, vault operations, recordings, and administration (`HTTP 403`). |
| **Keycloak IdP** | System Service | Keycloak 24.0 | — | OIDC Provider | Authenticate credentials, enforce brute-force lockout, execute TOTP or Email OTP MFA, issue RS256 tokens, emit auth audit events. |
| **OpenBao Vault** | System Service | OpenBao 2.7.1 | — | Scoped RO / WO | Store encrypted target credentials, verify TLS & policy path constraints, return credentials strictly to backend gateways, log every access. |
| **Target Assets** | Lab Targets | Linux SSH / Web Portals | — | Isolated Networks | Authenticate brokered connections, host operational workloads, emit endpoint Wazuh agent logs (`linux-prod`, `linux-dev`). |
| **SIEM & Metrics** | System Service | Wazuh / Prometheus / Grafana | — | Telemetry Plane | Ingest SIEM JSON and endpoint logs, evaluate 31 custom rules, scrape `/metrics`, persist historical alerts and operational graphs. |

## 3.8 Feasibility Analysis

A five-axis feasibility study validated SecurePAM's viability for small and medium-sized organizations:

1. **Technical Feasibility:** Proven directly through live deployment of all 23 containers on a single Windows 11/WSL2 workstation consuming `2,805.24 MiB` total RAM (`46.2%` of the 6 GiB WSL2 limit) while sustaining `< 60 ms` mean API latencies.
2. **Operational Feasibility:** Turnkey lifecycle scripts (`setup-demo.ps1`, `start-demo.ps1`, `stop-demo.ps1`, `check-demo.ps1`), pre-provisioned Grafana dashboards, and browser-native terminals eliminate specialized client tooling and allow a single junior DevSecOps engineer to operate the platform.
3. **Economic Feasibility:** All 13 core infrastructure technologies carry zero per-user or per-asset software licensing fees, reducing capital barrier to a modest commodity Linux server (detailed further in Chapter 8's INR/USD TCO model).
4. **Security Feasibility:** Verified defense-in-depth controls—OIDC PKCE, Dual MFA, database-backed RBAC, split-token OpenBao TLS, pinned SSH host keys, SSRF IP pinning, read-only browser isolation, and Wazuh SIEM correlation—meet core NIST SP 800-53 and ISO/IEC 27001 PAM expectations without relying on insecure `DEV_MODE` shortcuts.
5. **Deployment Feasibility:** Modular Docker Compose overlays (`docker-compose.yml`, `docker-compose.keycloak.yml`, `docker-compose.openbao.yml`, `docker-compose.wazuh.yml`, `docker-compose.ssh-lab.yml`, `docker-compose.observability.yml`) permit SMBs to deploy incrementally—starting with core PAM + Vault and adding Wazuh SIEM or browser isolation as hardware permits.

## 3.9 Research Ethics and Responsible Experimentation

All cybersecurity experiments conducted during this dissertation adhered strictly to ethical research principles:

- **Authorized Isolated Targets Only:** Every SSH command test, Atomic Red Team detection evaluation, negative authentication test, egress block verification, and SSRF validation targeted exclusively locally provisioned laboratory containers or offline synthetic benchmark corpora. No unauthorized host, external system, or production organizational asset was ever probed.
- **Credential and Privacy Protection:** Live credentials, Base32 TOTP seeds, Gmail App Passwords, internal CA private keys, and JWT tokens are stored exclusively in git-ignored local runtime volumes or restricted local files and are never printed in terminal outputs, logs, screenshots, or thesis appendices. Personal Gmail addresses are sanitized throughout this published document.
- **Honest Disclosure:** Known limitations, blocked live Windows RDP verification, pre-existing test drift, and post-session analysis boundaries are reported transparently without omission or fabrication.
