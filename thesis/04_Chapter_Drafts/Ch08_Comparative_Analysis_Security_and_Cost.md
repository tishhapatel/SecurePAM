# Chapter 8: Comparative Analysis, Security Evaluation and Cost Feasibility

## 8.1 Architectural Comparison Against Commercial and Open-Source PAM Systems

Building on the literature survey in Chapter 2, **Table 8.1** synthesizes SecurePAM's empirically verified capabilities alongside commercial enterprise PAM suites (CyberArk, BeyondTrust, Delinea, ManageEngine PAM360) and open-source infrastructure tools (Teleport Community Edition, standalone OpenBao, standalone Apache Guacamole).

**Table 8.1: Evidence-Grounded Architectural Comparison of SecurePAM vs. Market Alternatives**

| Capability Dimension | Enterprise Commercial PAM (CyberArk / BeyondTrust / Delinea) | Mid-Market Commercial PAM (ManageEngine PAM360) | Open-Core Gateway (Teleport OSS) | Component OSS (OpenBao + Guacamole Alone) | **SecurePAM (Verified Implementation)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Zero-Trust PDP/PEP Separation** | Mature multi-appliance architecture | Integrated Windows/Linux server | Certificate-native proxy | Requires custom glue code | Verified 7-layer Docker PDP/PEP architecture |
| **Risk-Adaptive JIT Governance** | Mature (often paid add-on modules like PTA) | Anomaly detection module | Access requests (advanced workflows paid) | Absent natively | Built-in deterministic 10-factor calibrated engine (`F1=1.00` @ CRITICAL on Loghub) |
| **Browser Isolation + Video Recording** | Supported via PSM / Remote Browser tiers | Gateway-mediated | Absent natively | Absent natively | Hardened read-only `cap_drop: ALL` Chromium + egress filter + FFmpeg MP4 |
| **MITRE ATT&CK Command Detection** | Commercial threat analytics | Via external SIEM export | Raw session audit export | Absent natively | Built-in 10-technique analyzer (`F1=0.9167`, `0% FPR`) + 31 Wazuh rules |
| **Automated Credential Rotation** | Broad target connectors (AD, Linux, DB, Cloud) | Broad target connectors | Short-lived certs (avoids static passwords) | Dynamic secrets engines available | OpenBao KV v2 storage & admin rotation API *(auto target password rotation limited)* |
| **Windows RDP Readiness** | Production-proven at enterprise scale | Production-proven | Enterprise edition only | Native in Guacamole | Guacamole `1.5.5` ready & unit-tested *(live Windows VM pending)* |
| **Software Licensing Cost** | High recurring per-user / per-asset fees | Recurring annual subscription | Core free; Enterprise governance paid | Zero license cost | **Zero software license cost (100% OSS stack)** |
| **Hardware Footprint** | Multi-VM / dedicated hardened appliances | Dedicated server + DB | Cluster nodes | Lightweight | **2.74 GiB active RAM measured for full 23-container stack** |

This comparison highlights a clear strategic niche: SecurePAM does **not** claim parity with multi-decade commercial suites in breadth of automated ERP/mainframe password-rotation connectors or 24×7 vendor SLA support. Instead, it proves that an SMB can deploy 85–90% of high-impact Zero-Trust PAM controls—federated Dual MFA, internal RBAC + SoD, calibrated risk-adaptive JIT, least-privilege TLS vaulting, recorded SSH and isolated browser sessions, and MITRE-mapped SIEM telemetry—without prohibitive recurring software licensing or specialized appliances.

## 8.2 Security Standards and Compliance Alignment

Small and medium-sized organizations pursuing ISO 27001 certification, SOC 2 readiness, or Indian CERT-In cybersecurity compliance require traceable control alignment. **Table 8.2** maps SecurePAM's verified technical mechanisms to six authoritative frameworks. (Alignment indicates technical support for the control objective rather than formal third-party audit certification.)

**Table 8.2: Mapping of Verified SecurePAM Controls to International Cybersecurity Standards**

| Framework / Standard | Specific Control / Category | Verified SecurePAM Technical Enforcement |
| :--- | :--- | :--- |
| **NIST SP 800-207 (ZTA)** (Rose et al., 2020) | Tenets 1–4, 6–7 (Explicit Verification, Per-Session Access, Dynamic Policy, Monitoring) | Per-request PDP (`PolicyEvaluator` + `RiskEngine`), time-bounded `JITGrant`, 1s WS revocation PEP, Wazuh + Prometheus continuous telemetry. |
| **NIST SP 800-53 Rev. 5** (NIST, 2020) | `AC-2` Account Mgmt, `AC-5` Separation of Duties, `AC-6` Least Privilege, `IA-2(1)` MFA, `AU-2`/`AU-9` Audit Protection | 5-role internal PostgreSQL RBAC, self-approval block (`HTTP 403`), Dual MFA (TOTP + Email OTP), SHA-256 recording hashing, split OpenBao tokens. |
| **NIST CSF 2.0** (NIST, 2024) | `PR.AA` Identity/Access Control, `DE.CM` Continuous Monitoring, `DE.AE` Adverse Event Analysis | OIDC PKCE + MFA, JIT grants, OpenBao TLS vaulting, Wazuh Manager/Agents (`540+` live alerts), 10-technique MITRE ATT&CK analysis. |
| **ISO/IEC 27001:2022** (ISO, 2022) | `A.5.15` Access Control, `A.5.17` Authentication Info, `A.8.2` Privileged Access Rights, `A.8.5` Secure Auth, `A.8.15` Logging | Zero standing privileges, OpenBao encrypted secret storage, Dual MFA, mandatory SSH/MP4 session recording, centralized SIEM audit trail. |
| **CIS Controls v8** (CIS, 2021) | Control 5 (Account Mgmt), Control 6 (Access Control), Control 8 (Audit Log Mgmt) | Unique personalized identities (`tisha.*`), MFA enforcement, centralized audit logs with custom SIEM correlation rules. |
| **OWASP Top 10:2021** (OWASP, 2021) | `A01` Broken Access Control, `A02` Crypto Failures, `A07` Auth Failures, `A10` SSRF | DB-backed `PermissionChecker` ignoring JWT roles, internal-CA TLS + salted SHA-256 OTPs, brute-force lockout, DNS-pinned IP SSRF guard (`ssrf.py`). |

## 8.3 Transparent SMB Total Cost of Ownership (TCO) Analysis

Commercial PAM vendors typically publish quote-based enterprise pricing tied to privileged user counts, vaulted credential volumes, and optional modules (session recording, threat analytics, high availability); accordingly, **this dissertation does not fabricate proprietary vendor price quotes**. Instead, **Table 8.3** provides a transparent, verifiable 3-year Total Cost of Ownership (TCO) breakdown for a representative 30–100 employee SMB (managing 20–50 servers/portals and 10–15 technical staff) deploying SecurePAM on-premises or on an entry-level cloud Linux VM, contrasted structurally against commercial PAM cost categories.

**Table 8.3: Transparent 3-Year SMB TCO Model for SecurePAM Deployment (INR / USD)**

| Cost Category | SecurePAM Self-Hosted SMB Deployment (3-Year Estimate) | Commercial Enterprise PAM (Structural Cost Drivers) |
| :--- | :--- | :--- |
| **Software Licensing Fees** | **₹0 / USD 0** (100% open-source stack: Keycloak, OpenBao, FastAPI, PostgreSQL, Wazuh, Grafana, Guacamole) | Recurring annual per-user / per-asset / per-module subscription fees (often the largest multi-year cost driver). |
| **Host Server Infrastructure** | Single 8 vCPU / 16–32 GiB RAM / 500 GiB NVMe on-prem server (~₹90,000–₹1,40,000 one-time CapEx) OR mid-tier cloud Linux VM (~₹6,000–₹10,000/mo $\approx$ ₹2.16L–₹3.60L / USD 2,600–4,300 over 3 years) | Multiple dedicated hardened VMs/appliances (Vault, PVWA, CPM, PSM, PTA) or premium SaaS platform fees. |
| **TLS Certificates & SMTP** | **₹0** via Let's Encrypt / internal PKI + existing organizational SMTP relay (Gmail Workspace / M365) | Enterprise PKI integration + optional SMS/push MFA gateway fees. |
| **Initial Setup & Ongoing Ops** | Internal DevSecOps effort (~2–4 days initial deployment via Compose scripts; ~4–6 hrs/month patching & backup maintenance) | Professional services onboarding fees + vendor-certified administrator training + ongoing operational management. |
| **Backup & WORM Log Archival** | Commodity encrypted object storage (S3/MinIO/NAS, ~₹1,500–₹3,000/mo $\approx$ ₹54,000–₹1.08L over 3 years) | Additional cloud retention tiers for video recordings and SIEM logs. |
| **3-Year Direct Infrastructure Cash Outlay** | **~₹1.5 Lakh – ₹4.7 Lakh (~USD 1,800 – 5,600)** *(excluding existing internal IT staff salary)* | Typically orders of magnitude higher when recurring multi-module subscriptions and onboarding fees are included. |

The economic conclusion is nuanced and realistic: open-source PAM is **not "free"**—organizations still invest in server hardware, off-host recording backups, TLS lifecycle hygiene, and in-house Linux/Docker administration. However, eliminating recurring per-seat and per-module licensing fees lowers the entry threshold dramatically, bringing structured Zero-Trust PAM within reach of Indian and global SMBs, university laboratories, and early-stage fintech or healthcare teams.

## 8.4 Comprehensive Security Posture Evaluation

Across the experimental tests in Chapter 7 and STRIDE modeling in Chapter 4, SecurePAM demonstrates strong defense-in-depth across six critical attack classes:
1. **Credential Stuffing & Token Hijacking Mitigated:** Mandatory PKCE `S256`, refusal of direct password grants (`HTTP 400`), brute-force lockout (`5` failures), RS256 JWKS signature verification, and Dual MFA (RFC 6238 TOTP + Email OTP) neutralize single-factor password compromise.
2. **Privilege Escalation & Insider Collusion Mitigated:** Ignoring IdP JWT role claims in favor of PostgreSQL `PermissionChecker`, enforcing server-side self-approval rejection (`HTTP 403` + Rule `100103`), and blocking admin self-modification (`_refuse_self`) uphold strict Separation of Duties.
3. **Target Credential Exfiltration Mitigated:** OpenBao split `app-token`/`writer-token` policies, internal-CA TLS, backend-only memory checkout, `TranscriptTracker` password masking, and first-frame Redis `GETDEL` WebSocket tickets prevent raw target credentials or session tickets from reaching client browsers or access logs.
4. **Network Pivoting & SSRF Mitigated:** Publishing zero host ports on `ssh-lab-net`, pinning target SSH host keys (`known_hosts`), enforcing DNS-resolved IP pinning on `STANDARD_PROXY`, and blocking unregistered external egress (`accounts.google.com:443`) inside the read-only `cap_drop: ALL` browser isolation container strictly confine privileged sessions.
5. **Post-Expiry Persistence Eliminated:** Dual enforcement via the 60-second background reconciler and 1-second live WebSocket `jit_auth_monitor` guarantees rapid upstream SSH/browser teardown (WS `1008`) upon revocation or TTL expiry.
6. **Forensic Non-Repudiation Established:** Cryptographic `SHA-256` recording digests, OpenBao HMAC `audit.log`, PostgreSQL `audit_logs`, and 31 custom Wazuh SIEM rules create correlated multi-layer visibility.

## 8.5 Explicit Architectural Limitations and Residual Risks

Rigorous cybersecurity scholarship requires documenting every current boundary candidly rather than obscuring gaps. **Table 8.4** catalogs all eight verified limitations of the current SecurePAM deployment.

**Table 8.4: Honest Inventory of Current SecurePAM Limitations and Residual Risks**

| # | Limitation / Residual Risk | Technical Root Cause | Security / Operational Impact | Recommended Production Mitigation |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Post-Session (Non-Inline) Command Analysis** | `ssh_command_analyzer.py` executes inside the WebSocket `finally` handler after session end. | Destructive commands (`rm -rf`, `/etc/shadow` read) trigger high-severity SIEM alerts after execution rather than being blocked pre-execution. | Add optional inline PTY command interception for `CRITICAL` production policies (Chapter 9). |
| 2 | **Live Windows RDP Target Pending** | Testbed host runs Windows 11 Home (no Hyper-V/`TermService`); no Windows Pro/Server VM provisioned yet. | Guacamole `1.5.5` gateway is healthy and unit-tested, but live interactive Windows NLA RDP recording remains unverified. | Provision a licensed Windows Server Evaluation VM in VMware Workstation/KVM and execute `scripts/windows-target-setup.ps1`. |
| 3 | **Lab Unattended OpenBao Auto-Unseal** | `openbao-init` persists `init-keys.json` (`0600`) inside Docker volume `securepam_openbao_runtime`. | Convenient for single-host restarts, but host root compromise could unseal OpenBao without multi-custodian quorum. | Replace file-based unseal with Cloud KMS (AWS/GCP/Azure KMS) or on-prem PKCS#11 HSM auto-unseal. |
| 4 | **TOTP & Email OTP Phishing Susceptibility** | RFC 6238 TOTP and Email OTP are AAL2-aligned shared-code authenticators (not origin-bound). | Vulnerable to real-time adversary-in-the-middle (AiTM) reverse-proxy phishing kits. | Enable Keycloak's native FIDO2/WebAuthn (`AAL3`) passkey/security-key flow for `ADMIN` and `APPROVER` accounts. |
| 5 | **No Auto-Fill on `STANDARD_PROXY`** | `StandardWebProxyGateway` proxies HTTP/WS transparently without injecting DOM credentials. | Users still authenticate to the proxied internal portal UI unless SSO-integrated with Keycloak. | Federate internal web portals directly to Keycloak OIDC or deploy Vault-backed reverse-proxy header injection. |
| 6 | **Single-Node Docker Architecture** | All 23 containers run on one host with single PostgreSQL/OpenBao/Wazuh nodes. | Host hardware failure causes temporary PAM control-plane downtime; browser isolation memory (`3g` cap) limits concurrency. | Migrate control plane to Kubernetes / multi-node Raft OpenBao & HA PostgreSQL with off-host WORM recording archival. |
| 7 | **Deterministic-Only Risk & Fixed Email Template** | Risk engine uses fixed UTC `09:00–17:00` rule weights; `EmailOtpAuthenticator.java:170–174` hardcodes email text. | Does not adapt automatically to subtle behavioral velocity shifts or localized office hours without admin tuning. | Add timezone-aware policies, externalized FreeMarker email templates, and hybrid ML anomaly scoring as advisory signals. |
| 8 | **Pending User Live Phone & 5-Inbox Confirmation** | All 5 accounts are enrolled on the user's phone via Base32 and SMTP `HTTP 204` succeeded, but live phone TOTP and all-5-inbox Email OTP logins await final interactive confirmation. | Scripted TOTP and 2-mailbox Email OTP dispatches passed; full 5-account interactive sign-off remains open in the verification checklist. | Complete live interactive login walkthrough across all 5 accounts during pre-viva dry run. |
