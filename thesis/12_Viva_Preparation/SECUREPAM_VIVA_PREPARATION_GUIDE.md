# SecurePAM — M.Tech Cybersecurity Viva & Defense Preparation Guide (Deliverable 9)

## 1. Recommended 15-Minute Defense Presentation Structure
1. **Slide 1–2 (1.5 min) — Problem & Motivation**: Cite Verizon 2024 DBIR (`31%` 10-year stolen-credential breach share, `24%` initial vector, `68%` human element) and IBM 2024 (`$4.88M` avg cost, `292 days` credential breach lifecycle). Highlight the SMB PAM adoption gap: commercial suites are cost-prohibitive, while individual open-source tools (OpenBao, Guacamole, Keycloak) do not form a cohesive PAM platform.
2. **Slide 3–4 (2.5 min) — Zero-Trust Seven-Layer Architecture**: Present `SecurePAM_Complete_System_Architecture.png`. Map NIST SP 800-207 PDP (`FastAPI` + `PolicyEvaluator` + `RiskEngine`) vs. PEP (`AsyncSSH`, `STANDARD_PROXY`, `ISOLATED_BROWSER`, `Guacamole`) and show the 3-network Docker segmentation (`securepam-net`, `ssh-lab-net` with zero host ports, `wazuh-agent-net`).
3. **Slide 5–6 (2.5 min) — Identity, Dual-MFA & Internal RBAC**: Explain OIDC PKCE `S256`, why direct password grants are disabled (`HTTP 400`), why PostgreSQL RBAC deliberately ignores JWT role claims, and how `SecurePAM Browser MFA` supports both Microsoft Authenticator (RFC 6238 TOTP) and custom Java 17 Email OTP over Gmail STARTTLS.
4. **Slide 7–8 (2.5 min) — Deterministic Risk Engine, Dual-Control JIT & OpenBao**: Show the 10-factor calibrated equation ($S_{\text{risk}} = \sum w_i I_i$), worked examples (Dev auto-approve vs. Prod dual-control approval with self-approval `403`), 1-second live WebSocket revocation (`WS 1008`), and OpenBao split `app-token` (RO) / `writer-token` (WO) TLS vaulting.
5. **Slide 9–11 (3.5 min) — Empirical Results & Live Telemetry**:
   - Automated tests: `1,062 / 1,084` passed unmodified (`101/101` policy engine, `85/85` frontend, `876/898` backend).
   - Loghub OpenSSH Risk Benchmark: Calibrated weights eliminated all `47` missed `CRITICAL` brute-force events (`F1 = 1.00`, `0% FPR`, `11.86 µs`).
   - Atomic Red Team MITRE Benchmark: Upgraded 11-rule analyzer raised `F1` from `0.169` (legacy Rule `100106`) to `0.9167` (`84.62%` recall, `0% FPR`, `183.75 µs`).
   - Commodity Hardware Feasibility: All `23` containers run in **`2,805.24 MiB`** RAM (`302.3 MiB` core PAM control plane), API latencies `5.17–59.25 ms`, `540` live Wazuh alerts across `13` custom rules, and verified cold-restart persistence.
6. **Slide 12 (2.5 min) — Honest Limitations, TCO & Future Scope**: Candidly state post-session command analysis, pending Windows Pro/Server RDP VM, lab file-based vault unseal vs. KMS/HSM, and FIDO2/WebAuthn upgrade path. Examiners strongly reward honest engineering maturity!

## 2. Live 5-Minute University Demonstration Sequence
1. Run `.\scripts\check-demo.ps1` to display `20/20` healthy containers and `10/10` deep subsystem checks.
2. Open `http://localhost` $\rightarrow$ sign in as **`tisha.operator`** using Keycloak PKCE + Microsoft Authenticator TOTP (or *"Try another way"* $\rightarrow$ Email OTP).
3. Submit a 10-minute SSH request for **`Ubuntu Production Server`** $\rightarrow$ highlight computed risk factors (`PRODUCTION_ASSET`, `CRITICAL_ASSET`) and `APPROVAL_REQUIRED` status; show self-approval refusal.
4. Switch browser/incognito to **`tisha.approver`** $\rightarrow$ approve the request $\rightarrow$ show active `JITGrant`.
5. Return to **`tisha.operator`** $\rightarrow$ launch browser SSH terminal $\rightarrow$ execute harmless commands (`whoami`, `hostname`, `id`) $\rightarrow$ show `tisha.admin` revoking the grant live (immediate terminal disconnect).
6. Switch to **`tisha.auditor`** $\rightarrow$ replay the asciicast recording & transcript, show `Audit Logs` / `Asset Activity`, then open Grafana (`http://localhost:3003`) and Wazuh Dashboard (`https://127.0.0.1:5601`) to prove live SIEM & metrics telemetry.

## 3. High-Probability Examiner Q&A (Grounded in Verified Implementation Evidence)

**Q1. Why did you use a deterministic rule-based risk engine instead of Machine Learning / Deep Learning?**  
*Answer:* Small and medium-sized organizations face a severe cold-start problem—they rarely possess months of labeled privileged-access telemetry required to train ML classifiers without noisy false positives. A deterministic 10-factor weighted engine (`backend/app/risk/engine.py`) provides 100% explainable audit rationales for every request, evaluates in `11.86 µs`, requires zero GPU/retraining infrastructure, and still achieved `F1 = 1.00` (`0% FPR`) at the `CRITICAL` tier after empirical calibration on 2,082 Loghub OpenSSH events. ML is proposed in Chapter 9 strictly as a secondary advisory signal, never replacing deterministic policy guardrails.

**Q2. On Loghub at the `HIGH` threshold, why is the FPR 91.89% while at `CRITICAL` it is 0%?**  
*Answer:* Because of intentional PAM risk design. Accessing a `production` (`+25`) + `critical` (`+25`) asset from an off-hours or first-time context naturally crosses `55` (`HIGH`) even for legitimate administrators—routing them to human dual-control approval (`APPROVAL_REQUIRED`), which is desirable governance friction rather than a false lockout. In contrast, `CRITICAL` ($\ge 80$) isolates high-confidence anomalous brute-force events (`REPEATED_AUTH_FAILURE` `+35` + `UNKNOWN_CONTEXT` `+25` + `UNUSUAL_ACCESS_PATTERN` `+25`), where calibration eliminated all 47 false negatives while keeping all 37 benign events below `80` (`0% FPR`).

**Q3. Does your MITRE ATT&CK analyzer block malicious SSH commands in real time?**  
*Answer:* No—and we state that candidly. `ssh_command_analyzer.py` executes post-session inside the WebSocket `finally` block (`ssh_sessions.py:1117`). This avoids interfering with interactive PTY escape sequences, tab completion, or backspace edits during live administration, while achieving `183.75 µs` classification latency and `0%` false positives across 30 benign commands. Real-time inline interception for critical destructive patterns is our top-ranked future enhancement.

**Q4. Why did the upgraded MITRE analyzer miss 10 of 65 Atomic Red Team commands?**  
*Answer:* Seven of the 10 missed commands fell under `T1059.004` (benign-looking shell queries like `echo $0` or `cat /etc/shells`, plus obfuscated variable-expanded scripts)—flagging `echo $0` would cause severe alert fatigue for normal admins. Two fell under `T1543.002` (legacy SysV `/etc/init.d` and Trivy payloads), and one under `T1070.003` (leading-space history bypass), though our gateway's `TranscriptTracker` still records leading-space commands regardless of bash `HISTCONTROL`.

**Q5. Why does FastAPI ignore Keycloak JWT role claims and query PostgreSQL instead?**  
*Answer:* Authoritative internal RBAC (`backend/app/core/deps.py`) prevents privilege escalation if an identity-provider realm role or client mapper is misconfigured or compromised. Keycloak proves *who* the user is (immutable UUID `sub` verified via RS256 JWKS), while PostgreSQL `user_roles`/`role_permissions` authoritatively governs *what* that user may do inside SecurePAM.

**Q6. How do you guarantee that raw SSH passwords never leak to the operator's browser or logs?**  
*Answer:* Four layered controls: (1) OpenBao stores secrets behind internal-CA TLS and split `app-token` (read-only) / `writer-token` (write-only) policies with `-no-default-policy`; (2) `OpenBaoSecretProvider` retrieves the secret strictly in backend memory to authenticate `AsyncSSH` and discards it; (3) WebSocket authentication passes a single-use Redis `GETDEL` ticket inside the first JSON frame (never in URL query strings); and (4) `TranscriptTracker` automatically masks password prompts during recording.

**Q7. Isn't storing OpenBao's `init-keys.json` in a Docker volume a security risk?**  
*Answer:* Yes, and we document this explicitly in Section 4.8 and Table 8.4. Storing `init-keys.json` (mode `0600`) in `securepam_openbao_runtime` is strictly a laboratory convenience for unattended single-host restarts. In production, OpenBao must be configured with Cloud KMS or PKCS#11 HSM auto-unseal so no host file holds unseal shares.

**Q8. How does SecurePAM protect against SSH MITM and Web SSRF attacks?**  
*Answer:* For SSH, `AsyncSSHTerminalGateway` enforces strict host-key verification against a `flock`-synchronized `/data/ssh/known_hosts` file, rejecting unknown or altered server fingerprints. For `STANDARD_PROXY`, `ssrf.py` resolves DNS once, blocks private/loopback/link-local unauthorized ranges, pins the validated IP address to defeat DNS rebinding, and blocks external redirects. For `ISOLATED_BROWSER`, Chromium runs in a read-only `cap_drop: ALL` container with an internal egress proxy verified to block non-registered external domains (`accounts.google.com:443`).

**Q9. Why is live Windows RDP marked "Unit-Tested; Live Target Blocked"?**  
*Answer:* Both `guacd:1.5.5` and `guacamole:1.5.5` containers run healthy and all backend/frontend RDP unit tests passed (`RDP_IGNORE_CERT=false`). However, the evaluation laptop runs Windows 11 Home, which lacks Hyper-V and Windows `TermService`, and no separate licensed Windows Pro/Server VM was provisioned. Following strict academic integrity, we never claim live verification for an untested target.

**Q10. How did you verify Microsoft Authenticator vs. Entra ID and Email OTP?**  
*Answer:* Microsoft Authenticator is integrated via standards-based RFC 6238 TOTP (`HmacSHA1`, 6 digits, 30s, `otpPolicyCodeReusable=false`)—requiring zero Microsoft Entra ID or Azure subscription. All five accounts have unique TOTP secrets and unique registered email addresses; Keycloak's `SecurePAM Browser MFA` flow keeps TOTP as primary default and exposes our custom Java 17 `EmailOtpAuthenticator` SPI (salted SHA-256 session-bound OTP, 5m TTL, 30s cooldown, Gmail STARTTLS `HTTP 204`) via *"Try another way"*.

**Q11. Why did 2 backend tests fail and 3 error in your automated test run?**  
*Answer:* We enforced zero test modification. `test_web_isolation.py:276` is a stale pre-MP4 assertion expecting `403 RECORDING_UNAVAILABLE` even though FFmpeg MP4 streaming now legitimately returns `200`; `test_openbao_aws_provision.py:245` reflects an HCL path assertion drift (`ssh-lab`) vs. the tighter AWS policy; and `test_migrations.py:22–26` hardcodes `localhost:5432` and `securepam_dev_password` instead of reading the configured runtime test DSN. Disclosing these transparently proves genuine, unmanipulated testing.

**Q12. How can a 23-container PAM + SIEM stack realistically run on an SMB workstation?**  
*Answer:* Measured live via `docker stats`, all 23 containers consume `2,805.24 MiB` (`2.74 GiB`) total RAM—over half of which (`1,427.4 MiB`) is the Wazuh SIEM triplet, while the entire SecurePAM core control plane (`backend`, `openbao`, `postgres`, `redis`, `nginx`, `frontend`) uses only `302.3 MiB`. On a ₹1 Lakh 16–32 GiB Ubuntu Server, an SMB gains full Zero-Trust PAM with zero recurring software license fees.
