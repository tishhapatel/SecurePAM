# Chapter 7: Testing, Experimental Evaluation and Results

## 7.1 Experimental Evaluation Methodology and Quantitative Metrics

To validate SecurePAM rigorously without relying on qualitative assertions, empirical evaluation was executed across six independent verification planes on the operational Windows 11/WSL2 deployment (`6 GiB RAM`, `4 vCPUs`, Docker Engine `29.10.1`, production mode `ENVIRONMENT=production`, `DEV_MODE=false`):
1. Unmodified automated unit, integration, and security test suites (`1,084` collected test cases across backend, policy engine, and frontend).
2. Reproducible detection benchmarking of the SSH MITRE ATT&CK command analyzer on the Red Canary Atomic Red Team Linux corpus (`95` commands).
3. Reproducible risk-scoring calibration and holdout validation on the Loghub OpenSSH dataset (`2,082` extracted authentication events; `1,457` calibration / `625` holdout test split).
4. Live positive and negative security verification of Keycloak Dual-MFA, PostgreSQL RBAC, OpenBao split-token enforcement, SSH pinning, Standard Web Proxy SSRF guards, and Browser Isolation egress filtering.
5. Live runtime performance and resource profiling (`10` trials across `10` live REST endpoints, full PKCE+TOTP authentication timing, live `docker stats` across `23` containers, and live Wazuh/Prometheus/Grafana telemetry).
6. Controlled cold-restart persistence verification (`stop-demo.ps1` $\rightarrow$ `start-demo.ps1`).

For binary classification benchmarks (MITRE ATT&CK command detection and Loghub risk thresholding), standard information-retrieval and intrusion-detection metrics were computed from True Positives ($TP$), False Positives ($FP$), True Negatives ($TN$), and False Negatives ($FN$):

$$\text{Precision} \; (P) = \frac{TP}{TP + FP} \tag{7.1}$$

$$\text{Recall} \; (R) = \frac{TP}{TP + FN} \tag{7.2}$$

$$F_1 = \frac{2 \cdot P \cdot R}{P + R} = \frac{2 \cdot TP}{2 \cdot TP + FP + FN} \tag{7.3}$$

$$\text{False Positive Rate} \; (\text{FPR}) = \frac{FP}{FP + TN}, \qquad \text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN} \tag{7.4}$$

## 7.2 Automated Test Suite Results (Zero Test Modifications)

All three project test suites were executed unmodified in isolated test environments (preserving the production demonstration database untouched). **Table 7.1** and **Figure 7.1** report the exact observed pass, fail, skip, and error counts.

**Table 7.1: Unmodified Automated Test Suite Verification Results**

| Test Suite | Runner / Tooling | Collected | Passed | Failed | Skipped | Errors | Active Pass Rate | Root-Cause Classification of Non-Passing Cases |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Policy Engine** | `pytest` (`policy-engine/tests/`) | 101 | **101** | 0 | 0 | 0 | **100.00%** | All role, protocol, time-window, duration-clamping, and fail-safe tests passed. |
| **Frontend** | `vitest` (`tsc` + `eslint` 0 warn + `vite build`) | 85 | **85** | 0 | 0 | 0 | **100.00%** | All component, auth, RDP player, and API client tests passed; production bundle built cleanly. |
| **Backend** | `pytest` (`backend/tests/`, 53 files) | 898 | **876** | 2 | 17 | 3 | **99.77%** *(runnable)* | **2 pre-existing test drift failures**; **17 opt-in live OpenBao/AWS skips**; **3 hardcoded local-PG DSN test errors**. |
| **Combined Total** | All 3 Suites | **1,084** | **1,062** | **2** | **17** | **3** | **99.81%** *(excl. skips/env)* | **97.97% raw pass rate** across all 1,084 collected cases with zero test tampering. |

### Transparent Root-Cause Analysis of the Five Non-Skipped Backend Issues
In keeping with strict non-modification and academic transparency rules, the two failures and three setup errors in `backend/tests/` were inspected rather than patched:
1. **`test_openbao_aws_provision.py:245` (Pre-Existing Assertion Drift — Failed):** Expects `secret/data/securepam/ssh-lab/*` in the AWS provisioning HCL template, whereas the production AWS policy restricts paths more narrowly.
2. **`test_web_isolation.py:276` (Pre-Existing Stale Assertion — Failed):** Retains a pre-MP4 assertion expecting `HTTP 403 RECORDING_UNAVAILABLE` when streaming a finalized isolated browser recording, whereas the implemented FFmpeg `-movflags +faststart` MP4 streamer now legitimately succeeds (`HTTP 200`).
3. **`test_migrations.py:22-26` (Test Environment Configuration — 3 Errors):** Hardcodes `localhost:5432` with `securepam_dev_password` instead of reading the configured runtime test DSN (`127.0.0.1:5433` with rotated credentials).

![Figure 7.1: SecurePAM Automated Test Suite Verification Results (1,084 Total Test Cases)](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_1_Automated_Test_Results.png)

## 7.3 MITRE ATT&CK SSH Command Detection Benchmark (Atomic Red Team)

SecurePAM's deterministic post-session SSH command analyzer (`ssh_command_analyzer.py`, 11 ordered PCRE rules across 10 MITRE ATT&CK Linux sub-techniques) was benchmarked against the legacy single-regex Wazuh signature (Rule `100106`) using `65` Linux adversary commands extracted from the Red Canary Atomic Red Team corpus paired with `30` benign day-to-day administrative commands (`ls`, `df -h`, `systemctl status nginx`, `docker ps`, `journalctl -n 50`, etc.; total $n = 95$).

**Table 7.2**, **Figure 7.2**, and **Figure 7.3(a)** present the exact reproduced experimental metrics.

**Table 7.2: Atomic Red Team MITRE ATT&CK Benchmark — Legacy Rule 100106 vs. Upgraded Analyzer ($n = 95$)**

| Detection Engine | TP | FP | TN | FN | Precision ($P$) | Recall ($R$) | F1-Score ($F_1$) | Accuracy | FPR | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Legacy Wazuh Rule `100106`** (Baseline) | 6 | 0 | 30 | 59 | 100.00% | 9.23% | 0.1690 | 37.89% | 0.00% | — |
| **Upgraded SecurePAM MITRE Analyzer** | **55** | **0** | **30** | **10** | **100.00%** | **84.62%** | **0.9167** | **89.47%** | **0.00%** | **183.75 µs** |

### Per-Technique Recall and Honest Analysis of the 10 Missed Commands
The upgraded analyzer achieved **100.0% recall** on seven high-severity sub-techniques: `T1003.008` Credential Dumping `/etc/shadow` (`5/5`), `T1053.003` Cron Persistence (`4/4`), `T1070.004` File Deletion (`4/4`), `T1098.004` SSH `authorized_keys` Persistence (`1/1`), `T1136.001` Local Account Creation (`4/4`), `T1548.001` Setuid/Setgid Escalation (`10/10`), and `T1548.003` Sudoers Tampering (`6/6`), alongside **90.0% recall** on `T1070.003` History Clearing (`9/10`). Mean per-command evaluation latency measured **183.75 µs** (less than `0.2 ms`) with **0 false positives** across all 30 benign administrative commands.

Critically examining the **10 false negatives** reveals principled security trade-offs rather than arbitrary defects:
- **`T1059.004` Unix Shell (`10/17` detected, `58.82%` recall — 7 missed):** Missed tests included benign-looking shell discovery queries (*"What shell is running"*, *"What shells are available"* via `echo $0` / `cat /etc/shells`), generic `/tmp` script creation, obfuscated variable-expanded scripts, and `cpan` shell invocation. Flagging `echo $0` or `cat /etc/shells` globally would trigger unacceptable false-positive alert fatigue during routine SMB administration.
- **`T1543.002` Systemd Service Persistence (`2/4` detected, `50.00%` recall — 2 missed):** Legacy SysV init scripts (`/etc/init.d`) and application-specific Trivy persistence payloads bypassed systemd unit regex patterns.
- **`T1070.003` Clear History (`9/10` detected, `90.00%` recall — 1 missed):** *"Use Space Before Command to Avoid Logging to History"* exploits bash `HISTCONTROL=ignorespace` via a leading whitespace prefix; because `TranscriptTracker` captures PTY input directly on the gateway regardless of bash history settings, the command itself remains preserved in the forensic transcript even though the regex did not flag leading whitespace as malicious.

![Figure 7.2: Atomic Red Team MITRE ATT&CK Benchmark — Overall Comparison and Per-Technique Recall](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_2_MITRE_ATTCK_Detection_Comparison.png)

![Figure 7.3: Empirical Confusion Matrices for Command Analysis and Risk Engine Calibration](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_3_Confusion_Matrices.png)

## 7.4 Deterministic Risk Engine Calibration Benchmark (Loghub OpenSSH)

To validate SecurePAM's deterministic 10-factor risk scoring engine against authentic real-world SSH authentication patterns, `2,082` authentication events (`1,959` brute-force/anomalous malicious events and `123` benign events) were extracted from the Loghub OpenSSH dataset (Zhu et al., 2023) and partitioned chronologically into a `1,457`-event calibration set (`70%`) and a `625`-event holdout test set (`30%`: `588` malicious, `37` benign).

**Table 7.3**, **Figure 7.3(b–c)**, and **Figure 7.4** compare the uncalibrated default weights against the Loghub-calibrated weights deployed in SecurePAM's `.env` (`REPEATED_AUTH_FAILURE: 25 -> 35`, `UNKNOWN_CONTEXT: 15 -> 25`, `UNUSUAL_ACCESS_PATTERN: 15 -> 25`).

**Table 7.3: Loghub OpenSSH Risk Engine Holdout Evaluation ($n = 625$: 588 Malicious, 37 Benign)**

| Configuration & Alert Threshold | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Accuracy | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Default Weights @ `HIGH` ($\ge 55$) | 588 | 34 | 3 | 0 | 94.53% | 100.00% | 0.9719 | 91.89% | 94.56% | 10.51 µs |
| Default Weights @ `CRITICAL` ($\ge 80$) | 541 | 0 | 37 | 47 | 100.00% | 92.01% | 0.9584 | 0.00% | 92.48% | 13.37 µs |
| Calibrated Weights @ `HIGH` ($\ge 55$) | 588 | 34 | 3 | 0 | 94.53% | 100.00% | 0.9719 | 91.89% | 94.56% | 11.54 µs |
| **Calibrated Weights @ `CRITICAL` ($\ge 80$)** | **588** | **0** | **37** | **0** | **100.00%** | **100.00%** | **1.0000** | **0.00%** | **100.00%** | **11.86 µs** |

### Critical Interpretation of the Two Operating Thresholds
Reporting both the `HIGH` ($\ge 55$) and `CRITICAL` ($\ge 80$) operating points illuminates an essential PAM design nuance:
- At the **`HIGH` threshold**, 34 of the 37 benign Loghub events scored `HIGH` (yielding `FPR = 91.89%` if treated as a binary intrusion detector) specifically because accessing a `production` + `critical` asset (`25 + 25 = 50`) from an off-hours or first-time context intentionally routes even *legitimate* administrative requests to human dual-control approval (`APPROVAL_REQUIRED`). In PAM governance, elevating a legitimate production request to approval is desirable operational friction rather than an erroneous lockout.
- At the **`CRITICAL` threshold** ($\ge 80$, representing high-confidence anomalous brute-force activity warranting denial or emergency SOC alerting), uncalibrated default weights missed `47` malicious brute-force events (`FN = 47`, `Recall = 92.01%`, `F1 = 0.9584`). Raising `REPEATED_AUTH_FAILURE`, `UNKNOWN_CONTEXT`, and `UNUSUAL_ACCESS_PATTERN` weights eliminated all `47` false negatives while keeping all `37` benign events below `80`, achieving **`TP = 588`, `FP = 0`, `TN = 37`, `FN = 0` (`F1 = 1.0000`, `0% FPR`)** at a mean evaluation latency of **`11.86 µs`**—over four orders of magnitude faster than typical HTTP network round trips.

![Figure 7.4: Loghub OpenSSH Risk Engine Distribution and Calibrated Factor Weights](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_4_Loghub_Risk_Distribution.png)

## 7.5 Live Authentication, Dual-MFA, and RBAC Security Verification

All five personalized user accounts (`tisha.admin`, `tisha.operator`, `tisha.approver`, `tisha.auditor`, `tisha.viewer`) were tested against live Keycloak `24.0` and FastAPI backend authorization endpoints using both positive and negative security test cases. **Table 7.4** records the exact observed status, strictly distinguishing fully observed verifications (`PASS`) from steps explicitly awaiting interactive confirmation on the candidate's personal mobile phone and all five Gmail inboxes (`PARTIAL / PENDING USER CONFIRMATION`).

**Table 7.4: Personalized Dual-MFA and RBAC Security Verification Matrix**

| Account / Security Control | Password + PKCE S256 | RFC 6238 TOTP Negative & Positive Auth | Gmail SMTP / Email OTP Verification | Internal PostgreSQL RBAC & SoD | Keycloak -> Wazuh Audit Sync |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`tisha.admin` (ADMIN, 39 perms)** | PASS | PASS *(scripted)*; Live Phone Pending | SMTP `HTTP 204`; OTP Dispatched (Masked) & Bad Code Rejected | PASS (`_refuse_self` verified) | PASS (`USER_LOGIN`, `MFA_FAILURE`) |
| **`tisha.operator` (OPERATOR, 7 perms)** | PASS | PASS *(scripted)*; Live Phone Pending | Registered Unique Email; Live Inbox Login Pending | PASS (Admin/Vault/Self-Approve `403`) | PASS |
| **`tisha.approver` (APPROVER, 9 perms)** | PASS | PASS *(scripted)*; Live Phone Pending | Registered Unique Email; Live Inbox Login Pending | PASS (Approves others; Admin `403`) | PASS |
| **`tisha.auditor` (AUDITOR, 12 perms)** | PASS | PASS *(scripted)*; Live Phone Pending | Registered Unique Email; Live Inbox Login Pending | PASS (Audit/Recordings `200`; Mutate `403`) | PASS |
| **`tisha.viewer` (VIEWER, 2 perms)** | PASS | PASS *(scripted)*; Live Phone Pending | OTP Dispatched (Masked) & Invalid Code Rejected; 30s Cooldown | PASS (All privileged routes `403`) | PASS (`invalid_email_otp` $\rightarrow$ `MFA_FAILURE`) |

### Verified Negative Security Controls
Every negative authentication test produced the expected fail-closed security response:
- **Direct Password Grant Refusal:** `POST /protocol/openid-connect/token` (`grant_type=password`) rejected with `HTTP 400`.
- **Incorrect Password & Brute-Force Lockout:** Invalid passwords rejected; 5 consecutive failures triggered Keycloak brute-force lockout (`60 s`).
- **TOTP Cryptographic Hardening:** Wrong 6-digit TOTP, 90-second expired TOTP, cross-account TOTP (using Operator's seed on Admin), and immediate replay of a just-used valid TOTP code (`otpPolicyCodeReusable=false`) were all rejected.
- **Email OTP Isolation & Cooldown:** Submitting an invalid 6-digit email code triggered `SECUREPAM_EMAIL_OTP_FAILURE` (`invalid_email_otp`), synced to `audit_logs` as `MFA_FAILURE`; rapid resend within 30 seconds was blocked by the server-side cooldown; recipient resolution strictly followed `user.getEmail()`.

## 7.6 Protocol Gateways, Vault Isolation, and Live Browser E2E Verification

**Table 7.5** summarizes live verification results across OpenBao, all four privileged gateways, and the React 18 frontend.

**Table 7.5: Protocol Gateway, Credential Vault, and Frontend E2E Verification Results**

| Subsystem Verified | Live Test Procedure Executed | Observed Verification Evidence | Status |
| :--- | :--- | :--- | :---: |
| **OpenBao 2.7.1 TLS Vault** | Tested `app-token` read/write/`sys`, `writer-token` read/write, and audit log growth on checkout. | `app-token` read `200`, write/`sys` `403`; `writer-token` read `403`; `/openbao/logs/audit.log` grew (`123+` entries). | **PASS** |
| **SSH Gateway (`linux-prod` & `linux-dev`)** | Full approval $\rightarrow$ JIT $\rightarrow$ WS first-frame ticket $\rightarrow$ `known_hosts` $\rightarrow$ commands $\rightarrow$ live admin revoke $\rightarrow$ concurrency cap. | Commands returned real host outputs; revoke closed WS (`1008`); concurrency cap enforced `409`; `.cast` (`1,760 B`) & transcript (`1,594` chars) verified. | **PASS** |
| **Standard Web Proxy (`STANDARD_PROXY`)** | Accessed `Internal Administration Portal` unauthenticated, with HttpOnly cookie, and post-revocation. | Unauth `401`; authorized proxy + `/login` redirect `200`; post-revocation `403`; DNS IP-pinning SSRF guard active. | **PASS** |
| **Isolated Browser (`ISOLATED_BROWSER`)** | Launched `Sensitive Finance Portal`, attempted unregistered egress (`accounts.google.com:443`), verified RFB & MP4 playback. | Egress to `accounts.google.com:443` blocked; RFB `003.008` relayed cleanly; finalized `video/mp4` streamed `HTTP 200` with verified `SHA-256`. | **PASS** |
| **Apache Guacamole RDP Gateway** | Verified `guacd:1.5.5` (`:4822`) & `guacamole:1.5.5` (`:8081`) health + unit tests; assessed host OS for live RDP VM. | Containers healthy & backend/frontend RDP unit tests passed; live interactive Windows session **BLOCKED** (Windows 11 Home lacks Hyper-V/`TermService`; no Pro/Server VM provisioned). | **UNIT PASS / LIVE BLOCKED** |
| **Frontend 16-Route Browser E2E** | Navigated all 16 authenticated sidebar routes via headless Chromium and inspected `/settings` live health checks. | **16/16 routes rendered cleanly**, `0` console errors, `0` failed API calls; `/settings` reported **`Overall: Healthy`** across all `16/16` live subsystem probes. | **PASS** |

## 7.7 Live Wazuh SIEM, Prometheus, and Grafana Telemetry Verification

Querying the live Wazuh Indexer (`https://127.0.0.1:19200`) during the evaluation window recorded **`540` total indexed security alerts** across three active telemetry sources: `wazuh.manager` (`514` alerts, `95.2%`), `securepam-linux-prod` endpoint agent (`14` alerts, `2.6%`), and `securepam-linux-dev` endpoint agent (`12` alerts, `2.2%`). As visualized in **Figure 7.5**, **13 distinct custom SecurePAM rules** fired organically during operational testing—including baseline events (`100100`: 104), authentication lifecycles (`100113`: 89), JIT grant grants/revocations (`100118`: 23), RBAC denials (`100102`: 22), access requests (`100116`: 16), approval decisions (`100117`: 15), privileged session transitions (`100119`: 15), authentication failures (`100114`: 9), expired JIT timeouts (`100104`: 7), MFA/OTP failures (`100115`: 7), burst authentication/MFA attacks (`100101`: 5), gateway launch denials (`100108`: 3), and repeated SSRF/destination violations (`100110`: 3).

![Figure 7.5: Live Wazuh 4.9.2 SIEM Telemetry & Custom Rule Verification](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_5_Wazuh_Custom_Rules_Alerts.png)

Simultaneously, Prometheus `v2.51.0` (`http://127.0.0.1:19090/targets`, shown live in **Figure 7.6**) confirmed both `prometheus` (`5.312 ms` scrape) and `securepam-backend` (`17.209 ms` scrape) targets continuously `UP` (`up == 1`), populating all 6 custom PAM metric families and driving 8 pre-provisioned Grafana `10.4.0` dashboards (**Figure 7.7**).

![Figure 7.6: Live Prometheus v2.51.0 Scrape Target Health Verification (http://127.0.0.1:19090/targets)](D:/SecurePAM_Thesis/07_Project_Screenshots/UI_04_Prometheus_Scrape_Targets.png)

![Figure 7.7: Live Grafana 10.4.0 Observability Portal (http://localhost:3003)](D:/SecurePAM_Thesis/07_Project_Screenshots/UI_03_Grafana_Observability_Portal.png)

## 7.8 Live Runtime Latency and 23-Container Resource Profiling

To establish concrete evidence for SMB hardware feasibility (RQ1), 10 sequential authenticated requests were timed across 10 core FastAPI endpoints alongside end-to-end OIDC PKCE + TOTP login timing and a live `docker stats` snapshot across all 23 running containers. **Table 7.6** and **Figure 7.8** present the exact measured results.

**Table 7.6: Live Authenticated API Latency (10 Trials/Endpoint) and Top Container Memory Usage**

| Measured Metric / Endpoint | Min (ms) | Mean (ms) | Median (ms) | P95 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `GET /api/v1/auth/config` | 4.60 | **5.17** | 5.02 | 5.34 | 7.13 |
| `GET /health` | 4.61 | **7.02** | 6.14 | 9.66 | 10.75 |
| `GET /api/v1/auth/me` | 10.84 | **15.21** | 13.52 | 19.14 | 26.00 |
| `GET /api/v1/assets` | 19.80 | **22.90** | 21.28 | 30.13 | 30.98 |
| `GET /api/v1/audit/` | 20.20 | **23.54** | 23.38 | 26.78 | 27.12 |
| `GET /api/v1/applications` | 20.49 | **23.68** | 23.11 | 27.54 | 27.73 |
| `GET /api/v1/dashboard/summary` | 22.17 | **28.06** | 27.62 | 32.03 | 38.06 |
| `GET /api/v1/asset-activity` | 21.41 | **32.96** | 31.15 | 37.18 | 62.56 |
| `GET /api/v1/policies` | 20.03 | **44.83** | 27.94 | 79.07 | 112.83 |
| `GET /api/v1/recordings/` | 35.33 | **59.25** | 52.58 | 99.24 | 103.92 |
| **Full OIDC PKCE + TOTP Auth Handshake** | — | **2,678.04** | — | — | — |

Across all **23 running containers**, total resident memory consumption measured **`2,805.24 MiB` (`2.74 GiB`)**—well inside the `6 GiB` WSL2 allocation. The Wazuh SIEM triplet (`wazuh-indexer`: `778.8 MiB`, `wazuh-manager`: `466.8 MiB`, `wazuh-dashboard`: `181.8 MiB`) accounted for `1,427.4 MiB` (`50.9%` of total footprint), followed by Keycloak (`427.3 MiB`) and Guacamole (`316.0 MiB`). Remarkably, the entire SecurePAM core control plane—FastAPI backend (`128.3 MiB`), OpenBao (`106.7 MiB`), PostgreSQL (`44.8 MiB`), Redis (`8.69 MiB`), NGINX (`7.55 MiB`), and React Frontend (`6.24 MiB`)—consumed just **`302.3 MiB`** combined.

![Figure 7.8: Live Runtime Performance & Container Memory Footprint](D:/SecurePAM_Thesis/09_Results_and_Charts/Chart_7_6_API_Latency_and_Container_Memory.png)

## 7.9 Controlled Cold-Restart Persistence Verification

Operational resilience was verified by executing a complete non-destructive shutdown (`scripts/stop-demo.ps1`) followed by a full cold start (`scripts/start-demo.ps1`) without deleting any Docker volumes. **Table 7.7** confirms zero data loss across every stateful subsystem.

**Table 7.7: Controlled Restart and State Persistence Verification Results**

| Stateful Subsystem | Pre-Restart Baseline | Post-Restart Observed State | Result |
| :--- | :--- | :--- | :---: |
| **Container Health (`check-demo.ps1`)** | 20/20 containers healthy; 10/10 deep checks | 20/20 containers healthy; 10/10 deep checks passed | **PASS** |
| **PostgreSQL (`postgres_data`)** | 21 tables, personalized users, roles, policies, assets, apps, requests, recordings, audit logs | Exact row-for-row state intact; zero migrations re-run | **PASS** |
| **OpenBao (`openbao_data`)** | Initialized, unsealed, KV v2 target credentials, HMAC `audit.log` | Auto-unsealed via `openbao-init`; all secrets readable via TLS `app-token` | **PASS** |
| **Keycloak (`keycloak_postgres_data`)** | `securepam` realm, 5 personalized accounts, TOTP seeds, Gmail SMTP, Dual-MFA flow | All identities, MFA bindings, and SMTP settings intact | **PASS** |
| **Wazuh SIEM (`wazuh_indexer_data`)** | Indexed alerts, 31 custom rules, active agents (`linux-prod`, `linux-dev`) | Historical alerts preserved; both Linux agents reconnected automatically | **PASS** |
| **Grafana & Prometheus** | 8 dashboards, rotated admin password, Prometheus TSDB metrics | Dashboards, datasource, and historical time-series intact | **PASS** |
