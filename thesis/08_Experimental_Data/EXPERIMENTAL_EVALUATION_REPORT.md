# SecurePAM — Experimental Evaluation Report (Deliverable 5)

**Source Telemetry**: `D:\SecurePAM_Thesis\08_Experimental_Data\live_performance_and_resources.json`  
**Captured Timestamp**: `2026-12-17T16:49:08Z`  
**Testbed**: Windows 11 Home (Build 26300), Intel Core i5-1340P, 15.63 GiB Host RAM, WSL2 `.wslconfig` (`6 GiB RAM`, `4 vCPUs`, `4 GiB Swap`), Docker Desktop `4.101.0` / Engine `29.10.1`, SecurePAM Production Profile (`ENVIRONMENT=production`, `DEV_MODE=false`).

## 1. Executive Summary of Verified Empirical Findings
- **Automated Test Suites (Unmodified)**: **1,062 / 1,084 passed** (`101/101` Policy Engine, `85/85` Frontend `vitest` + `tsc`/`eslint`/`vite build`, `876/898` Backend `pytest` with `2` pre-existing assertion-drift failures, `17` opt-in cloud/live-vault skips, and `3` hardcoded-DSN migration test setup errors).
- **MITRE ATT&CK SSH Command Detection (Atomic Red Team, $n = 95$)**: Upgraded 11-rule post-session analyzer achieved **Precision = 100.00%**, **Recall = 84.62%** (`55/65`), **F1 = 0.9167**, **FPR = 0.00%** (`0/30`), **Mean Latency = 183.75 µs**, compared to legacy Rule `100106` (`Recall = 9.23%`, `F1 = 0.1690`).
- **Risk Engine Calibration (Loghub OpenSSH, $2,082$ events; $n = 625$ holdout)**: Calibrated 10-factor deterministic weights eliminated all `47` missed `CRITICAL` brute-force events, raising `CRITICAL`-tier performance from `Recall = 92.01% / F1 = 0.9584` to **Precision = 100.00%**, **Recall = 100.00%** (`588/588`), **F1 = 1.0000**, **FPR = 0.00%** (`0/37`), **Mean Latency = 11.86 µs**.
- **Live Runtime Performance & Resource Footprint**:
  - Full OIDC PKCE + TOTP authentication handshake: **`2,678.04 ms`**.
  - 10-endpoint authenticated REST API latency (10 trials each): Mean **`5.17 ms` to `59.25 ms`**, Median **`5.02 ms` to `52.58 ms`**.
  - Total resident memory across all **23 running containers**: **`2,805.24 MiB` (`2.74 GiB`)** — core PAM control plane (`backend`, `openbao`, `postgres`, `redis`, `nginx`, `frontend`) requires only **`302.3 MiB`**.
- **Live SIEM & Observability**: **`540` total alerts** indexed in Wazuh OpenSearch (`wazuh.manager`: 514, `linux-prod`: 14, `linux-dev`: 12) spanning **13 active custom SecurePAM rules (`100100–100119`)**; Prometheus `2/2` targets `UP` (`securepam-backend` scrape `17.2 ms`); Grafana `8/8` dashboards operational.
- **Cold-Restart Persistence**: Full `stop-demo.ps1` $\rightarrow$ `start-demo.ps1` passed **`20/20` healthy** and **`10/10` deep checks** with exact preservation of PostgreSQL, OpenBao, Keycloak, Wazuh, Prometheus, and Grafana state.

## 2. Generated Quantitative Charts (`D:\SecurePAM_Thesis\09_Results_and_Charts\`)
1. `Chart_7_1_Automated_Test_Results.png` / `.svg`
2. `Chart_7_2_MITRE_ATTCK_Detection_Comparison.png` / `.svg`
3. `Chart_7_3_Confusion_Matrices.png` / `.svg`
4. `Chart_7_4_Loghub_Risk_Distribution.png` / `.svg`
5. `Chart_7_5_Wazuh_Custom_Rules_Alerts.png` / `.svg`
6. `Chart_7_6_API_Latency_and_Container_Memory.png` / `.svg`

## 3. Open Verification Boundaries (Honest Disclosure)
- Live interactive Windows RDP session testing remains **BLOCKED** pending a licensed Windows Pro/Server VM (testbed host runs Windows 11 Home).
- Interactive mobile phone TOTP code entry and all-5-inbox Gmail OTP logins remain marked **PENDING USER CONFIRMATION** (all 5 seeds enrolled on user phone; SMTP `HTTP 204` and 2-mailbox OTP dispatches verified).
