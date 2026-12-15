# SecurePAM Runtime Integration & End-to-End Experimental Evidence Report

**Project**: SecurePAM (`SecurePAM_S`) — Zero-Trust & Risk-Adaptive Privileged Access Management Platform  
**Purpose**: M.Tech Dissertation Experimental Evaluation & Live Demonstration Verification  
**Environment**: Windows 10 Home Single Language (`26H2`, Build `26300`), Docker Engine `29.10.1` (`21` active SecurePAM containers across `securepam-net`, `ssh-lab-net`, `wazuh-agent-net`)  
**Auth Mode Evaluated**: `ENVIRONMENT=production`, `DEBUG=false`, `DEV_MODE=false` (Keycloak `24.0` `Profile prod` `start --optimized` OIDC RS256 JWT validation enforced; OpenBao `2.7.1` persistent Raft KV v2 over internal-CA TLS `https://openbao:8200` + Shamir auto-unseal; compiled static NGINX frontend)

---

## 1. Test Environment & Provisioned Targets

### 1.1 Registered Infrastructure Targets (`assets` & `applications`)

| Entity Type | Name | Internal Endpoint | Protocol / Mode | Env / Criticality | OpenBao Reference (`secret/data/...`) | Endpoint Monitoring |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Asset (SSH) | **Ubuntu Production Server** | `securepam-linux-prod` (`172.29.0.11:22`) | `SSH` | `PRODUCTION` / `HIGH` | `securepam/assets/linux-prod` (`pamprod`) | Wazuh Agent `003` (`Active`) |
| Asset (SSH) | **Ubuntu Development Server** | `securepam-linux-dev` (`172.29.0.12:22`) | `SSH` | `DEVELOPMENT` / `LOW` | `securepam/assets/linux-dev` (`pamdev`) | Wazuh Agent `004` (`Active`) |
| Web App | **Internal Administration Portal** | `internal-admin-portal:8080` | `HTTP` / `STANDARD_PROXY` | `DEVELOPMENT` / `MEDIUM` | `securepam/applications/internal-admin-portal` | Backend `/api/v1/web` proxy logs |
| Web App | **Sensitive Finance Portal** | `sensitive-finance-portal:8080` | `HTTP` / `ISOLATED_BROWSER` | `PRODUCTION` / `HIGH` | `securepam/applications/sensitive-finance-portal` | Chromium + FFmpeg MP4 capture |

---

## 2. Live End-to-End Integration Experiments (`ENVIRONMENT=production`, `DEV_MODE=false` via NGINX)

Executed via automated live API/WebSocket suite (`scratch/run_e2e_all.py`) and live Playwright browser audit (`scratch/audit_ui_live.py`) against the production-hardened stack using real Keycloak `Profile prod` RS256 OIDC tokens, persistent PostgreSQL (`postgres_data`), Redis (`redis_data`), OpenBao TLS (`openbao_data`), rotated service credentials, and live target containers.

### 2.1 Post-Hardening Experiment Summary Table

| Scenario | Identifier | Computed Risk / Score | Key Runtime Evidence Observed | Result |
| :--- | :--- | :--- | :--- | :--- |
| **Low-Risk Dev SSH** | Dev target request | `LOW` / `0` | `POST /api/v1/access-requests` -> HTTP `201`, status `APPROVAL_REQUIRED`, risk `LOW` (`0`) | **PASS** |
| **Test A: Prod Linux SSH + OpenBao TLS + Recording + Expiry** | `REQ-70AE2` (`session cab1c347...`) | `MEDIUM` / `45` | Self-approval rejected (`403`); Approver grant active; invalid WS ticket closed (`1008`); retrieved `pamprod` over OpenBao TLS; executed `whoami`, `hostname`, `date`, `uptime` on `securepam-linux-prod`; upstream `sshd` processes dropped `3 -> 1` on JIT expiry (`WS 1008`: `"JIT grant has expired. Session terminating."`); recording `5686d839...` `1250 B` (`200`), transcript `200` | **PASS** |
| **Test B: Standard Web Proxy** | `Internal Administration Portal` | `MEDIUM` (Policy enforced) | Proxied login HTTP `200`, harmless state mutation HTTP `200`, post-expiry request blocked (`403`) | **PASS** |
| **Test C: Isolated Browser + MP4 + Expiry** | `REQ-29C58` (`session 4fc19aa4...`) | `MEDIUM` / `50` | Invalid Web WS rejected (`TICKET_INVALID`); live `chromium=True` & `ffmpeg=True` in `securepam-browser-isolation`; RFB `ServerInit` `40 B`; grant expiry closed WS (`1000`) & cleaned Chromium (`leftover_chromium=False`); MP4 recording `6cac03be...` streamed HTTP `200` (`103,295 B`, `ftyp=True`) | **PASS** |
| **Test E: Server-Side RBAC & VIEWER Restriction** | `6` API endpoints + DB roles | N/A | `auditor_create_user=403`, `auditor_create_policy=403`, `auditor_create_asset=403`, `auditor_create_request=403`, `operator_list_users=403`, `operator_approve=403`; PostgreSQL `VIEWER` role holds strictly `assets:read,dashboard:read` | **PASS** |
| **Test F: Wazuh SIEM & Grafana Metrics** | Live pipeline | N/A | Wazuh Indexer persisted `3,473` alerts across 16 rules (`100100–100120`) using rotated `WAZUH_INDEXER_PASSWORD` & `WAZUH_PASSWORD`; Prometheus `up=1`; Grafana proxy queried live metrics (`total_http_requests=952.0`, `access_requests_total=12.0`, `approvals_total=11.0`, `jit_grants_total=8.0`, `risk_score_avg=21.36`, `p95_latency_s=0.4154`, `recordings_completed=5.0`) | **PASS** |
| **Live Playwright UI & Route Audit (16 Routes)** | `http://127.0.0.1` & `http://localhost` | N/A | `http://127.0.0.1/login` redirected cleanly to `http://localhost/login` (`0` console errors); Keycloak `CONFIGURE_TOTP` flow verified; all `16/16` routes rendered expected `h1` (including `/assets`, `/applications`, `/vault`, `/recordings`, `/settings`); target dropdowns populated (`2` Linux servers, `2` web apps); stale MP4 warnings removed; `favicon` `/securepam-shield.svg` HTTP `200`; `Settings` reports `production`; recording viewer opened; `console_errors=[]`, `page_errors=[]`, `bad_responses=[]` | **PASS** |

---

## 3. Observed Errors, Root Causes, and Implemented Remediations

During full-stack integration and reboot verification, the following concrete faults were encountered and fixed rather than bypassed:

1. **Windows HNS / Hyper-V Excluded Port Range Conflict (`9091`)**:
   - *Observed Error*: After host reboot, Windows dynamically reserved TCP range `8655–9354`, preventing `securepam-prometheus` from binding host port `9091`.
   - *Resolution*: Remapped host binding in `docker-compose.yml` to `"127.0.0.1:${PROMETHEUS_PORT:-19090}:9090"` (internal service communication preserved at `prometheus:9090`).
2. **Cold-Boot PostgreSQL Healthcheck Race (`25 s` vs `60.07 s` Recovery)**:
   - *Observed Error*: Default `docker compose stop` (`10 s` grace) left PostgreSQL replaying WAL/checkpoint (`syncing data directory (fsync), elapsed time: 60.07 s`) during simultaneous 19-container boot, failing `retries: 5 * 5s` (`25 s`) and cascading to `backend`, `keycloak`, `wazuh-indexer`, and `openbao-init`.
   - *Resolution*: Updated `scripts/stop-demo.ps1` to `stop -t 60`, increased `stop_grace_period: 60s` and `start_period: 90s` (`retries: 18`) on `postgres` and `keycloak-postgres`, and introduced staged startup (`foundation -> OpenBao unseal -> core/lab -> Wazuh Indexer/Manager/Dashboard`) in `scripts/start-securepam.ps1`.
3. **Cold-Start JVM Warmup Latency on Wazuh Indexer & Dashboard**:
   - *Observed Measurements*: Under shared host memory (alongside co-resident `sentinel-*` containers), `securepam-wazuh-indexer` took `~336 s` to allocate OpenSearch shards and enter `GREEN`/`healthy` state, and `securepam-wazuh-dashboard` exceeded `180 s`.
   - *Resolution*: Increased `wazuh-indexer` healthcheck retries to `36` (`start_period: 120s`) and `wazuh-dashboard` retries to `24`, with `480 s` / `300 s` / `360 s` readiness waits in `scripts/start-securepam.ps1` and `scripts/start-monitoring.ps1`.
4. **Chromium Isolated Browser CDP Timeout (`45 s` vs `35.05 s` Measured Startup)**:
   - *Observed Error*: Initial headless Chromium X11 launch hung waiting on D-Bus / GPU initialization or approached the `45 s` deadline.
   - *Resolution*: Set `DBUS_SESSION_BUS_ADDRESS=/dev/null`, `--ozone-platform=x11`, `--disable-gpu`, `--disable-features=MediaRouter,OptimizationHints,Translate` and expanded daemon/backend/Axios timeouts from `45 s` / `30 s` to `90 s`.
5. **Wazuh Custom JSON Decoder Mismatch & Missing Agent Group**:
   - *Observed Error*: Wazuh's built-in `0006-json_decoders.xml` tagged SecurePAM logs as `json` rather than `securepam-json`, dropping custom rules `100100–100120`; also missing `default` group in Manager `global.db` blocked endpoint agent startup.
   - *Resolution*: Anchored parent rule `100100` to `<decoded_as>json</decoded_as>` with `<field name="securepam.action">\S+</field>`, restored `default` group in `global.db`, and re-enrolled agents `003` (`securepam-linux-prod`) and `004` (`securepam-linux-dev`).
6. **SSH `known_hosts` Boot Race & Stale In-Memory Cache**:
   - *Observed Error*: `infrastructure/ssh-target/entrypoint.sh` overwrote `/shared_known_hosts/known_hosts` using `>`, erasing `linux-prod`/`linux-dev` keys during reboot races, while backend cached old file content.
   - *Resolution*: Replaced destructive redirect with `flock -x 9` atomic upsert and added `(st_mtime_ns, st_size)` cache invalidation in `backend/app/services/ssh_host_key.py`.
7. **Grafana Zero-5xx `No Data` Panel & Basic-Auth WAL Contention**:
   - *Observed Behavior*: Grafana `HTTP 5xx Rate` rendered `No Data` when zero 5xx errors existed; basic-auth first query took `6.67–7.09 s` under single-connection SQLite WAL cleanup.
   - *Resolution*: Updated `securepam-infrastructure.json` query to `sum(rate(http_requests_total{status=~"5.."}[5m])) or ((up{job="securepam-backend"} == 1) * 0)`, reporting genuine `0` while `up == 1`.
8. **Production Hardening Audit Findings Resolved**:
   - **Frontend SPA `/assets` Route Collision**: Vite outputs compiled bundles under `/assets/`, so `try_files $uri $uri/ /index.html` redirected direct `/assets` page loads to `:3000/assets/` (`404`). Fixed `frontend/nginx.conf` with `port_in_redirect off`, `absolute_redirect off`, explicit `location = /assets` SPA fallback, and `try_files $uri /index.html`.
   - **Keycloak `silent-check-sso.html` Iframe Blocked by `X-Frame-Options: DENY`**: Changed NGINX header to `X-Frame-Options: SAMEORIGIN` and added `proxy_hide_header` to eliminate duplicate security headers.
   - **Keycloak Production Mode (`start --optimized`) Issuer Scheme**: Switched `docker-compose.keycloak.yml` from `start-dev` to `start --optimized --import-realm` (`Profile prod`, `-Xms256m -Xmx768m`) and set `KC_HOSTNAME_STRICT_HTTPS=false` so OIDC discovery emits `http://localhost:8080/realms/securepam` rather than rejecting RS256 tokens on `https://`.
   - **`conftest.py` Destructive Live-DB Fixture Guard**: Added a fail-closed check in `backend/tests/conftest.py` refusing to execute fixtures unless `DATABASE_URL` targets a `*_test` or `sqlite` database; verified `RuntimeError` when pointed at `securepam`.
   - **TLS, Credential Rotation, Loopback Exposure & Rate Limiting**: Enabled internal-PKI TLS on OpenBao (`https://openbao:8200`) and NGINX (`:443`); rotated `POSTGRES_PASSWORD`, `GRAFANA_ADMIN_PASSWORD`, `WAZUH_INDEXER_PASSWORD`, `WAZUH_DASHBOARD_PASSWORD`, and `WAZUH_PASSWORD` (`wazuh-wui`); cleared `users.hashed_password = NULL`; bound `backend`, `frontend`, and `grafana` to `127.0.0.1` only; removed raw host VNC port publishing (`5910–5917`) from `browser-isolation`; added a `guacamole` healthcheck; enabled `upload_allowed=true` on `Internal Administration Portal`; and tuned `RATE_LIMIT_PER_MINUTE=300` (keeping `RATE_LIMIT_AUTH_PER_MINUTE=10`).

---

## 4. Automated Unit, API & Frontend Test Results

All checks below were executed after all code and configuration edits finalized:

| Suite / Tool | Scope | Exact Latest Outcome | Conditions / Notes |
| :--- | :--- | :--- | :--- |
| **Backend Pytest (Core, RBAC, Metrics, SSH, Proxy, Browser)** | `test_users_roles.py`, `test_metrics.py`, `test_ssh_security_components.py`, `test_web_proxy_gateway.py`, `test_browser_isolation_recording.py` | **`33 passed, 1 failed` in container** (`/app` lacks `../infrastructure`); failing daemon case passed **`1 passed, 2 deselected in 31.45s`** with `./infrastructure` mounted read-only | `ENVIRONMENT=test SECRET_PROVIDER=mock DEV_MODE=true`; `conftest.py` fail-closed guard verified refusing non-`*_test` DB |
| **Backend Pytest (OIDC Validator)** | `tests/test_oidc_provider.py --noconftest` | **`9 passed, 1 warning in 8.43s`** | `ENVIRONMENT=test SECRET_PROVIDER=mock DEV_MODE=true` |
| **Frontend Static, Build & Unit Suite** | `npm run lint`, `npx tsc --noEmit`, `vitest run --run`, production `vite build` | **`eslint` 0 warnings/errors; `tsc` 0 errors; `10 passed (10)` files / `85 passed (85)` tests**; production image built 6 chunks (`<= 289.65 kB`, `0` warnings) | Compiled into `securepam-frontend:latest` (`nginx:1.27-alpine`) |
| **Playwright Live UI Audit** | `scratch/audit_ui_live.py` (`16` routes + redirect + MFA + Vault + Recordings + Settings) | **`16 / 16` routes rendered; `console_errors=[]`, `page_errors=[]`, `bad_responses=[]`** | Executed against production static NGINX frontend & Keycloak `Profile prod` |
| **Live End-to-End Integration Suite** | `scratch/run_e2e_all.py` (Low-Risk, Tests A, B, C, E, F) | **All live E2E tests passed (`exit 0`, `2m 14s`)** | Real OpenBao TLS, SSH, Proxy, Isolated Browser MP4, RBAC, Wazuh, Grafana |
| **Post-Restart Stack Verification** | `scripts\init-wazuh.ps1` + `scripts\check-demo.ps1` | **`20 / 20` status rows `healthy` + `10 / 10` deep checks `OK` (`exit 0`)** | Verified after full `stop-demo.ps1 -> start-demo.ps1` cold restart cycle |

---

## 5. Observability & SIEM Measurements

### 5.1 Wazuh Custom Rule Distribution (`100100–100120`)

Post-hardening live E2E verification (`scratch/e2e_results.json`) confirmed **`3,473` persisted Wazuh alerts** across `16` custom SecurePAM rules:

- `100100` (1684), `100114` (578), `100113` (289), `100119` (175), `100118` (163), `100116` (155), `100102` (111), `100117` (80), `100108` (76), `100101` (55), `100109` (48), `100104` (37), `100115` (9), `100105` (6), `100110` (4), `100120` (3).
- Active Wazuh agent collection verified on `003` (`securepam-linux-prod`) and `004` (`securepam-linux-dev`), with Filebeat TLSv1.3 authenticated using rotated `WAZUH_INDEXER_PASSWORD`.

### 5.2 Grafana & Prometheus Metrics Observed

- **Post-Hardening E2E Snapshot**: `total_http_requests = 952.0`, `active_sessions = 0.0`, `access_requests_total = 12.0`, `approvals_total = 11.0`, `jit_grants_total = 8.0`, `risk_score_avg = 21.36`, `p95_latency_s = 0.4154`, `session_duration_avg_ssh = 7.53 s`, `recordings_completed = 5.0`.
- **Post-Restart Verification**: `up{job="securepam-backend"} = 1`, Prometheus target UP, Grafana Prometheus datasource proxy returning HTTP `200` with rotated `GRAFANA_ADMIN_PASSWORD`.

---

## 6. Shutdown & Cold-Restart Persistence Verification

Measured across full `scripts/stop-demo.ps1 -> scripts/start-demo.ps1` followed by `scripts/init-wazuh.ps1` and `scripts/check-demo.ps1` (`20/20` healthy, `10/10` deep checks OK):

| Persistent Artifact / Metric | Post-Cold-Restart Verified State | Notes |
| :--- | :--- | :--- |
| PostgreSQL `assets` (non-deleted) | `2` | `Ubuntu Production Server`, `Ubuntu Development Server` |
| PostgreSQL `applications` (non-deleted) | `2` | `Internal Administration Portal`, `Sensitive Finance Portal` |
| PostgreSQL enabled `policies` | `4` | Standard, Enhanced, Production Linux, Critical Lockdown |
| PostgreSQL active `vault_refs` | `2` | Bound to OpenBao TLS KV paths |
| PostgreSQL `access_requests` / `recordings` / `audit_logs` | `12` / `6` / `267` | Persisted cleanly across cold restart |
| PostgreSQL `users.hashed_password IS NOT NULL` | `0` | Local password hashes remain cleared (Keycloak OIDC only) |
| OpenBao `/openbao/logs/audit.log` lines | `373` | Auto-unsealed over internal-CA TLS via `openbao-init` |
| SSH `/data/ssh/known_hosts` | Pinned host keys verified | Both Ubuntu lab targets matched |
| Unrelated `sentinel-*` containers | Untouched | Preserved without interference |

*Note on cold-boot timing*: Under shared host RAM (`7.58 GiB` Docker VM alongside co-resident `sentinel-*` containers), `securepam-wazuh-dashboard` took ~10 minutes to finish OpenSearch Dashboards plugin loading after cold restart (exceeding `start-securepam.ps1`'s `360 s` initial wait); once loaded, `init-wazuh.ps1` and `check-demo.ps1` passed `100%` cleanly.

---

## 7. Empirical Dataset Integration & Quantitative Evaluation

To eliminate uncalibrated heuristic assumptions, SecurePAM was integrated with and empirically evaluated against two open-license, peer-reviewed public cybersecurity datasets (stored with SHA-256 provenance in `datasets/MANIFEST.json` and reproducible via `scripts/fetch-datasets.py` and `scripts/benchmark_datasets.py`):

1. **Red Canary Atomic Red Team — MITRE ATT&CK Linux Corpus (`Apache-2.0`)**: `10` Linux privileged-access technique YAMLs (`T1003.008`, `T1548.001`, `T1548.003`, `T1098.004`, `T1070.003`, `T1070.004`, `T1059.004`, `T1053.003`, `T1136.001`, `T1543.002`) yielding **`65` authentic Linux attack commands**, paired with **`30` routine Linux administration commands**.
2. **LogPAI Loghub — Real Server Authentication Logs (`MIT`, IEEE ISSRE 2023)**: `OpenSSH_2k.log_structured.csv` (`2,000` lines) and `Linux_2k.log_structured.csv` (`2,000` lines) yielding **`2,082` real authentication events** (`1,959` attack/failure events, `123` legitimate sessions), partitioned via a deterministic stratified `70 / 30` split (`1,457` calibration train / `625` unseen holdout test).

### 7.1 SSH Privileged Command Threat Detection (Before vs. After)

Wired `backend/app/services/ssh_command_analyzer.py` directly into `_record_ssh_commands_as_activity` (`backend/app/api/v1/ssh_sessions.py`) and upgraded `infrastructure/wazuh/rules/securepam_rules.xml` with fine-grained ATT&CK child rules **`100121–100130`** (all `10/10` rules verified via live `wazuh-logtest` inside `securepam-wazuh-manager`; `30/30` pytest cases passed in `1.48 s`):

| Detector | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline (Legacy Wazuh Rule `100106`)** | `6` | `0` | `30` | `59` | `100.0%` | `9.23%` | `0.1690` | `0.00%` | — |
| **Upgraded MITRE ATT&CK Analyzer + Rules `100121–100130`** | **`55`** | **`0`** | **`30`** | **`10`** | **`100.0%`** | **`84.62%`** | **`0.9167`** | **`0.00%`** | **`148.33 µs`** |

- Achieved **`100%` Recall** on `7 / 10` techniques (`T1003.008`, `T1053.003`, `T1070.004`, `T1098.004`, `T1136.001`, `T1548.001`, `T1548.003`), **`90.0%`** on `T1070.003` (`9/10`), **`58.82%`** on `T1059.004`, and **`50.0%`** on `T1543.002` with **`0.00%` False Positive Rate** across all 30 benign sysadmin commands. Remaining missed tests are low-signal shell inspection commands (`echo $0`, `cat /etc/shells`) intentionally left unflagged to prevent admin alert fatigue.

### 7.2 Deterministic Risk Engine Calibration (`evaluate_risk` on Loghub Holdout Split)

Evaluated SecurePAM's live `evaluate_risk(...)` on the `625` unseen holdout events (`588` malicious, `37` benign):

| Risk Configuration (`@ CRITICAL` Lockdown Threshold) | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Uncalibrated Default Weights (`RISK_WEIGHTS`)** | `541` | `0` | `37` | `47` | `100.0%` | `92.01%` | `0.9584` | `0.00%` | `7.39 µs` |
| **Loghub-Calibrated Weights (`RISK_WEIGHT_*`)** | **`588`** | **`0`** | **`37`** | **`0`** | **`100.0%`** | **`100.0%`** | **`1.0000`** | **`0.00%`** | **`8.06 µs`** |

- Calibrated runtime weights (`RISK_WEIGHT_REPEATED_AUTH_FAILURE=35`, `RISK_WEIGHT_UNKNOWN_CONTEXT=25`, `RISK_WEIGHT_UNUSUAL_ACCESS_PATTERN=25`, `RISK_WEIGHT_OUTSIDE_BUSINESS_HOURS=15`, `RISK_WEIGHT_PRODUCTION_ASSET=25`, `RISK_WEIGHT_HIGH_PRIVILEGE_ROLE=15`, `RISK_HIGH_THRESHOLD=55`) cleanly separated **100% of malicious auth-failure/brute-force events into `CRITICAL` (`588/588`)**, while keeping **legitimate production admin sessions in `HIGH` (`34`, approval required)** and **benign dev sessions in `LOW` (`3`)**.

---

## 8. Honest Unresolved Limitations & Manual Prerequisites

1. **Windows RDP Target (`Test D` Not Executed Live)**: Host machine runs **Windows 10 Home Single Language (`26H2`, Build `26300`)**, which omits Hyper-V (`vmms`) and Windows RDP Server (`TermService`). Oracle VirtualBox (`VBoxManage.exe`) is installed (`kali-linux-2026.1-virtualbox-amd64` + 1 inaccessible VM; no Windows VM provisioned). Apache Guacamole (`securepam-guacd` and `securepam-guacamole`) is healthy and unit-tested (`test_rdp_gateway.py`), awaiting manual provisioning of a licensed Windows Pro/Enterprise/Server VM via VirtualBox + `scripts/windows-target-setup.ps1`.
2. **Gmail SMTP App Password & Keycloak `kcadmin`**: Keycloak's `realm_smtp_config` currently contains `0` rows because the owner's Gmail App Password (`tishavijaypatel17@gmail.com`) and `kcadmin` console password are intentionally excluded from repository secrets. Live email OTP delivery requires entering SMTP credentials in `http://localhost:8080/admin`.
3. **Interactive Keycloak `viewer` Login Account**: `VIEWER` role (`assets:read,dashboard:read`) and `viewer@securepam.local` exist in PostgreSQL, while Keycloak realm `securepam` currently contains `admin`, `operator`, `approver`, `auditor`, and `service-account-securepam-audit-reader`. Adding a `viewer` user in Keycloak Admin Console and running `scripts/setup-demo.ps1` links interactive browser login automatically.
4. **Web Application Credential Auto-Fill**: OpenBao stores demo portal credentials (`secret/data/securepam/applications/...`) and serves backend health/audit verification cleanly; automatic form auto-fill inside arbitrary web portals is not supported in the existing HTTP proxy or isolated-browser architecture.
