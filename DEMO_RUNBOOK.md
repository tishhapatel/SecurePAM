# SecurePAM Live Demonstration Runbook

Prepared for M.Tech Project Demonstration (National Forensic Sciences University).  
Use alongside private git-ignored credentials in `.demo-credentials.local.md` (never commit `.demo-credentials.local.md`).

---

## 1. Service URLs & Ports

| Service | Host Access URL | Internal Docker Address | Notes |
| :--- | :--- | :--- | :--- |
| **SecurePAM Web Portal (Primary Entry)** | `http://localhost` / `https://localhost` | `http://nginx:80` / `:443` | Reverse proxy (HTTP + internal-PKI HTTPS, `127.0.0.1` auto-redirects to `localhost`, `X-Frame-Options: SAMEORIGIN`) |
| **Frontend Static UI (Direct)** | `http://127.0.0.1:3002` | `http://frontend:3000` | Production-compiled Vite bundle served by `nginx:1.27-alpine` (loopback-only) |
| **Backend FastAPI (Direct API)** | `http://127.0.0.1:8001` | `http://backend:8000` | `ENVIRONMENT=production`, `DEBUG=false`, `DEV_MODE=false`, headless (no `--reload`), loopback-only |
| **Keycloak SSO / Admin Console** | `http://localhost:8080/admin` | `http://keycloak:8080` | Realm `securepam`, `Profile prod` (`start --optimized`), custom MFA/audit SPIs (`securepam-keycloak-mfa-audit:24.0`) |
| **OpenBao Secrets Vault (TLS)** | `https://127.0.0.1:8200/ui/` | `https://openbao:8200` | Persistent Raft storage + internal CA TLS (`ca.crt`) + Shamir auto-unseal via `openbao-init` |
| **Grafana Monitoring** | `http://127.0.0.1:3003` (`http://localhost:3003`) | `http://grafana:3000` | Loopback-only, rotated admin password, 8 provisioned dashboards (Prometheus datasource UID `prometheus`) |
| **Prometheus Metrics** | `http://127.0.0.1:19090` | `http://prometheus:9090` | Loopback port `19090` avoids Windows HNS exclusion range (`8655–9354`) |
| **Wazuh SIEM Dashboard (HTTPS)** | `https://127.0.0.1:5601` | `https://wazuh.dashboard:443` | Self-signed lab TLS cert; rotated `admin` / `kibanaserver` / `wazuh-wui` credentials |
| **Apache Guacamole** | `http://127.0.0.1:8081/guacamole/` | `http://guacamole:8080` | Connected to `securepam-guacd:4822` (`RDP_IGNORE_CERT=false`, healthchecked) |
| **Browser Isolation Daemon** | `http://127.0.0.1:6090` | `http://browser-isolation:6090` | Loopback health API only (raw VNC `5910–5917` internal-only, never exposed to host); tunneled via backend WS |
| **PostgreSQL (App DB)** | `127.0.0.1:5433` | `postgres:5432` | Persistent volume `postgres_data` |
| **Redis (Tickets / Rate Limits)** | `127.0.0.1:6380` | `redis:6379` | Persistent volume `redis_data` |
| **Wazuh Indexer / Manager API** | `127.0.0.1:19200` / `127.0.0.1:55000` | `wazuh.indexer:9200` / `wazuh.manager:55000` | Indexer + active agents (`000`, `003`, `004`) |

> [!NOTE]
> Internal target containers (`securepam-linux-prod`, `securepam-linux-dev`, `securepam-internal-admin-portal`, `securepam-sensitive-finance-portal`) are isolated on internal Docker networks (`ssh-lab-net`, `securepam-net`, `wazuh-agent-net`) with NO published host ports.

---

## 2. Startup, Stop & Readiness Commands (Windows PowerShell)

All commands assume working directory is the repository root and Docker Desktop is running:

| Action | Command | Data Safety |
| :--- | :--- | :--- |
| **Full turnkey startup (recommended after laptop reboot)** | `powershell -ExecutionPolicy Bypass -File .\scripts\start-demo.ps1` | Preserves all volumes, DB rows, OpenBao secrets, SSH host keys, Wazuh alerts |
| **Start core, lab & full Compose stack only** | `powershell -ExecutionPolicy Bypass -File .\scripts\start-securepam.ps1` | Non-destructive `up -d` |
| **Start/check Prometheus, Grafana & Wazuh stack** | `powershell -ExecutionPolicy Bypass -File .\scripts\start-monitoring.ps1` | Non-destructive `up -d` |
| **Idempotent migration, Keycloak sync & Wazuh check** | `powershell -ExecutionPolicy Bypass -File .\scripts\setup-demo.ps1` | Checks/repairs missing state without duplicates |
| **Read-only status & deep connectivity check** | `powershell -ExecutionPolicy Bypass -File .\scripts\check-demo.ps1` | Zero state mutation |
| **Short service table** | `powershell -ExecutionPolicy Bypass -File .\scripts\status-securepam.ps1` | Strictly read-only |
| **Graceful stop (preserves everything)** | `powershell -ExecutionPolicy Bypass -File .\scripts\stop-demo.ps1` | Uses `docker compose stop`; **never** runs `down -v` |

---

## 3. Service Dependency Architecture

```mermaid
flowchart LR
    PG["PostgreSQL & Redis"] --> BE["FastAPI Backend (:8000)"]
    OB["OpenBao TLS (:8200) -> openbao-init"] -->|"/run/openbao tokens + ca.crt"| BE
    KCDB["Keycloak Postgres"] --> KC["Keycloak Prod (:8080)"]
    KC -->|"OIDC JWKS + MFA Events"| BE
    BE --> FE["Frontend Static NGINX (:3000)"]
    BE --> NGX["NGINX Gateway (:80 / :443)"]
    FE --> NGX
    BE -->|"SSH + known_hosts"| LPROD["securepam-linux-prod (172.29.0.11:22)"]
    BE -->|"SSH + known_hosts"| LDEV["securepam-linux-dev (172.29.0.12:22)"]
    BE -->|"HTTP Proxy"| ADM["internal-admin-portal:8080"]
    BE -->|"WebSocket VNC"| BI["browser-isolation (:6090)"]
    BI -->|"Chromium"| FIN["sensitive-finance-portal:8080"]
    LPROD -->|"Wazuh Agent 003"| WM["Wazuh Manager (:1514)"]
    LDEV -->|"Wazuh Agent 004"| WM
    BE -->|"/data/logs/securepam-siem.json"| WM
    WM --> WI["Wazuh Indexer (:9200)"]
    WI --> WD["Wazuh Dashboard (:5601)"]
    BE -->|"/api/v1/metrics"| PROM["Prometheus (:9090 -> 19090)"]
    PROM --> GRAF["Grafana (:3003)"]
```

---

## 4. Registered Target Inventory

### Linux Infrastructure Targets (`assets`)
1. **Ubuntu Production Server**
   - Hostname / IP: `securepam-linux-prod` (`172.29.0.11`), Port `22`, Protocol `SSH`
   - Environment / Criticality: `PRODUCTION` / `HIGH`
   - Controls: Manager approval required (`Production Linux Access` policy), JIT grant required, SSH session recording enabled
   - OpenBao Reference: `secret/securepam/assets/linux-prod` (`pamprod`)
   - Wazuh Endpoint Agent: `ID 003` (`securepam-linux-prod`, `Active`)
2. **Ubuntu Development Server**
   - Hostname / IP: `securepam-linux-dev` (`172.29.0.12`), Port `22`, Protocol `SSH`
   - Environment / Criticality: `DEVELOPMENT` / `LOW`
   - Controls: Low-risk auto-approve eligible (`Standard Access` policy), JIT grant required
   - OpenBao Reference: `secret/securepam/assets/linux-dev` (`pamdev`)
   - Wazuh Endpoint Agent: `ID 004` (`securepam-linux-dev`, `Active`)

### Internal Web Applications (`applications`)
1. **Internal Administration Portal**
   - Internal URL: `http://internal-admin-portal:8080`, Access Mode: `STANDARD_PROXY`
   - Environment / Criticality: `DEVELOPMENT` / `MEDIUM`
   - Policy: `Standard Web Portal Policy` (approval required, proxied through SecurePAM `/api/v1/sessions/...` relay)
2. **Sensitive Finance Portal**
   - Internal URL: `http://sensitive-finance-portal:8080`, Access Mode: `ISOLATED_BROWSER`
   - Environment / Criticality: `PRODUCTION` / `HIGH`
   - Policy: `High-Risk Web Isolation Policy` (approval required, MFA/recording enforced, isolated sandboxed Chromium + FFmpeg MP4 capture, clipboard/download disabled, synthetic laboratory records only)

---

## 5. End-to-End Live Demonstration Workflows

### A. Authentication & Access Request Submission
1. Open `http://localhost` (or `http://127.0.0.1`, which automatically redirects to `http://localhost`) and click **Sign in with Keycloak**.
2. Log in as **`operator`** (credentials in `.demo-credentials.local.md`).
   - *First-time browser login note*: Realm `securepam` enforces **SecurePAM Browser MFA** (`CONFIGURE_TOTP`). Scan the QR code with an authenticator app on first interactive login, then sign in with password + 6-digit OTP.
3. Navigate to **Access Requests -> New Access Request**.
4. Verify the target dropdown lists registered eligible targets (`Ubuntu Production Server`, `Ubuntu Development Server`, `Internal Administration Portal`, `Sensitive Finance Portal`).

### B. Low-Risk Auto-Approved SSH Demo
1. Select **Ubuntu Development Server**, duration `5` minutes, justification `Routine dev environment log verification`.
2. Submit request -> Risk engine scores `LOW` (`20`) and transitions directly to `ACTIVE` (`approval_required: false`, active JIT grant created).

### C. High/Medium-Risk Approval + Production SSH + Recording + Expiry
1. As **`operator`**, request **Ubuntu Production Server** for `5` minutes (or shorter test TTL via API/admin setup) with justification `Investigate production SSH daemon telemetry`.
2. Notice request status enters `PENDING` (`HIGH`, score `65`, `approval_required: true`).
3. Verify operator cannot self-approve (API returns HTTP `403`).
4. Sign in as **`approver`** in a second browser window/profile -> open **Approvals** -> approve the request -> JIT grant moves to `ACTIVE`.
5. Back as **`operator`**, click **Connect / Launch SSH Session**.
6. Backend validates the JIT grant, checks pinned SSH host keys in `/data/ssh/known_hosts`, fetches the `pamprod` password from OpenBao (`openbao-audit` logs the read), and opens the interactive terminal WebSocket.
7. Run commands:
   ```bash
   whoami
   hostname
   date
   uptime
   ```
8. Wait for the JIT grant to expire (or revoke grant via admin/approver): backend `jit_auth_monitor` terminates the upstream SSH channel (`WS 1008`) within ~1s.
9. Sign in as **`auditor`** -> open **Recordings** -> inspect transcript and replay recorded SSH session.

### D. Standard Web Proxy Access (`Internal Administration Portal`)
1. As **`operator`**, request access to **Internal Administration Portal** (`STANDARD_PROXY`) and approve as **`approver`**.
2. Launch web proxy session through SecurePAM; log in with portal credentials from `.demo-credentials.local.md`.
3. Trigger a harmless demo toggle (`toggle_maintenance`) in the portal.
4. Confirm direct access without an active session ticket returns HTTP `401`, and requests after grant expiry return HTTP `403`.

### E. Isolated Browser Access (`Sensitive Finance Portal`)
1. As **`operator`**, request access to **Sensitive Finance Portal** (`ISOLATED_BROWSER`, risk `HIGH` score `70`) and approve as **`approver`**.
2. Launch Isolated Browser session: SecurePAM starts an isolated sandboxed Chromium process in `securepam-browser-isolation`, navigates solely to `http://sensitive-finance-portal:8080/`, disables downloads/uploads/clipboard, and records the session to `.mp4` via FFmpeg.
3. Log in to view **synthetic laboratory financial records** inside the streamed browser viewport.
4. On grant expiry or manual session termination, verify Chromium terminates cleanly and inspect the MP4 video stream in **Recordings** as **`auditor`**.

### F. RBAC Denial Demonstration
1. Verify unprivileged **`auditor`** attempting user/policy/asset creation or access requests receives HTTP `403`.
2. Verify **`operator`** attempting `/users` listing or approving their own request receives HTTP `403`.
3. Verify PostgreSQL **`VIEWER`** role holds strictly `assets:read` + `dashboard:read` permissions (backend denies privileged mutations with `403` and logs an audit denial event). Note: If demonstrating interactive Keycloak browser login as `viewer`, create a `viewer` user in Keycloak first (see Section 7).

### G. Wazuh SIEM Live Demonstration
1. Open `https://127.0.0.1:5601` (accept lab self-signed cert) and sign in with `.demo-credentials.local.md`.
2. Open **Dashboards** -> **`SecurePAM SIEM Overview`** (saved object `securepam-wazuh-dashboard`) or **Discover** -> filter `rule.id: 1001*` or `agent.id: (003 OR 004)`.
3. Demonstrate live alerts ingested from `/data/logs/securepam-siem.json` (custom rules `100100–100120`: login, OTP failure, access requests, approvals/rejections, session start/termination, policy violations) alongside Linux SSH PAM events from `securepam-linux-prod` (`003`) and `securepam-linux-dev` (`004`).

### H. Grafana & Prometheus Demonstration
1. Open `http://localhost:3003` and sign in with `.demo-credentials.local.md`.
2. Open the **SecurePAM** dashboard folder (`8` provisioned dashboards, including **SecurePAM Platform Overview**, **SecurePAM Infrastructure**, and **Session Metrics**).
3. Show live panels populated by real requests (`http_requests_total`, P95 API latency, Active/Total JIT Grants, Access Requests, Approvals, Average Risk Score, SSH/Browser Recording completion counts, and `HTTP 5xx Rate = 0` while `up == 1`).

---

## 6. Windows RDP Target Setup (Manual Prerequisite on Windows 10 Home Host)

> [!IMPORTANT]
> The demonstration laptop runs **Windows 10 Home Single Language (`26H2`, Build `26300`)**, which lacks Hyper-V (`vmms`) and native Windows Remote Desktop Server (`TermService`). However, **Oracle VirtualBox (`VBoxManage.exe`) IS installed** on the host, and SecurePAM's `securepam-guacd` (`4822`) and `securepam-guacamole` (`8081`) containers are already healthy.

To add a genuine Windows RDP target before the defense if desired:
1. Create an authorized **Windows 10/11 Pro, Enterprise, or Windows Server** VM in **Oracle VirtualBox** using NAT Network / Host-Only Adapter reachable from Docker Desktop (e.g., port-forward host `3390 -> 3389` or bridge LAN IP).
2. Inside the Windows VM, run an elevated PowerShell prompt using `scripts\windows-target-setup.ps1`:
   ```powershell
   .\scripts\windows-target-setup.ps1 -GatewaySubnet "<Docker_or_Host_Gateway_IP>/32" -LocalUser "pamwin"
   ```
   This enables RDP, enforces Network Level Authentication (NLA), adds firewall rule `SecurePAM-RDP-Gateway-Only`, and enables Process Creation (`4688`) + PowerShell (`4104`) logging.
3. Create dedicated user `pamwin` with a strong generated password and add it to the **Remote Desktop Users** group.
4. Store the `pamwin` username & password in OpenBao at `secret/securepam/assets/windows-admin` using the writer token / Admin UI credential provisioning, register the Windows asset (`Protocol: RDP`, `Port: 3389`, NLA enabled, pinned TLS cert fingerprint if configured), and verify TCP connectivity from `securepam-guacd` (`guacd -> <VM_IP>:3389`).

---

## 7. Manual Steps & Troubleshooting

### Remaining Manual Configuration Actions (Owner Secrets Needed)
1. **Gmail SMTP App Password (Email OTP in Keycloak)**:
   - Sign in to `http://localhost:8080/admin` using your existing `kcadmin` password (stored safely outside the repo).
   - Switch to realm **`securepam`** -> **Realm settings** -> **Email**.
   - Configure SMTP host `smtp.gmail.com`, Port `587`, StartTLS enabled, Auth enabled, Username/From `tishavijaypatel17@gmail.com`, and paste your Google App Password -> Click **Test connection** and **Save**.
2. **Optional `viewer` Keycloak User (for Interactive UI Login Test E)**:
   - In Keycloak Admin Console (`securepam` realm) -> **Users** -> **Add user**: username `viewer`, email `viewer@securepam.local`, Email Verified `ON`. Set a non-temporary password under **Credentials**.
   - Re-run `powershell -ExecutionPolicy Bypass -File .\scripts\setup-demo.ps1` so `users.external_id` automatically syncs with PostgreSQL `VIEWER` role (`assets:read`, `dashboard:read`).

### Common Troubleshooting
- **Wazuh Dashboard (`https://127.0.0.1:5601`) missing saved dashboard or slow response**: run `.\scripts\init-wazuh.ps1` after `securepam-wazuh-dashboard` passes health checks (`Up (healthy)`).
- **Grafana shows `No Data`**: check `.\scripts\check-demo.ps1` that Prometheus on `:19090` reports `up{job="securepam-backend"} == 1` and verify dashboard time range covers the last 1–6 hours.
- **OpenBao sealed after power loss**: run `docker compose -f docker-compose.yml -f docker-compose.keycloak.yml -f infrastructure\wazuh\docker-compose.wazuh.yml --profile full up -d openbao-init` (or `.\scripts\setup-demo.ps1`) to execute idempotent Shamir unseal over TLS without reinitializing.
- **SSH host key mismatch after manually recreating `linux-prod`/`linux-dev`**: never run `docker compose down -v`; wait 5 seconds after container start so atomic `flock` host-key sync finishes and verify with `.\scripts\check-demo.ps1`.
- **Cold boot timeout under 8GB RAM**: allow ~2–5 minutes for Keycloak (`securepam-keycloak`), Wazuh Indexer (`securepam-wazuh-indexer`), and Wazuh Manager (`securepam-wazuh-manager`) health checks; re-run `.\scripts\start-demo.ps1` once if needed.
- **Running backend pytest safely**: `backend/tests/conftest.py` enforces a fail-closed guard refusing any non-`*_test` database; always pass `DATABASE_URL=.../securepam_test` when running tests inside `securepam-backend`.
