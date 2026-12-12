# SecurePAM_S — University Live Demonstration Runbook

**Student:** Tisha Patel  
**University:** National Forensic Sciences University (NFSU)  
**Research Guide:** Dr. Pranitha Sanda  
**Repository:** https://github.com/tishhapatel/SecurePAM_S  

> This runbook contains **usernames and commands only — zero passwords or secrets**.  
> Your generated local demonstration passwords live strictly in the Git-ignored file `DEMO_CREDENTIALS.local.md`.

---

## 1. Manual Steps Required Before Presenting to Your Guide

Complete these two manual host steps once before starting the demonstration:

1. **Start Docker Desktop (Administrator privilege required on Windows):**
   Open an **Administrator PowerShell** and run:
   ```powershell
   Start-Service com.docker.service
   docker desktop start
   ```
   Wait until `docker info` shows `OSType: linux`.

2. **Supply your Google App Password for Gmail Email OTP (`tishavijaypatel17@gmail.com`):**
   - Enable **2-Step Verification** in your Google Account (<https://myaccount.google.com/security>).
   - Create an **App Password** named `SecurePAM Keycloak` at <https://myaccount.google.com/apppasswords>.
   - In a normal PowerShell in the repo root, run:
     ```powershell
     .\scripts\configure-gmail-smtp.ps1
     ```
     Paste the 16-character App Password when prompted (input is hidden, saved strictly to Git-ignored `.smtp.secret` with user-only NTFS permissions, and never committed or logged).

3. **Optional — Real Windows Pro/Server VM RDP Target:**
   Windows 11 Home cannot host inbound RDP natively.
   - Option A (Built-in Lab): Use the included Docker XRDP target (`securepam-windows-lab` -> `desktop-target-01:3389`).
   - Option B (Real Windows VM): Run `scripts/windows-target-setup.ps1` on a licensed Windows Pro/Enterprise or Windows Server evaluation VM, then pass `-WindowsHost <VM_IP>` to `scripts/setup-demo.ps1`.

---

## 2. Exact Startup, Health-Check & Shutdown Commands

### First-Time Complete Setup (Idempotent)
```powershell
# Core + Keycloak + OpenBao + SSH/RDP/Web Gateways + Prometheus + Grafana + Lab Targets:
.\scripts\setup-demo.ps1

# Include Wazuh SIEM (recommended when >= 12 GB RAM is available):
.\scripts\setup-demo.ps1 -WithWazuh
```

### Daily Restart (Preserves All Data, Users, Vault Secrets & Recordings)
```powershell
.\scripts\start-demo.ps1
# or with Wazuh:
.\scripts\start-demo.ps1 -WithWazuh
```

### Live Connectivity & Health Verification
```powershell
.\scripts\check-demo.ps1
```

### Safe Shutdown (Never Deletes Docker Volumes)
```powershell
.\scripts\stop-demo.ps1
```

---

## 3. Application URLs & Demonstration Accounts

### Service URLs
| Service | URL |
| --- | --- |
| **SecurePAM Portal** | `http://localhost:3002` |
| **Backend API Health** | `http://localhost:8001/health/detailed` |
| **Keycloak Login (`securepam` realm)** | `http://localhost:8080/realms/securepam` |
| **Keycloak Admin Console** | `http://localhost:8080/admin` |
| **Prometheus** | `http://localhost:9091` |
| **Grafana (8 Dashboards)** | `http://localhost:3003` |
| **Wazuh Dashboard** *(if `-WithWazuh`)* | `https://127.0.0.1:5601` |

### Accounts (Separation of Duties Enforced — Passwords in `DEMO_CREDENTIALS.local.md`)
| Role | Username | Verified Email (All Deliver to Your Gmail Inbox) | Purpose in Demo |
| --- | --- | --- | --- |
| **ADMIN** | `tisha.admin` | `tishavijaypatel17@gmail.com` | System overview, assets, policies, OpenBao vault refs, rotation |
| **OPERATOR** | `tisha.operator` | `tishavijaypatel17+operator@gmail.com` | Request access & launch SSH/RDP/Web sessions (cannot self-approve) |
| **APPROVER** | `tisha.approver` | `tishavijaypatel17+approver@gmail.com` | Review risk score & approve/reject pending requests |
| **AUDITOR** | `tisha.auditor` | `tishavijaypatel17+auditor@gmail.com` | Inspect audit chain integrity, replay recordings, export CSV/PDF |
| **VIEWER** | `tisha.viewer` | `tishavijaypatel17+viewer@gmail.com` | Demonstrate RBAC & policy denial on unauthorized access |

> **Tip:** Open **two separate browser profiles** (e.g., Chrome normal profile for `tisha.operator`, Incognito/Edge for `tisha.approver`, and a third profile for `tisha.auditor`) so you can switch roles instantly without logging out.

---

## 4. Live 15-Minute Presentation Sequence (For Dr. Pranitha Sanda)

### Minute 0–2: Architecture & Live Health (`tisha.admin`)
1. Open `http://localhost:3002` — show automatic redirect to real **Keycloak** (`DEV_MODE=false`, OIDC Authorization Code + PKCE `S256`).
2. Enter email `tishavijaypatel17@gmail.com` (or `tisha.admin`) and password.
3. Show the branded **SecurePAM Email Verification** page (`ti***@gmail.com` masked).
4. **Security proof (15 seconds):** Enter a wrong code (`111111`) -> show rejection & `EMAIL_OTP_FAILURE` audit event.
5. Open Gmail, show the **SecurePAM — Login Verification Code** email (`Dear Tisha,`), enter the 6-digit single-use code, and land on the SecurePAM Dashboard.
6. Open **Settings -> Integrations & Service Health** to show live PostgreSQL, Redis, Keycloak, OpenBao, SSH, RDP (`guacd`), Isolated Browser, Prometheus, Grafana, and Wazuh readiness.

### Minute 2–5: Privileged Access Request & Risk-Adaptive Evaluation (`tisha.operator`)
1. In Profile 1, log in as `tisha.operator` (complete Gmail Email OTP).
2. Navigate to **Assets**, select **`securepam-linux-lab`** (`172.29.0.10:22`).
3. Submit an Access Request:
   - Duration: **5 minutes**
   - Justification: `Authorized university demonstration of privileged access`
4. Show the real **Policy & Risk Engine** decision: `Policy A — Routine Linux Maintenance` -> `APPROVAL_REQUIRED`, recording mandatory, JIT required.
5. Attempt to self-approve (or show that the operator has no approve permission) -> explain **Separation of Duties**.

### Minute 5–7: Approver Workflow & JIT Grant (`tisha.approver`)
1. In Profile 2, log in as `tisha.approver` (complete Gmail Email OTP).
2. Open **Approvals**, inspect the pending request's risk factors, justification, and 5-minute ceiling.
3. Click **Approve** with comment `Approved for NFSU live demonstration`.
4. Show that a **5-minute JIT Grant** is created atomically (with row-level locking and unique active grant constraint).

### Minute 7–10: Real OpenBao Credential Injection & Live Recorded SSH Session (`tisha.operator`)
1. Return to `tisha.operator` -> **Sessions** -> click **Launch SSH Session**.
2. Explain that the operator **never sees the SSH password**: backend validates RBAC + Policy + Risk + Approval + live JIT + MFA, checks out the credential in-memory from **OpenBao KV v2** (via least-privilege AppRole), and opens a real AsyncSSH connection.
3. In the browser xterm.js terminal, run harmless commands:
   ```bash
   whoami
   hostname
   id
   /var/ossec/bin/agent_control
   ```
4. Demonstrate **forced termination** (either wait for the 5-minute JIT grant to expire or revoke the grant from `tisha.admin` -> **JIT Grants -> Revoke**): show the live browser terminal and upstream SSH connection closing immediately.

### Minute 10–12: RDP, Standard Web Proxy & Browser Isolation (Where Verified)
1. **Windows/Desktop RDP:** Show `securepam-windows-lab` launching through **Apache Guacamole `guacd`** with `.guac` recording and no password exposed to the operator.
2. **Risk-Adaptive Web Access:** Show **`Internal Admin Portal (Isolated Browser)`** opening in a non-root Chromium/Xvfb/noVNC container with MP4 recording, and **`Internal Ops Portal (Standard Proxy)`** authenticating via single-use `POST /bootstrap` HttpOnly cookie with isolated per-session cookie jar.

### Minute 12–13: Unauthorized Access Rejection (`tisha.viewer`)
1. Log in as `tisha.viewer` (restricted lowest-privilege role).
2. Attempt to access restricted privileged targets/actions -> show immediate **403 Forbidden** refusal and `ACCESS_DENIED` audit event.

### Minute 13–15: Audit Integrity, Recording Replay & Monitoring (`tisha.auditor`)
1. Log in as `tisha.auditor`.
2. Open **Recordings** -> replay the `.cast` SSH session recording (and verify SHA-256 integrity).
3. Open **Audit Logs**:
   - Point out every step (`EMAIL_OTP_FAILURE`, `EMAIL_OTP_SUCCESS`, `ACCESS_REQUEST_CREATED`, `APPROVAL_GRANTED`, `JIT_GRANTED`, `CREDENTIAL_RETRIEVED`, `SESSION_STARTED`, `ACCESS_DENIED`) with **zero passwords or OTP codes**.
   - Click **Verify Chain** to demonstrate live SHA-256 hash-chain integrity verification.
   - Click **Export CSV** (formula-injection safe) or call `/api/v1/reports/audit_integrity?format=pdf`.
4. Open **Grafana** (`http://localhost:3003`) -> show live Prometheus metrics across the 8 provisioned dashboards.
5. *(If Wazuh is running)* Open **Wazuh Dashboard** (`https://127.0.0.1:5601`) -> show real decoded SecurePAM alerts triggered by rules `100100–100116`.

---

## 5. Troubleshooting & Quick Recovery

| Symptom | Fix |
| --- | --- |
| Docker Desktop pipe error | Run `Start-Service com.docker.service; docker desktop start` in Admin PowerShell. |
| Email OTP fails to send | Verify `.smtp.secret` holds your 16-char Google App Password (no spaces) via `.\scripts\configure-gmail-smtp.ps1`, then inspect `docker logs securepam-keycloak --tail 50`. |
| Keycloak login doesn't show Email OTP page | Re-run `python scripts/provision-demo-environment.py` to ensure `browserFlow=securepam-browser` and `loginTheme=securepam` are active. |
| OpenBao sealed after host reboot | Run `.\scripts\unseal-openbao.ps1` or `docker compose --profile full up -d openbao-init`. |
| Restart without losing demo data | Run `.\scripts\stop-demo.ps1` then `.\scripts\start-demo.ps1`. Never run `docker compose down -v`. |
| Wazuh memory pressure on 16 GB laptop | Run `.\scripts\start-demo.ps1` (without `-WithWazuh`) for core + Keycloak + OpenBao + Gateways + Prometheus + Grafana, and start Wazuh separately when demonstrating SIEM alerts. |
