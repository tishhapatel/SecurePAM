# SecurePAM Verification Evidence

This directory stores actual, redacted verification outputs and artifacts from real test and deployment runs. No fabricated screenshots or simulated outputs are placed here.

## Verified Offline & Unit/Build Checks (2026-12-12)

| Suite | Command | Actual Observed Result |
| --- | --- | --- |
| Policy Engine | `cd policy-engine && python -m pytest -v` | **101 passed** (1.87s) |
| Frontend TypeScript | `cd frontend && npm run typecheck` | **0 errors** |
| Frontend Vitest | `cd frontend && npm test` | **9 test files, 77 passed** (8.55s) |
| Frontend Prod Build | `cd frontend && npm run build` | **Built cleanly** (`dist/assets/*`, 12.73s) |
| Backend DB-Free Unit & Regression | `cd backend && python -m pytest --noconftest tests/test_oidc_provider.py tests/test_final_integration_regressions.py -k "not webhook and not credential_rotation and not audit_hash_chain and not break_glass" -v` | **14 passed** (2.99s) — PyJWT RS256 OIDC, sanitized realm invariants, OpenBao AppRole login + 403 re-auth, Web Proxy SSRF/cookie-jar/form checks, trusted proxy IP |
| Alembic Migration Graph | `cd backend && python -m alembic heads` | Single linear head `f7a8b9c0d1e2 (head)` |
| Docker Compose Validation | `docker compose ... config -q` | All 5 configs validated (`exit=0`): core/full, keycloak overlay, prod HTTPS overlay, Wazuh overlay, lab-targets |
| Environment Validation | `scripts/bootstrap-env.ps1` + `scripts/validate-env.py` | Validated 88 keys cleanly, idempotent across re-runs |

## Live Infrastructure & Integration Verification (2026-12-12)

All 18 containers brought online on Windows 11 + Docker Desktop Linux engine (`DEV_MODE=false`, `SECRET_PROVIDER=openbao` via AppRole, persistent Raft storage, Alembic head `f7a8b9c0d1e2`).

| Component / Check | Actual Observed Result | Status |
| --- | --- | --- |
| Live Container Stack (`scripts/check-demo.ps1`) | **10/10 `[PASS]`**; 18 containers Up/healthy (`frontend`, `backend`, `keycloak`, `openbao`, `postgres`, `keycloak-postgres`, `redis`, `nginx`, `guacd`, `guacamole`, `browser-isolation`, `prometheus`, `grafana`, `ssh-target`, `lab-ssh-target`, `lab-desktop-target`, `lab-web-target`, `wazuh-manager`) | Live Verified |
| Keycloak OIDC PKCE + Gmail 6-Digit Email OTP | OIDC PKCE (`S256`) login accepted `tishavijaypatel17@gmail.com`; real 6-digit OTP delivered via Gmail SMTP (`smtp.gmail.com:587` STARTTLS); branded SecurePAM verification screen rendered; invalid OTP (`111111`) rejected; 60s resend cooldown enforced | Live Verified |
| Keycloak Real-Time HMAC-SHA256 Audit Webhook | `EmailOtpAuthenticator` -> `POST /api/v1/auth/keycloak-events` (`HTTP/1.1 200 OK`); matched `tisha.admin` via `external_id` and persisted `EMAIL_OTP_FAILURE` to PostgreSQL + `/data/logs/securepam-siem.json` | Live Verified |
| Tamper-Evident Audit Hash Chain | Live PostgreSQL chain verified (`valid=True`, `issues=[]`, `head_hash=b1e40c329f05...`); checkpoint written to `/data/logs/audit-checkpoints.jsonl` | Live Verified |
| PostgreSQL + Redis Integration Regressions | `pytest tests/test_final_integration_regressions.py -v` inside `securepam-backend`: **10 passed, 1 skipped** (18.55s) — including 20-way concurrent approval race test (`1x 200 OK`, `19x 409 Conflict`, `1` JIT grant), SHA-256 tamper detection, credential rotation & quarantine, break-glass dual auth, CSV/PDF reports | Integration Verified |
| OpenBao Persistent Raft + AppRole + Live SSH | OpenBao 2.7.1 initialized, unsealed, KV v2 enabled, AppRole `securepam-reader`/`securepam-writer` active; `uvicorn` running with `SECRET_PROVIDER=openbao`; live AsyncSSH retrieved `securepam/assets/ssh-lab` via AppRole, verified `/data/ssh/known_hosts`, and executed commands on `172.29.0.10:22` (`pamuser`) | Live Verified |
| Prometheus & Grafana Monitoring | Prometheus scraping `backend:8000/metrics` (`health=up`); Grafana 10.4.0 healthy with all **8 SecurePAM dashboards** provisioned | Live Verified |
| Lab Targets (RDP, Web, Browser Isolation) | `guacd:4822` + `desktop-target-01:3389` (XRDP) TCP-reachable from backend; `lab-web-target:8088` `/login` returns HTTP 200; `browser-isolation:6090/health` returns `{"ok": true, "sessions": 0}` | Running & Ready for Interactive Browser Demo |
| Wazuh SIEM | `securepam-wazuh-manager` running (`1514-1515`, `55000`); committed audit events written to `/data/logs/securepam-siem.json`. `wazuh-indexer` & `wazuh-dashboard` kept optional due to 6.2 GB WSL2 Docker memory ceiling on 16 GB Windows host | Manager Running / Indexer-Dashboard Optional |

## Interactive Browser Verification Checklist (Live Demo)

Perform interactively in the browser (using real Gmail OTP codes from `tishavijaypatel17@gmail.com`):
- Complete full browser OTP login as `tisha.admin`, `tisha.operator`, `tisha.approver`, `tisha.auditor`, and `tisha.viewer`
- Execute Scenario A (Linux SSH request -> approval -> JIT grant -> live browser terminal -> recording playback -> automatic expiry)
- Execute Scenario B (RDP desktop session via `guacd` -> `desktop-target-01:3389`)
- Execute Scenario C (Standard Web Proxy & Isolated Browser against `lab-web-target`)
- Execute Scenario D (Unauthorized access rejection as `tisha.viewer`)
