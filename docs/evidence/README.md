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

## Pending Live Infrastructure & E2E Evidence (Blocked on Docker Desktop Admin Start)

Once `com.docker.service` is started as Administrator and Docker Desktop Linux engine is running, run:
```powershell
.\scripts\setup-securepam.ps1 -Profile full -WithWazuh -WithLabTargets
```
and capture live evidence here for Scenarios A–F:
- Container health (`docker compose ps`, `/health/detailed`)
- Live Keycloak OIDC + TOTP MFA login & step-up MFA
- PostgreSQL integration tests (`pytest` including 20-way concurrent approval test & audit tamper drill)
- Live SSH, RDP, Standard Web Proxy, and Isolated Browser sessions + recordings/playback
- Live SSH target+OpenBao credential rotation
- Live Wazuh alerts & Grafana metrics
