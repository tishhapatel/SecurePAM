#!/usr/bin/env bash
# Idempotent environment and local secret bootstrap for SecurePAM (Linux / macOS / WSL2).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"
ENVIRONMENT="${ENVIRONMENT:-development}"
DEV_MODE_VAL="${DEV_MODE_VAL:-false}"
FORCE_REGEN="${FORCE_REGEN:-0}"

rand_hex() {
  local bytes="${1:-32}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    python3 -c "import secrets; print(secrets.token_hex(${bytes}))"
  fi
}

rand_pass() {
  python3 -c 'import secrets; chars="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789._-"; print("Sp!" + "".join(secrets.choice(chars) for _ in range(18)) + "9a")'
}

if [[ ! -f "$ENV_FILE" ]]; then
  cp "${REPO_ROOT}/.env.example" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "[bootstrap-env] Created ${ENV_FILE} from .env.example"
fi

python3 - "$ENV_FILE" "$ENVIRONMENT" "$DEV_MODE_VAL" "$FORCE_REGEN" <<'PY'
import secrets, sys
from pathlib import Path

env_path = Path(sys.argv[1])
environment = sys.argv[2]
dev_mode = "true" if (sys.argv[3].lower() == "true" and environment != "production") else "false"
force = sys.argv[4] == "1"

placeholders = {
    "", "change-this", "change-this-in-production", "change-this-redis-password",
    "change-this-to-a-secure-random-string-in-production", "securepam_dev_password",
    "admin", "guacadmin", "SET_LOCALLY_AFTER_ROTATION",
}
chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789._-"
def strong_pass():
    return "Sp!" + "".join(secrets.choice(chars) for _ in range(18)) + "9a"

lines = env_path.read_text(encoding="utf-8").splitlines()
kv = {}
for l in lines:
    s = l.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()

def set_key(k, v):
    kv[k] = v
    for idx, line in enumerate(lines):
        if line.strip().startswith(f"{k}="):
            lines[idx] = f"{k}={v}"
            return
    lines.append(f"{k}={v}")

def ensure_secret(k, gen):
    if force or kv.get(k, "") in placeholders:
        set_key(k, gen())

ensure_secret("SECRET_KEY", lambda: secrets.token_hex(32))
ensure_secret("POSTGRES_PASSWORD", lambda: secrets.token_hex(20))
ensure_secret("REDIS_PASSWORD", lambda: secrets.token_hex(20))
ensure_secret("KEYCLOAK_DB_PASSWORD", lambda: secrets.token_hex(20))
ensure_secret("KEYCLOAK_ADMIN_PASSWORD", strong_pass)
ensure_secret("KEYCLOAK_CLIENT_SECRET", lambda: secrets.token_hex(24))
ensure_secret("KEYCLOAK_AUDIT_CLIENT_SECRET", lambda: secrets.token_hex(24))
ensure_secret("KEYCLOAK_WEBHOOK_SECRET", lambda: secrets.token_hex(32))
ensure_secret("GUACAMOLE_ADMIN_PASSWORD", strong_pass)
ensure_secret("GRAFANA_ADMIN_PASSWORD", strong_pass)
ensure_secret("WAZUH_PASSWORD", strong_pass)
ensure_secret("WAZUH_INDEXER_PASSWORD", strong_pass)

set_key("ENVIRONMENT", environment)
set_key("DEV_MODE", dev_mode)
set_key("DEBUG", "false")
if not kv.get("KEYCLOAK_URL"):
    set_key("KEYCLOAK_URL", "http://localhost:8080")
if not kv.get("KEYCLOAK_INTERNAL_URL"):
    set_key("KEYCLOAK_INTERNAL_URL", "http://keycloak:8080")
set_key("KEYCLOAK_ENFORCE_STEP_UP_MFA", "true")
set_key("KEYCLOAK_MFA_SYNC_ENABLED", "true")
set_key("KEYCLOAK_USER_SYNC_ENABLED", "true")
set_key("RDP_GATEWAY_ENABLED", "true")
set_key("BROWSER_ISOLATION_ENABLED", "true")
set_key("BROWSER_ISOLATION_TOKEN_FILE", "/run/secrets/isolation_token")
set_key("WEB_PROXY_ENABLED", "true")
set_key("PROMETHEUS_ENABLED", "true")

pg_u = kv.get("POSTGRES_USER", "securepam")
pg_d = kv.get("POSTGRES_DB", "securepam")
pg_h = kv.get("POSTGRES_HOST", "postgres")
pg_p = kv.get("POSTGRES_PORT", "5432")
set_key("DATABASE_URL", f"postgresql+asyncpg://{pg_u}:{kv['POSTGRES_PASSWORD']}@{pg_h}:{pg_p}/{pg_d}")
rd_h = kv.get("REDIS_HOST", "redis")
rd_p = kv.get("REDIS_PORT", "6379")
rd_d = kv.get("REDIS_DB", "0")
set_key("REDIS_URL", f"redis://:{kv['REDIS_PASSWORD']}@{rd_h}:{rd_p}/{rd_d}")

if kv.get("BACKEND_CORS_ORIGINS", "") in ("", '["http://localhost:3000","http://localhost:5173"]'):
    set_key("BACKEND_CORS_ORIGINS", '["http://localhost:3000","http://localhost:3002","http://localhost:5173","https://pam.securepam.test","https://localhost"]')

env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
chmod 600 "$ENV_FILE"

ISO_TOKEN="${REPO_ROOT}/infrastructure/browser-isolation/.isolation_token"
if [[ "$FORCE_REGEN" == "1" || ! -s "$ISO_TOKEN" ]]; then
  umask 077
  rand_hex 32 > "$ISO_TOKEN"
  chmod 600 "$ISO_TOKEN"
  echo "[bootstrap-env] Generated ${ISO_TOKEN}"
fi

LAB_DIR="${REPO_ROOT}/infrastructure/lab-targets"
if [[ -d "$LAB_DIR" ]]; then
  if [[ "$FORCE_REGEN" == "1" || ! -s "${LAB_DIR}/.env" ]]; then
    umask 077
    printf 'LAB_SSH_PASSWORD=%s\n' "$(rand_pass)" > "${LAB_DIR}/.env"
    chmod 600 "${LAB_DIR}/.env"
  fi
  if [[ "$FORCE_REGEN" == "1" || ! -s "${LAB_DIR}/.rdp_password" ]]; then
    umask 077
    printf '%s' "$(rand_pass)" > "${LAB_DIR}/.rdp_password"
    chmod 600 "${LAB_DIR}/.rdp_password"
  fi
fi

python3 "${SCRIPT_DIR}/validate-env.py" --env-file "$ENV_FILE"
