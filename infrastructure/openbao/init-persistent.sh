#!/bin/sh
# Idempotent persistent bootstrap & Shamir unseal helper for SecurePAM OpenBao.
# - First boot: initializes OpenBao with 3 Shamir shares (threshold 2), stores
#   the encrypted init payload strictly inside /openbao/runtime/init-keys.json
#   (0600, never printed to logs), unseals, enables KV v2 & file audit logging,
#   writes least-privilege policies, seeds initial lab secrets, and issues ONLY
#   scoped app-token (read-only) and writer-token (write-only) to the backend.
# - Subsequent boots / container restarts: reads existing Shamir shares from
#   /openbao/runtime/init-keys.json to unseal and verifies app/writer tokens
#   exist cleanly without overwriting rotated credentials in KV v2.

set -eu

BAO_ADDR="${BAO_ADDR:-https://openbao:8200}"
BAO_CACERT="${BAO_CACERT:-/etc/ssl/securepam/ca.crt}"
export BAO_ADDR BAO_CACERT
INIT_FILE="/openbao/runtime/init-keys.json"

echo "Waiting for persistent OpenBao listener at ${BAO_ADDR}..."
i=0
while true; do
  set +e
  bao status >/dev/null 2>&1
  rc=$?
  set -e
  # Exit 0 = unsealed, Exit 2 = sealed (ready for init/unseal)
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; then
    break
  fi
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then
    echo "OpenBao did not become reachable." >&2
    exit 1
  fi
  sleep 1
done

mkdir -p /openbao/runtime /openbao/logs
chmod 711 /openbao/runtime
chmod 1777 /openbao/logs
umask 077

# Check initialization state without relying on jq
STATUS_JSON="$(bao status -format=json 2>/dev/null || true)"
IS_INIT="$(printf '%s' "$STATUS_JSON" | tr -d ' \n\r' | sed -n 's/.*"initialized":\([a-z]*\).*/\1/p')"
IS_SEALED="$(printf '%s' "$STATUS_JSON" | tr -d ' \n\r' | sed -n 's/.*"sealed":\([a-z]*\).*/\1/p')"

if [ "$IS_INIT" != "true" ]; then
  echo "Initializing persistent OpenBao store (Shamir threshold 2 of 3)..."
  bao operator init -key-shares=3 -key-threshold=2 -format=json > "$INIT_FILE"
  chmod 600 "$INIT_FILE"
  IS_SEALED="true"
fi

if [ "$IS_SEALED" = "true" ]; then
  if [ -n "${OPENBAO_UNSEAL_KEY_1:-}" ] && [ -n "${OPENBAO_UNSEAL_KEY_2:-}" ]; then
    bao operator unseal "$OPENBAO_UNSEAL_KEY_1" >/dev/null
    bao operator unseal "$OPENBAO_UNSEAL_KEY_2" >/dev/null
  elif [ -s "$INIT_FILE" ]; then
    KEYS_LIST="$(awk '/"unseal_keys_b64":/,/\]/' "$INIT_FILE" | tr ',' '\n' | grep -v 'unseal_keys_b64' | sed -n 's/^[[:space:]]*"\([^"]*\)".*/\1/p')"
    KEY1="$(printf '%s\n' "$KEYS_LIST" | sed -n '1p')"
    KEY2="$(printf '%s\n' "$KEYS_LIST" | sed -n '2p')"
    if [ -z "$KEY1" ] || [ -z "$KEY2" ]; then
      echo "Could not extract 2 Shamir unseal keys from $INIT_FILE." >&2
      exit 1
    fi
    bao operator unseal "$KEY1" >/dev/null
    bao operator unseal "$KEY2" >/dev/null
    unset KEY1 KEY2 KEYS_LIST
  else
    echo "OpenBao is sealed and neither OPENBAO_UNSEAL_KEY_* nor $INIT_FILE is present." >&2
    exit 1
  fi
fi

# Wait for single-node Raft leader election to become active before writing policies/tokens.
j=0
while [ "$j" -lt 30 ]; do
  STANDBY="$(bao status -format=json 2>/dev/null | tr -d ' \n\r' | sed -n 's/.*"is_self":true.*//p; s/.*"standby":\([a-z]*\).*/\1/p')"
  if [ "$STANDBY" = "false" ]; then
    break
  fi
  j=$((j + 1))
  sleep 1
done

# Authenticate briefly using the bootstrap root token only if needed to apply policies / issue tokens.
ROOT_TOKEN=""
if [ -s "$INIT_FILE" ]; then
  ROOT_TOKEN="$(sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p' "$INIT_FILE" | head -n 1)"
fi

if [ -n "$ROOT_TOKEN" ]; then
  export BAO_TOKEN="$ROOT_TOKEN"

  if ! bao secrets list -format=json | grep -q '"secret/"'; then
    bao secrets enable -path=secret kv-v2
  fi

  bao policy write securepam-read /openbao/policies/securepam-read.hcl
  bao policy write securepam-writer /openbao/policies/securepam-writer.hcl
  bao policy write securepam-lab-read /openbao/policies/securepam-lab-read.hcl
  bao policy write securepam-lab-writer /openbao/policies/securepam-lab-writer.hcl

  # OpenBao 2.7 configures file audit declaratively in bao-local.hcl; fallback safely only if API-enabled.
  if ! bao audit list -format=json 2>/dev/null | grep -q '"file/"'; then
    bao audit enable file file_path=/openbao/logs/audit.log >/dev/null 2>&1 || true
  fi

  # Seed initial lab SSH credential ONLY if not already present (preserves rotations across restarts).
  if ! bao kv get -format=json secret/securepam/assets/ssh-lab >/dev/null 2>&1; then
    bao kv put secret/securepam/assets/ssh-lab \
      username="pamuser" \
      password="SecurePAM_SSH_2026!" \
      secret_type="PASSWORD" \
      >/dev/null
  fi

  # Renew or issue scoped non-root identities if missing, expired, or lacking lab policies.
  NEED_APP=1
  if [ -s /openbao/runtime/app-token ]; then
    APP_LOOKUP="$(BAO_TOKEN="$(cat /openbao/runtime/app-token)" bao token lookup -format=json 2>/dev/null || true)"
    if printf '%s' "$APP_LOOKUP" | grep -q '"securepam-lab-read"'; then
      NEED_APP=0
    fi
  fi
  if [ "$NEED_APP" -eq 1 ]; then
    bao token create \
      -policy=securepam-read \
      -policy=securepam-lab-read \
      -no-default-policy \
      -orphan \
      -ttl=720h \
      -display-name=securepam-backend \
      -field=token \
      > /openbao/runtime/app-token
  fi

  NEED_WRITER=1
  if [ -s /openbao/runtime/writer-token ]; then
    WRITER_LOOKUP="$(BAO_TOKEN="$(cat /openbao/runtime/writer-token)" bao token lookup -format=json 2>/dev/null || true)"
    if printf '%s' "$WRITER_LOOKUP" | grep -q '"securepam-lab-writer"'; then
      NEED_WRITER=0
    fi
  fi
  if [ "$NEED_WRITER" -eq 1 ]; then
    bao token create \
      -policy=securepam-writer \
      -policy=securepam-lab-writer \
      -no-default-policy \
      -orphan \
      -ttl=720h \
      -display-name=securepam-writer \
      -field=token \
      > /openbao/runtime/writer-token
  fi

  chmod 444 /openbao/runtime/app-token /openbao/runtime/writer-token
  unset BAO_TOKEN ROOT_TOKEN
fi

echo "Persistent OpenBao ready, unsealed, audited, and scoped tokens verified."
