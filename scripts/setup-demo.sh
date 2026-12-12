#!/usr/bin/env bash
# Idempotent one-command setup for the SecurePAM_S live university demonstration (Linux / WSL2).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WITH_WAZUH="${WITH_WAZUH:-0}"
WINDOWS_HOST="${WINDOWS_HOST:-desktop-target-01}"

echo "==> 1/6 Checking prerequisites"
for bin in git docker python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing required binary: $bin" >&2; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "Docker daemon is not running." >&2; exit 1; }

echo "==> 2/6 Bootstrapping .env and local secrets (idempotent, DEV_MODE=false)"
ENVIRONMENT=development DEV_MODE_VAL=false "${SCRIPT_DIR}/bootstrap-env.sh"

echo "==> 3/6 Building and starting SecurePAM stack"
COMPOSE_FILES=(-f "${REPO_ROOT}/docker-compose.yml" -f "${REPO_ROOT}/docker-compose.keycloak.yml")
[[ "$WITH_WAZUH" == "1" ]] && COMPOSE_FILES+=(-f "${REPO_ROOT}/infrastructure/wazuh/docker-compose.wazuh.yml")
docker compose "${COMPOSE_FILES[@]}" --profile full config -q
docker compose "${COMPOSE_FILES[@]}" --profile full up -d --build

echo "==> 4/6 Starting isolated laboratory targets"
docker compose -f "${REPO_ROOT}/infrastructure/lab-targets/compose.yml" up -d --build || true

echo "==> 5/6 Waiting for Keycloak and Backend readiness"
for _ in $(seq 1 48); do
  curl -sf http://127.0.0.1:8080/realms/securepam >/dev/null 2>&1 && break
  sleep 5
done
for _ in $(seq 1 30); do
  curl -sf http://127.0.0.1:8001/health >/dev/null 2>&1 && break
  sleep 3
done

echo "==> 6/6 Provisioning demo accounts, policies, assets, and Gmail SMTP"
python3 "${SCRIPT_DIR}/provision-demo-environment.py" --keycloak-url http://127.0.0.1:8080 --windows-host "$WINDOWS_HOST"
docker compose "${COMPOSE_FILES[@]}" --profile full ps
