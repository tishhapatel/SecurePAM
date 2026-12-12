#!/usr/bin/env bash
# Unified, idempotent SecurePAM deployment & setup automation (Linux / macOS / WSL2).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="${1:-full}"  # core | full | prod
WITH_WAZUH="${WITH_WAZUH:-0}"
WITH_LAB_TARGETS="${WITH_LAB_TARGETS:-0}"
DRY_RUN="${DRY_RUN:-0}"

echo "==> 1/7 Checking prerequisites"
for bin in git docker python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing required binary: $bin" >&2; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "Docker daemon is not reachable." >&2; exit 1; }

echo "==> 2/7 Bootstrapping environment & local secrets (idempotent)"
ENV_MODE="development"
[[ "$PROFILE" == "prod" ]] && ENV_MODE="production"
ENVIRONMENT="$ENV_MODE" "${SCRIPT_DIR}/bootstrap-env.sh"

echo "==> 3/7 Generating local TLS certificates"
"${SCRIPT_DIR}/generate-local-certs.sh"

echo "==> 4/7 Validating Docker Compose configuration (${PROFILE})"
COMPOSE_FILES=(-f "${REPO_ROOT}/docker-compose.yml")
if [[ "$PROFILE" == "full" || "$PROFILE" == "prod" ]]; then
  COMPOSE_FILES+=(-f "${REPO_ROOT}/docker-compose.keycloak.yml")
fi
if [[ "$WITH_WAZUH" == "1" ]]; then
  COMPOSE_FILES+=(-f "${REPO_ROOT}/infrastructure/wazuh/docker-compose.wazuh.yml")
fi
if [[ "$PROFILE" == "prod" ]]; then
  COMPOSE_FILES+=(-f "${REPO_ROOT}/docker-compose.prod.yml")
fi
PROFILE_ARGS=()
[[ "$PROFILE" != "core" ]] && PROFILE_ARGS=(--profile full)

docker compose "${COMPOSE_FILES[@]}" "${PROFILE_ARGS[@]}" config -q
if [[ "$DRY_RUN" == "1" ]]; then
  echo "[dry-run] Compose config validated cleanly."
  exit 0
fi

echo "==> 5/7 Building and starting containers"
docker compose "${COMPOSE_FILES[@]}" "${PROFILE_ARGS[@]}" up -d --build

if [[ "$WITH_LAB_TARGETS" == "1" ]]; then
  echo "==> 5b/7 Starting isolated laboratory targets"
  docker compose -f "${REPO_ROOT}/infrastructure/lab-targets/compose.yml" up -d --build
fi

if [[ "$PROFILE" == "full" ]]; then
  echo "==> 6/7 Waiting for Keycloak and provisioning lab users (idempotent)"
  for _ in $(seq 1 36); do
    if curl -sf http://127.0.0.1:8080/realms/securepam >/dev/null 2>&1; then
      python3 "${SCRIPT_DIR}/provision-keycloak-lab.py" --keycloak-url http://127.0.0.1:8080 || true
      break
    fi
    sleep 5
  done
fi

echo "==> 7/7 Service status"
docker compose "${COMPOSE_FILES[@]}" "${PROFILE_ARGS[@]}" ps
