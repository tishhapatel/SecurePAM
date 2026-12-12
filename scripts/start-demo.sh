#!/usr/bin/env bash
# Start existing SecurePAM demonstration stack without resetting volumes or data.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WITH_WAZUH="${WITH_WAZUH:-0}"

COMPOSE_FILES=(-f "${REPO_ROOT}/docker-compose.yml" -f "${REPO_ROOT}/docker-compose.keycloak.yml")
[[ "$WITH_WAZUH" == "1" ]] && COMPOSE_FILES+=(-f "${REPO_ROOT}/infrastructure/wazuh/docker-compose.wazuh.yml")

docker compose "${COMPOSE_FILES[@]}" --profile full up -d
docker compose -f "${REPO_ROOT}/infrastructure/lab-targets/compose.yml" up -d || true
docker compose "${COMPOSE_FILES[@]}" --profile full ps
