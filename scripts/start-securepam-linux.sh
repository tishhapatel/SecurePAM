#!/usr/bin/env bash
# Ubuntu / Linux Docker Compose launcher for SecurePAM (Phases 1-17).
# Usage:
#   ./scripts/start-securepam-linux.sh                # start core + identity-vault + remote-access + web-access + observability
#   ./scripts/start-securepam-linux.sh --with-wazuh   # include Wazuh SIEM Manager/Indexer/Dashboard overlay
#   ./scripts/start-securepam-linux.sh --dry-run      # validate environment & print compose command only
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WITH_WAZUH=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --with-wazuh) WITH_WAZUH=1 ;;
    --dry-run) DRY_RUN=1 ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

python3 scripts/validate-env.py

COMPOSE_CMD=(docker compose -f docker-compose.yml)
if [ "$WITH_WAZUH" -eq 1 ]; then
  COMPOSE_CMD+=(-f infrastructure/wazuh/docker-compose.wazuh.yml --profile full)
else
  COMPOSE_CMD+=(--profile identity-vault --profile remote-access --profile web-access --profile observability)
fi
COMPOSE_CMD+=(up -d)

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] Would execute: ${COMPOSE_CMD[*]}"
  docker compose config --quiet
  echo "OK: docker-compose.yml syntax verified."
  exit 0
fi

"${COMPOSE_CMD[@]}"
docker compose ps
