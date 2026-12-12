#!/bin/bash
set -euo pipefail
CONTAINER="${PG_CONTAINER:-securepam-postgres}"
OUT_DIR="${1:-./backups/postgres}"
mkdir -p "$OUT_DIR"
TS="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="$OUT_DIR/securepam-db-$TS.sql"
docker exec "$CONTAINER" pg_dump -U "${POSTGRES_USER:-securepam}" -d "${POSTGRES_DB:-securepam}" --clean --if-exists > "$OUT_FILE"
echo "PostgreSQL backup saved to $OUT_FILE"
