#!/bin/bash
set -euo pipefail
BACKUP_FILE="${1:?Usage: restore-db.sh <backup-sql-file>}"
CONTAINER="${POSTGRES_CONTAINER:-securepam-postgres}"
if [ ! -f "$BACKUP_FILE" ]; then
  echo "Backup file not found: $BACKUP_FILE" >&2
  exit 1
fi
PG_USER="${POSTGRES_USER:-securepam}"
PG_DB="${POSTGRES_DB:-securepam}"
docker exec -i "$CONTAINER" psql -U "$PG_USER" -d "$PG_DB" < "$BACKUP_FILE"
echo "PostgreSQL restored from $BACKUP_FILE."
