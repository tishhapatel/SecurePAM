#!/bin/bash
set -euo pipefail
BACKUP_FILE="${1:?Usage: restore-openbao.sh <backup-json-file>}"
CONTAINER="${OPENBAO_CONTAINER:-securepam-openbao}"
if [ ! -f "$BACKUP_FILE" ]; then
  echo "Backup file not found: $BACKUP_FILE" >&2
  exit 1
fi
if [ -z "${BAO_TOKEN:-}" ]; then
  echo "Set BAO_TOKEN before running restore-openbao.sh" >&2
  exit 1
fi
python3 - "$BACKUP_FILE" "$CONTAINER" <<'PY'
import json, subprocess, sys
src, container = sys.argv[1], sys.argv[2]
data = json.load(open(src, encoding="utf-8"))
count = 0
for k, v in data.items():
    payload = v.get("data", {}).get("data", v) if isinstance(v, dict) else {}
    res = subprocess.run(
        ["docker", "exec", "-i", "-e", "BAO_ADDR=http://127.0.0.1:8200", "-e", f"BAO_TOKEN={__import__('os').environ['BAO_TOKEN']}",
         container, "bao", "kv", "put", f"secret/securepam/assets/{k}", "-"],
        input=json.dumps(payload), text=True, check=False
    )
    if res.returncode != 0:
        sys.exit(res.returncode)
    count += 1
print(f"Restored {count} OpenBao secret(s) from {src}.")
PY
