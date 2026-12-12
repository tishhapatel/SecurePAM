#!/bin/bash
set -euo pipefail
CONTAINER="${OPENBAO_CONTAINER:-securepam-openbao}"
OUT_DIR="${1:-./backups/openbao}"
if [ -z "${BAO_TOKEN:-}" ]; then
  echo "Set BAO_TOKEN before running backup-openbao.sh" >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
TS="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="$OUT_DIR/openbao-kv-$TS.json"
umask 077
echo "{" > "$OUT_FILE"
FIRST=1
for k in ssh-lab win11-lab kali; do
  if DATA="$(docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$BAO_TOKEN" "$CONTAINER" bao kv get -format=json "secret/securepam/assets/$k" 2>/dev/null)"; then
    [ "$FIRST" -eq 0 ] && echo "," >> "$OUT_FILE"
    printf '  "%s": %s' "$k" "$DATA" >> "$OUT_FILE"
    FIRST=0
  fi
done
echo "" >> "$OUT_FILE"
echo "}" >> "$OUT_FILE"
echo "Backed up OpenBao secrets to $OUT_FILE (mode 0600)."
