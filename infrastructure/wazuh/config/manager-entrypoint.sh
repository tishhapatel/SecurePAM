#!/bin/sh
# Custom entrypoint wrapper for wazuh-manager:4.9.2 that guarantees
# /data/logs/securepam-siem.json (<localfile><log_format>json</log_format>)
# is actually present in /var/ossec/etc/ossec.conf on both fresh init and restarts.

set -eu

CONF="/var/ossec/etc/ossec.conf"
BLOCK='  <!-- SecurePAM SIEM JSON Ingestion -->
  <localfile>
    <log_format>json</log_format>
    <location>/data/logs/securepam-siem.json</location>
  </localfile>'

inject_localfile() {
  if [ -f "$CONF" ] && ! grep -q "/data/logs/securepam-siem.json" "$CONF"; then
    tmp="${CONF}.tmp.$$"
    awk -v blk="$BLOCK" '
      /<\/ossec_config>/ && !done {
        print blk
        done=1
      }
      { print }
    ' "$CONF" > "$tmp" && mv "$tmp" "$CONF"
    return 0
  fi
  return 1
}

# Pre-inject if /var/ossec/etc/ossec.conf already exists on persistent volume
inject_localfile || true

# Background watcher for first-boot creation during /init
(
  i=0
  while [ "$i" -lt 90 ]; do
    if [ -f "$CONF" ]; then
      if inject_localfile; then
        /var/ossec/bin/wazuh-control reload >/dev/null 2>&1 || true
      fi
      break
    fi
    i=$((i + 1))
    sleep 2
  done
) &

exec /init
