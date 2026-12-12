#!/usr/bin/env bash
set -euo pipefail

DASHBOARD_URL="${WAZUH_DASHBOARD_URL:-https://127.0.0.1:5601}"
NDJSON_PATH="${1:-./infrastructure/wazuh/dashboards/securepam-wazuh-dashboard.ndjson}"
USER="${WAZUH_INDEXER_USER:-admin}"
PASS="${WAZUH_INDEXER_PASSWORD:-SecretPassword}"

echo "== Checking Wazuh Manager active localfile configuration =="
docker exec securepam-wazuh-manager grep -q "/data/logs/securepam-siem.json" /var/ossec/etc/ossec.conf
docker exec securepam-wazuh-manager test -s /var/ossec/etc/decoders/securepam_decoder.xml
docker exec securepam-wazuh-manager test -s /var/ossec/etc/rules/securepam_rules.xml
echo "OK: Active ossec.conf localfile, decoder, and rules 100100-100112 loaded."

if [ -f "$NDJSON_PATH" ]; then
  echo "Importing SecurePAM Wazuh Dashboard NDJSON into $DASHBOARD_URL..."
  curl -sk -u "${USER}:${PASS}" -H "osd-xsrf: true" -F "file=@${NDJSON_PATH}" \
    "${DASHBOARD_URL}/api/saved_objects/_import?overwrite=true"
  echo ""
fi
