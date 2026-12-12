#!/bin/sh
# Custom entrypoint wrapper for wazuh-manager:4.9.2 that guarantees:
#  1. Default /var/ossec/etc files exist (non-destructive restore if missing)
#  2. SecurePAM custom decoder & rules are installed in /var/ossec/etc/{decoders,rules}
#  3. /data/logs/securepam-siem.json (<localfile><log_format>json</log_format>)
#     is injected into /var/ossec/etc/ossec.conf on both fresh init and restarts.

set -eu

CONF="/var/ossec/etc/ossec.conf"
BLOCK='  <!-- SecurePAM SIEM JSON Ingestion -->
  <localfile>
    <log_format>json</log_format>
    <location>/data/logs/securepam-siem.json</location>
  </localfile>'

# If /var/ossec/etc was partially initialized without ossec.conf, seed defaults without clobbering existing files
if [ ! -f "$CONF" ] && [ -d /var/ossec/data_tmp/permanent/var/ossec/etc ]; then
  cp -rn /var/ossec/data_tmp/permanent/var/ossec/etc/. /var/ossec/etc/ 2>/dev/null || true
fi

install_securepam_assets() {
  changed=0
  if [ -f /etc/securepam-wazuh/securepam_decoder.xml ] && [ -d /var/ossec/etc/decoders ]; then
    cp /etc/securepam-wazuh/securepam_decoder.xml /var/ossec/etc/decoders/securepam_decoder.xml
    chown root:wazuh /var/ossec/etc/decoders/securepam_decoder.xml 2>/dev/null || true
    chmod 640 /var/ossec/etc/decoders/securepam_decoder.xml 2>/dev/null || true
    changed=1
  fi
  if [ -f /etc/securepam-wazuh/securepam_rules.xml ] && [ -d /var/ossec/etc/rules ]; then
    cp /etc/securepam-wazuh/securepam_rules.xml /var/ossec/etc/rules/securepam_rules.xml
    chown root:wazuh /var/ossec/etc/rules/securepam_rules.xml 2>/dev/null || true
    chmod 640 /var/ossec/etc/rules/securepam_rules.xml 2>/dev/null || true
    changed=1
  fi
  if [ -f "$CONF" ] && ! grep -q "/data/logs/securepam-siem.json" "$CONF"; then
    tmp="${CONF}.tmp.$$"
    awk -v blk="$BLOCK" '
      /<\/ossec_config>/ && !done {
        print blk
        done=1
      }
      { print }
    ' "$CONF" > "$tmp" && mv "$tmp" "$CONF"
    changed=1
  fi
  if [ -f /etc/ssl/wazuh-certs/wazuh.manager.pem ] && [ -d /var/ossec/api/configuration/ssl ]; then
    cp /etc/ssl/wazuh-certs/wazuh.manager.pem /var/ossec/api/configuration/ssl/server.crt
    cp /etc/ssl/wazuh-certs/wazuh.manager-key.pem /var/ossec/api/configuration/ssl/server.key
    chown wazuh:wazuh /var/ossec/api/configuration/ssl/server.* 2>/dev/null || true
    chmod 640 /var/ossec/api/configuration/ssl/server.* 2>/dev/null || true
    changed=1
  fi
  [ "$changed" -eq 1 ]
}

install_securepam_assets || true

(
  i=0
  while [ "$i" -lt 90 ]; do
    if [ -f "$CONF" ] && [ -d /var/ossec/etc/rules ]; then
      if install_securepam_assets; then
        /var/ossec/bin/wazuh-control reload >/dev/null 2>&1 || true
      fi
      break
    fi
    i=$((i + 1))
    sleep 2
  done
) &

exec /init
