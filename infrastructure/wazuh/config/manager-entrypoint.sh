#!/bin/sh
# Custom entrypoint wrapper for wazuh-manager:4.9.2 that guarantees:
# 1. Default /var/ossec/etc files (including ossec.conf) are initialized if missing.
# 2. SecurePAM custom decoder, rules (100100-100112), and localfile config are installed.
# 3. /data/logs/securepam-siem.json (<localfile><log_format>json</log_format>)
#    is present in /var/ossec/etc/ossec.conf on both fresh init and restarts.

set -eu

CONF="/var/ossec/etc/ossec.conf"
PERM_ETC="/var/ossec/data_tmp/permanent/var/ossec/etc"
SRC_DIR="/opt/securepam-wazuh"
BLOCK='  <!-- SecurePAM SIEM JSON Ingestion -->
  <localfile>
    <log_format>json</log_format>
    <location>/data/logs/securepam-siem.json</location>
  </localfile>'

ensure_etc_defaults() {
  if [ ! -f "$CONF" ] && [ -d "$PERM_ETC" ]; then
    cp -an "$PERM_ETC/." /var/ossec/etc/
  fi
}

install_securepam_assets() {
  if [ -d "$SRC_DIR" ] && [ -d /var/ossec/etc ]; then
    mkdir -p /var/ossec/etc/decoders /var/ossec/etc/rules
    if [ -f "$SRC_DIR/securepam_decoder.xml" ]; then
      cp -f "$SRC_DIR/securepam_decoder.xml" /var/ossec/etc/decoders/securepam_decoder.xml
      chmod 660 /var/ossec/etc/decoders/securepam_decoder.xml || true
    fi
    if [ -f "$SRC_DIR/securepam_rules.xml" ]; then
      cp -f "$SRC_DIR/securepam_rules.xml" /var/ossec/etc/rules/securepam_rules.xml
      chmod 660 /var/ossec/etc/rules/securepam_rules.xml || true
    fi
    if [ -f "$SRC_DIR/localfile_securepam.conf" ]; then
      cp -f "$SRC_DIR/localfile_securepam.conf" /var/ossec/etc/localfile_securepam.conf
    fi
    if id wazuh >/dev/null 2>&1; then
      chown wazuh:wazuh /var/ossec/etc/decoders/securepam_decoder.xml /var/ossec/etc/rules/securepam_rules.xml 2>/dev/null || true
    fi
  fi
  if [ -f /etc/ssl/wazuh-certs/wazuh.manager.pem ] && [ -f /etc/ssl/wazuh-certs/wazuh.manager-key.pem ]; then
    mkdir -p /var/ossec/api/configuration/ssl
    cp -f /etc/ssl/wazuh-certs/wazuh.manager.pem /var/ossec/api/configuration/ssl/server.crt
    cp -f /etc/ssl/wazuh-certs/wazuh.manager-key.pem /var/ossec/api/configuration/ssl/server.key
    chmod 400 /var/ossec/api/configuration/ssl/server.crt /var/ossec/api/configuration/ssl/server.key || true
    if id wazuh >/dev/null 2>&1; then
      chown wazuh:wazuh /var/ossec/api/configuration/ssl/server.crt /var/ossec/api/configuration/ssl/server.key 2>/dev/null || true
    fi
  fi
}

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

ensure_etc_defaults
install_securepam_assets
inject_localfile || true

# Background watcher for first-boot creation / reload during /init
(
  i=0
  while [ "$i" -lt 90 ]; do
    if [ -f "$CONF" ]; then
      install_securepam_assets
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
