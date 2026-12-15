#!/bin/bash
set -euo pipefail

TARGET_USER="${TARGET_USER:-pamlab}"
TARGET_PASSWORD="${TARGET_PASSWORD:?TARGET_PASSWORD must be set}"
TARGET_HOSTNAME="${TARGET_HOSTNAME:-$(hostname)}"
TARGET_IP="${TARGET_IP:-}"
TARGET_SUDO="${TARGET_SUDO:-false}"
WAZUH_MANAGER_HOST="${WAZUH_MANAGER_HOST:-wazuh.manager}"

# Create dedicated non-root demonstration account idempotently
if ! id "${TARGET_USER}" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "${TARGET_USER}"
fi
echo "${TARGET_USER}:${TARGET_PASSWORD}" | chpasswd

if [ "${TARGET_SUDO}" = "true" ]; then
    # Limited harmless diagnostic sudo permissions only (no unrestricted root shell)
    printf '%s ALL=(root) NOPASSWD: /usr/bin/systemctl status *, /usr/bin/uptime, /usr/bin/whoami, /bin/cat /var/log/auth.log\n' "${TARGET_USER}" > "/etc/sudoers.d/securepam-${TARGET_USER}"
    chmod 0440 "/etc/sudoers.d/securepam-${TARGET_USER}"
fi

# Restrict SSH login strictly to the dedicated demonstration user
if ! grep -q "^AllowUsers ${TARGET_USER}$" /etc/ssh/sshd_config; then
    sed -i '/^AllowUsers /d' /etc/ssh/sshd_config
    echo "AllowUsers ${TARGET_USER}" >> /etc/ssh/sshd_config
fi

# Persistent SSH host keys across container restarts
mkdir -p /etc/ssh/host_keys
if [ ! -f /etc/ssh/host_keys/ssh_host_ed25519_key ]; then
    ssh-keygen -t ed25519 -N "" -f /etc/ssh/host_keys/ssh_host_ed25519_key >/dev/null
    ssh-keygen -t rsa -b 3072 -N "" -f /etc/ssh/host_keys/ssh_host_rsa_key >/dev/null
    ssh-keygen -t ecdsa -N "" -f /etc/ssh/host_keys/ssh_host_ecdsa_key >/dev/null
fi
cp -f /etc/ssh/host_keys/ssh_host_* /etc/ssh/
chmod 600 /etc/ssh/ssh_host_*_key
chmod 644 /etc/ssh/ssh_host_*_key.pub

# Register real ed25519 host key into shared known_hosts without removing sibling targets
if [ -f /etc/ssh/ssh_host_ed25519_key.pub ] && [ -d /shared_known_hosts ]; then
    PUB_KEY="$(cat /etc/ssh/ssh_host_ed25519_key.pub)"
    HOST_ENTRY="${TARGET_HOSTNAME}"
    if [ -n "${TARGET_IP}" ]; then
        HOST_ENTRY="${TARGET_HOSTNAME},${TARGET_IP}"
    fi
    touch /shared_known_hosts/known_hosts
    LOCK_TMP="/shared_known_hosts/.known_hosts.${TARGET_HOSTNAME}.tmp"
    (
        flock -x 9
        grep -v "^${TARGET_HOSTNAME}[, ]" /shared_known_hosts/known_hosts > "${LOCK_TMP}" || true
        printf '%s %s\n' "${HOST_ENTRY}" "${PUB_KEY}" >> "${LOCK_TMP}"
        mv -f "${LOCK_TMP}" /shared_known_hosts/known_hosts
        chmod 644 /shared_known_hosts/known_hosts
    ) 9>/shared_known_hosts/.known_hosts.lock
fi

# Start rsyslog for real /var/log/auth.log PAM SSH session telemetry
rsyslogd || true
touch /var/log/auth.log /var/log/syslog

# Configure & enroll Wazuh HIDS agent with wazuh.manager if reachable
if [ -x /var/ossec/bin/wazuh-control ] && [ -f /var/ossec/etc/ossec.conf ]; then
    sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER_HOST}</address>|g" /var/ossec/etc/ossec.conf
    if ! grep -q "/var/log/auth.log" /var/ossec/etc/ossec.conf; then
        awk '
          /<\/ossec_config>/ && !done {
            print "  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>"
            print "  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location></localfile>"
            done=1
          }
          { print }
        ' /var/ossec/etc/ossec.conf > /var/ossec/etc/ossec.conf.tmp && mv /var/ossec/etc/ossec.conf.tmp /var/ossec/etc/ossec.conf
    fi
    if [ ! -s /var/ossec/etc/client.keys ]; then
        /var/ossec/bin/agent-auth -m "${WAZUH_MANAGER_HOST}" -A "${TARGET_HOSTNAME}" >/tmp/wazuh-enroll.log 2>&1 || true
    fi
    /var/ossec/bin/wazuh-control start >/tmp/wazuh-agent.log 2>&1 || true
fi

exec /usr/sbin/sshd -D -e
