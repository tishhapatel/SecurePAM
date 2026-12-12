#!/bin/bash
# Harden an Ubuntu/Linux server target for SecurePAM SSH gateway-only access and auditd telemetry.
# Run as root on the target Linux host ONLY (requires operator approval).
set -euo pipefail

GATEWAY_CIDR="${1:-172.29.0.0/24}"
PAM_USER="${2:-pamuser}"

echo "== Configuring OpenSSH, auditd EXECVE logging, and firewall ($GATEWAY_CIDR) =="
id "$PAM_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$PAM_USER"

mkdir -p /etc/ssh/sshd_config.d
cat >/etc/ssh/sshd_config.d/securepam.conf <<EOF
PermitRootLogin no
PasswordAuthentication yes
PubkeyAuthentication yes
AllowUsers ${PAM_USER}
EOF

if command -v auditctl >/dev/null 2>&1 || command -v apt-get >/dev/null 2>&1; then
  mkdir -p /etc/audit/rules.d
  cat >/etc/audit/rules.d/securepam.rules <<EOF
-a always,exit -F arch=b64 -S execve -k securepam_exec
-w /etc/passwd -p wa -k securepam_identity
-w /etc/sudoers -p wa -k securepam_priv_esc
EOF
  (systemctl restart auditd || service auditd restart || true) 2>/dev/null
fi

if command -v ufw >/dev/null 2>&1; then
  ufw allow from "$GATEWAY_CIDR" to any port 22 proto tcp
fi

(systemctl reload ssh || systemctl reload sshd || service ssh reload || true) 2>/dev/null
echo "Host key fingerprint (copy to SecurePAM known_hosts):"
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub || true
