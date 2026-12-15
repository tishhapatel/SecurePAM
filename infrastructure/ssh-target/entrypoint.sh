#!/bin/sh
set -eu

ssh-keygen -A

if [ -f /etc/ssh/ssh_host_ed25519_key.pub ] && [ -d /shared_known_hosts ]; then
    PUB_KEY="$(cat /etc/ssh/ssh_host_ed25519_key.pub)"
    touch /shared_known_hosts/known_hosts
    LOCK_TMP="/shared_known_hosts/.known_hosts.ssh-target.internal.tmp"
    (
        flock -x 9
        grep -v "^ssh-target\.internal[, ]" /shared_known_hosts/known_hosts > "${LOCK_TMP}" || true
        printf 'ssh-target.internal,172.29.0.10 %s\n' "$PUB_KEY" >> "${LOCK_TMP}"
        mv -f "${LOCK_TMP}" /shared_known_hosts/known_hosts
        chmod 644 /shared_known_hosts/known_hosts
    ) 9>/shared_known_hosts/.known_hosts.lock
fi

exec /usr/sbin/sshd -D -e
