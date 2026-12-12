#!/bin/sh
set -eu

ssh-keygen -A

if [ -f /etc/ssh/ssh_host_ed25519_key.pub ]; then
    PUB_KEY="$(cat /etc/ssh/ssh_host_ed25519_key.pub)"
    printf 'ssh-target.internal,172.29.0.10 %s\n' "$PUB_KEY" > /shared_known_hosts/known_hosts
    chmod 644 /shared_known_hosts/known_hosts
fi

exec /usr/sbin/sshd -D -e
