#!/bin/bash
set -e
if ! id ubuntu >/dev/null 2>&1; then
    groupadd --gid 1020 ubuntu
    useradd --shell /bin/bash --uid 1020 --gid 1020 --groups sudo --create-home --home-dir /home/ubuntu ubuntu
fi
if [ -s /run/secrets/lab_rdp_password ]; then
    PASS="$(tr -d '\r\n' < /run/secrets/lab_rdp_password)"
    printf 'ubuntu:%s\n' "$PASS" | chpasswd
fi
rm -f /var/run/xrdp/xrdp-sesman.pid /var/run/xrdp/xrdp.pid
/usr/sbin/xrdp-sesman
exec /usr/sbin/xrdp --nodaemon
