#!/usr/bin/env bash
set -euo pipefail

if [[ -s /run/secrets/lab_rdp_password ]]; then
  RDP_PASS="$(cat /run/secrets/lab_rdp_password)"
  echo "ubuntu:${RDP_PASS}" | chpasswd
  unset RDP_PASS
fi

exec /usr/bin/entrypoint "$@"
