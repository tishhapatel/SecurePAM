#!/usr/bin/env bash
# Generate local TLS certificates for SecurePAM HTTPS origins (pam/auth/proxy.securepam.test + localhost).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERT_DIR="${REPO_ROOT}/infrastructure/nginx/certs"
mkdir -p "$CERT_DIR"

CERT_FILE="${CERT_DIR}/securepam.crt"
KEY_FILE="${CERT_DIR}/securepam.key"

if [[ "${FORCE:-0}" != "1" && -s "$CERT_FILE" && -s "$KEY_FILE" ]]; then
  echo "[certs] TLS certificates already exist in ${CERT_DIR}"
  exit 0
fi

if command -v mkcert >/dev/null 2>&1; then
  mkcert -cert-file "$CERT_FILE" -key-file "$KEY_FILE" \
    pam.securepam.test auth.securepam.test proxy.securepam.test localhost 127.0.0.1 ::1
  chmod 600 "$KEY_FILE"
  echo "[certs] Generated mkcert-trusted certificates in ${CERT_DIR}"
  exit 0
fi

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$KEY_FILE" -out "$CERT_FILE" \
  -subj "/CN=pam.securepam.test/O=SecurePAM Local Lab" \
  -addext "subjectAltName=DNS:pam.securepam.test,DNS:auth.securepam.test,DNS:proxy.securepam.test,DNS:localhost,IP:127.0.0.1"
chmod 600 "$KEY_FILE"
echo "[certs] Generated OpenSSL SAN certificate in ${CERT_DIR}"
