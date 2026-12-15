#!/usr/bin/env python3
"""
Idempotent fresh-clone bootstrap script for SecurePAM.

Generates local, git-ignored runtime prerequisites so a fresh clone of the
repository can start cleanly with `scripts/start-demo.ps1` without ever storing
secrets or private keys in Git:

  1. `.env` (derived from `.env.example` with strong generated secrets and
     production-hardened defaults; existing `.env` is preserved unless --force)
  2. Internal PKI CA and TLS server certificates/keys:
       - infrastructure/certs/ca.{crt,key}
       - infrastructure/openbao/tls/openbao.{crt,key}
       - infrastructure/nginx/tls/nginx.{crt,key}
  3. `infrastructure/browser-isolation/.isolation_token`

Requires `cryptography` (or runs automatically inside `securepam-backend` /
`python:3.12-slim` if invoked via Docker). Never prints generated secret values.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import secrets
import string
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def gen_secret(length: int = 32, include_symbols: bool = False) -> str:
    symbols = "._-*" if include_symbols else ""
    alphabet = string.ascii_letters + string.digits + symbols
    while True:
        val = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            val[0].isalpha()
            and any(c.islower() for c in val)
            and any(c.isupper() for c in val)
            and any(c.isdigit() for c in val)
            and (not include_symbols or any(c in symbols for c in val))
        ):
            return val


def bootstrap_env(force: bool = False) -> None:
    env_path = ROOT / ".env"
    example_path = ROOT / ".env.example"
    if env_path.exists() and not force:
        print("SKIP .env already exists (pass --force to regenerate)")
        return
    if not example_path.exists():
        raise FileNotFoundError(f"Missing template: {example_path}")

    pg_pw = gen_secret(32)
    redis_pw = gen_secret(28)
    kc_db_pw = gen_secret(24)
    kc_client_secret = gen_secret(28)
    kc_audit_secret = gen_secret(32)
    graf_pw = gen_secret(32)
    wazuh_idx_pw = gen_secret(30)
    wazuh_dash_pw = gen_secret(30)
    wazuh_api_pw = gen_secret(28, include_symbols=True)

    overrides = {
        "ENVIRONMENT": "production",
        "DEV_MODE": "false",
        "DEBUG": "false",
        "SECRET_KEY": secrets.token_hex(32),
        "BACKEND_PORT": "8001",
        "BACKEND_CORS_ORIGINS": '["http://localhost:3000","http://localhost:3002","http://localhost:5173","http://localhost","https://localhost"]',
        "POSTGRES_PASSWORD": pg_pw,
        "DATABASE_URL": f"postgresql+asyncpg://securepam:{pg_pw}@postgres:5432/securepam",
        "REDIS_PASSWORD": redis_pw,
        "REDIS_URL": f"redis://:{redis_pw}@redis:6379/0",
        "KEYCLOAK_URL": "http://localhost:8080",
        "KEYCLOAK_INTERNAL_URL": "http://keycloak:8080",
        "KEYCLOAK_DB_PASSWORD": kc_db_pw,
        "KEYCLOAK_CLIENT_SECRET": kc_client_secret,
        "KEYCLOAK_AUDIT_CLIENT_SECRET": kc_audit_secret,
        "SECRET_PROVIDER": "openbao",
        "OPENBAO_ADDR": "https://openbao:8200",
        "OPENBAO_CA_CERT": "/etc/ssl/securepam/ca.crt",
        "OPENBAO_UI_URL": "https://127.0.0.1:8200/ui/",
        "RDP_IGNORE_CERT": "false",
        "PROMETHEUS_PORT": "19090",
        "GRAFANA_ADMIN_PASSWORD": graf_pw,
        "WAZUH_ENABLED": "true",
        "WAZUH_URL": "https://wazuh.manager:55000",
        "WAZUH_USER": "wazuh-wui",
        "WAZUH_PASSWORD": wazuh_api_pw,
        "WAZUH_CA_CERT": "/etc/ssl/wazuh-certs/root-ca.pem",
        "WAZUH_INDEXER_URL": "https://wazuh.indexer:9200",
        "WAZUH_INDEXER_USER": "admin",
        "WAZUH_INDEXER_PASSWORD": wazuh_idx_pw,
        "WAZUH_DASHBOARD_USER": "kibanaserver",
        "WAZUH_DASHBOARD_PASSWORD": wazuh_dash_pw,
        "RATE_LIMIT_PER_MINUTE": "300",
        "RATE_LIMIT_AUTH_PER_MINUTE": "10",
        "RISK_WEIGHT_PRODUCTION_ASSET": "25",
        "RISK_WEIGHT_HIGH_PRIVILEGE_ROLE": "15",
        "RISK_WEIGHT_OUTSIDE_BUSINESS_HOURS": "15",
        "RISK_WEIGHT_UNKNOWN_CONTEXT": "25",
        "RISK_WEIGHT_REPEATED_AUTH_FAILURE": "35",
        "RISK_WEIGHT_UNUSUAL_ACCESS_PATTERN": "25",
        "RISK_HIGH_THRESHOLD": "55",
        "LINUX_PROD_USER": "pamprod",
        "LINUX_PROD_PASSWORD": f"Pam!{gen_secret(21)}",
        "LINUX_DEV_USER": "pamdev",
        "LINUX_DEV_PASSWORD": f"Pam!{gen_secret(21)}",
        "ADMIN_PORTAL_PASSWORD": f"Pam!{gen_secret(21)}",
        "FINANCE_PORTAL_PASSWORD": f"Pam!{gen_secret(21)}",
    }

    seen: set[str] = set()
    out_lines: list[str] = []
    for line in example_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k, _ = line.split("=", 1)
            k = k.strip()
            if k in overrides:
                out_lines.append(f"{k}={overrides[k]}")
                seen.add(k)
                continue
        out_lines.append(line)

    missing = [k for k in overrides if k not in seen]
    if missing:
        out_lines.append("")
        out_lines.append("# --- Generated by scripts/bootstrap-env-and-tls.py ---")
        for k in missing:
            out_lines.append(f"{k}={overrides[k]}")

    env_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    print(f"OK   Generated .env with {len(overrides)} hardened production settings")


def bootstrap_isolation_token(force: bool = False) -> None:
    tok_path = ROOT / "infrastructure" / "browser-isolation" / ".isolation_token"
    if tok_path.exists() and tok_path.stat().st_size > 0 and not force:
        print("SKIP .isolation_token already exists")
        return
    tok_path.parent.mkdir(parents=True, exist_ok=True)
    tok_path.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
    print("OK   Generated infrastructure/browser-isolation/.isolation_token")


def bootstrap_tls(force: bool = False) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    ca_dir = ROOT / "infrastructure" / "certs"
    bao_dir = ROOT / "infrastructure" / "openbao" / "tls"
    ngx_dir = ROOT / "infrastructure" / "nginx" / "tls"
    for d in (ca_dir, bao_dir, ngx_dir):
        d.mkdir(parents=True, exist_ok=True)

    ca_crt = ca_dir / "ca.crt"
    ca_key_file = ca_dir / "ca.key"
    bao_crt = bao_dir / "openbao.crt"
    bao_key = bao_dir / "openbao.key"
    ngx_crt = ngx_dir / "nginx.crt"
    ngx_key = ngx_dir / "nginx.key"

    if all(p.exists() for p in (ca_crt, ca_key_file, bao_crt, bao_key, ngx_crt, ngx_key)) and not force:
        print("SKIP Internal PKI TLS certificates already exist")
        return

    now = datetime.datetime.now(datetime.timezone.utc)

    def make_key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    if ca_crt.exists() and ca_key_file.exists() and not force:
        ca_key = serialization.load_pem_private_key(ca_key_file.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    else:
        ca_key = make_key()
        ca_name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecurePAM Internal PKI"),
                x509.NameAttribute(NameOID.COMMON_NAME, "SecurePAM Root CA"),
            ]
        )
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        ca_crt.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        ca_key_file.write_bytes(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    def issue(out_dir: Path, stem: str, cn: str, dns_names: list[str], ip_addrs: list[str]) -> None:
        key = make_key()
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecurePAM"),
                x509.NameAttribute(NameOID.COMMON_NAME, cn),
            ]
        )
        sans = [x509.DNSName(d) for d in dns_names] + [
            x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_addrs
        ]
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (out_dir / f"{stem}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (out_dir / f"{stem}.key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    issue(bao_dir, "openbao", "openbao", ["openbao", "vault", "localhost"], ["127.0.0.1"])
    issue(ngx_dir, "nginx", "localhost", ["localhost", "nginx", "securepam.local"], ["127.0.0.1"])
    print("OK   Generated internal PKI CA + OpenBao TLS + NGINX TLS certificates")


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap local SecurePAM .env, TLS PKI, and isolation token.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing .env, certificates, and token")
    args = parser.parse_args()
    bootstrap_env(force=args.force)
    bootstrap_isolation_token(force=args.force)
    bootstrap_tls(force=args.force)


if __name__ == "__main__":
    main()
