<#
.SYNOPSIS
    Generate local TLS certificates for SecurePAM HTTPS origins (pam/auth/proxy.securepam.test + localhost).
.DESCRIPTION
    Uses mkcert when installed (for automatic local trust store integration), or falls back to
    OpenSSL / Python cryptography generating a local CA and SAN server certificate in infrastructure/nginx/certs/.
#>
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$CertDir = Join-Path $RepoRoot "infrastructure\nginx\certs"
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

$CertFile = Join-Path $CertDir "securepam.crt"
$KeyFile = Join-Path $CertDir "securepam.key"
$CaFile = Join-Path $CertDir "securepam-local-ca.crt"

if (-not $Force -and (Test-Path $CertFile) -and (Test-Path $KeyFile)) {
    Write-Host "[certs] TLS certificates already exist in $CertDir (use -Force to regenerate)." -ForegroundColor Green
    exit 0
}

$mkcert = Get-Command mkcert -ErrorAction SilentlyContinue
if ($mkcert) {
    & mkcert -cert-file $CertFile -key-file $KeyFile `
        pam.securepam.test auth.securepam.test proxy.securepam.test localhost 127.0.0.1 ::1
    Write-Host "[certs] Generated mkcert-trusted certificates in $CertDir" -ForegroundColor Green
    exit 0
}

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if ($openssl) {
    $cfg = Join-Path $CertDir "san.cnf"
    @"
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
CN = pam.securepam.test
O = SecurePAM Local Lab

[v3_req]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = pam.securepam.test
DNS.2 = auth.securepam.test
DNS.3 = proxy.securepam.test
DNS.4 = localhost
IP.1 = 127.0.0.1
"@ | Set-Content -Path $cfg -Encoding ascii

    & $openssl.Source req -x509 -nodes -days 365 -newkey rsa:2048 `
        -keyout $KeyFile -out $CertFile -config $cfg 2>$null
    Copy-Item $CertFile $CaFile -Force
    Remove-Item $cfg -Force
    Write-Host "[certs] Generated OpenSSL SAN certificate in $CertDir (install mkcert for automatic browser trust)." -ForegroundColor Yellow
    exit 0
}

# Pure Python/cryptography or .NET fallback
$pyCheck = & python -c "import cryptography; print('ok')" 2>$null
if ($pyCheck -eq "ok") {
    & python -c @"
import datetime, ipaddress
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, 'pam.securepam.test'),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'SecurePAM Local Lab'),
])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName('pam.securepam.test'),
            x509.DNSName('auth.securepam.test'),
            x509.DNSName('proxy.securepam.test'),
            x509.DNSName('localhost'),
            x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')),
        ]),
        critical=False,
    )
    .sign(key, hashes.SHA256())
)
Path(r'$KeyFile').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
pem = cert.public_bytes(serialization.Encoding.PEM)
Path(r'$CertFile').write_bytes(pem)
Path(r'$CaFile').write_bytes(pem)
"@
    Write-Host "[certs] Generated SAN TLS certificate in $CertDir via Python cryptography." -ForegroundColor Yellow
    exit 0
}

# Native PowerShell New-SelfSignedCertificate fallback (when cryptography isn't installed on host)
$opensslGit = "C:\Program Files\Git\usr\bin\openssl.exe"
if (Test-Path $opensslGit) {
    $cfg = Join-Path $CertDir "san.cnf"
    @"
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn
[dn]
CN = pam.securepam.test
O = SecurePAM Local Lab
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = pam.securepam.test
DNS.2 = auth.securepam.test
DNS.3 = proxy.securepam.test
DNS.4 = localhost
IP.1 = 127.0.0.1
"@ | Set-Content -Path $cfg -Encoding ascii
    & $opensslGit req -x509 -nodes -days 365 -newkey rsa:2048 -keyout $KeyFile -out $CertFile -config $cfg 2>$null
    Copy-Item $CertFile $CaFile -Force
    Remove-Item $cfg -Force
    Write-Host "[certs] Generated SAN TLS certificate in $CertDir via Git OpenSSL." -ForegroundColor Yellow
    exit 0
}

Write-Host "[certs] Install mkcert (https://github.com/FiloSottile/mkcert) or openssl to generate local TLS certificates." -ForegroundColor Red
exit 1
