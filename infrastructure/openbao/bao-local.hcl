# Persistent file-backed OpenBao configuration with internal TLS PKI.
# Secrets, KV history, policies, and tokens persist across container restarts in openbao_data.
ui = true
disable_mlock = true
api_addr = "https://openbao:8200"
cluster_addr = "https://openbao:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "openbao-1"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/openbao/tls/openbao.crt"
  tls_key_file  = "/openbao/tls/openbao.key"
}

default_lease_ttl = "24h"
max_lease_ttl     = "720h"

audit "file" "local" {
  description = "SecurePAM persistent vault audit log"
  options = {
    file_path = "/openbao/logs/audit.log"
    log_raw   = "false"
  }
}
