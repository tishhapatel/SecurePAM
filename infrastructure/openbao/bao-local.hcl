# Persistent file-backed OpenBao configuration for single-node Docker lab deployments.
# Secrets, KV history, policies, and tokens persist across container restarts in openbao_data.
ui = true
disable_mlock = true
api_addr = "http://openbao:8200"

storage "file" {
  path = "/openbao/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

default_lease_ttl = "24h"
max_lease_ttl     = "720h"
