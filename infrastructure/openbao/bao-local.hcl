# Persistent integrated Raft OpenBao configuration for single-node Docker lab deployments.
# Secrets, KV v2 history, policies, and AppRoles persist across container restarts in openbao_data.
ui = true
disable_mlock = true
api_addr = "http://openbao:8200"
cluster_addr = "http://127.0.0.1:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "openbao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}

default_lease_ttl = "24h"
max_lease_ttl     = "720h"
