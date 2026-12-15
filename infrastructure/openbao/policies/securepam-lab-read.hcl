# Additional least-privilege read-only policy for provisioned Linux targets and internal portals.
path "secret/data/securepam/assets/linux-prod" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/linux-dev" {
  capabilities = ["read"]
}

path "secret/data/securepam/applications/internal-admin-portal" {
  capabilities = ["read"]
}

path "secret/data/securepam/applications/sensitive-finance-portal" {
  capabilities = ["read"]
}

path "secret/data/securepam/applications/wazuh-dashboard" {
  capabilities = ["read"]
}
