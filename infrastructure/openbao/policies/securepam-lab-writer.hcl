path "secret/data/securepam/assets/linux-prod" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/linux-dev" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/applications/internal-admin-portal" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/applications/sensitive-finance-portal" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/applications/wazuh-dashboard" {
  capabilities = ["create", "update"]
}
