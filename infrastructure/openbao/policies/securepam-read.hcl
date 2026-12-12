# Least-privilege policy for the SecurePAM application reader identity (KV v2, mount "secret").
# Read only on explicitly registered asset/application paths + self-renewal for short-lived AppRole tokens.

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/win11-lab" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/kali" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/ssh-lab" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/lab-desktop" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/lab-web" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/wazuh-dashboard" {
  capabilities = ["read"]
}
