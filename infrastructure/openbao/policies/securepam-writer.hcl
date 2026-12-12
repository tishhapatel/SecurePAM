# Least-privilege policy for the SecurePAM credential writer/rotation identity (KV v2, mount "secret").
# Create/update only on registered paths + self-renewal for short-lived AppRole tokens (no read).

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "secret/data/securepam/assets/win11-lab" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/kali" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/ssh-lab" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/lab-desktop" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/lab-web" {
  capabilities = ["create", "update"]
}

path "secret/data/securepam/assets/wazuh-dashboard" {
  capabilities = ["create", "update"]
}
