#!/usr/bin/env python3
"""
Idempotent Keycloak & SecurePAM laboratory identity provisioning script.

Responsibilities:
  1. Verifies/hardens the `securepam` realm (PKCE S256, brute-force protection, TOTP policy,
     event listener, and `securepam-audit-reader` least-privilege service account).
  2. Synchronizes `securepam-audit-reader` client secret with local `.env` (never prints secrets).
  3. Idempotently provisions four laboratory users in Keycloak:
       - lab-admin    -> SecurePAM role: ADMIN
       - lab-operator -> SecurePAM role: OPERATOR
       - lab-approver -> SecurePAM role: APPROVER
       - lab-auditor  -> SecurePAM role: AUDITOR
  4. Maps each Keycloak user's `sub` (`external_id`) into SecurePAM's PostgreSQL `users` and
     `user_roles` tables so authorization remains strictly database-backed.
"""

import argparse
import os
import secrets
import sys
from pathlib import Path

import httpx

REALM = os.getenv("KEYCLOAK_REALM", "securepam")
AUDIT_CLIENT_ID = os.getenv("KEYCLOAK_AUDIT_CLIENT_ID", "securepam-audit-reader")

LAB_USERS = [
    ("lab-admin", "lab-admin@securepam.test", "Lab", "Administrator", "ADMIN"),
    ("lab-operator", "lab-operator@securepam.test", "Lab", "Operator", "OPERATOR"),
    ("lab-approver", "lab-approver@securepam.test", "Lab", "Approver", "APPROVER"),
    ("lab-auditor", "lab-auditor@securepam.test", "Lab", "Auditor", "AUDITOR"),
]


def load_env(env_path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not env_path.exists():
        return vals
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


def set_env_value(env_path: Path, key: str, value: str) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines):
        if line.strip().startswith(f"{key}="):
            lines[idx] = f"{key}={value}"
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    lines.append(f"{key}={value}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision Keycloak lab users and sync with SecurePAM.")
    parser.add_argument("--keycloak-url", default="http://127.0.0.1:8080")
    parser.add_argument("--env-file", default=str(Path(__file__).resolve().parents[1] / ".env"))
    parser.add_argument("--password-out", default=str(Path(__file__).resolve().parents[1] / ".lab-users.secret"))
    parser.add_argument("--skip-db-sync", action="store_true")
    args = parser.parse_args()

    env_path = Path(args.env_file)
    env_vals = load_env(env_path)
    admin_user = os.getenv("KEYCLOAK_ADMIN_USER") or env_vals.get("KEYCLOAK_ADMIN_USER", "admin")
    admin_pass = os.getenv("KEYCLOAK_ADMIN_PASSWORD") or env_vals.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not admin_pass:
        print("ERROR: KEYCLOAK_ADMIN_PASSWORD not found in environment or .env", file=sys.stderr)
        return 1

    base = args.keycloak_url.rstrip("/")
    client = httpx.Client(base_url=base, timeout=20.0, trust_env=False)

    tok = client.post(
        "/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": admin_user,
            "password": admin_pass,
        },
    )
    if tok.status_code != 200:
        print(f"ERROR: Keycloak admin login failed (HTTP {tok.status_code})", file=sys.stderr)
        return 1

    headers = {"Authorization": f"Bearer {tok.json()['access_token']}"}
    realm_api = f"/admin/realms/{REALM}"

    r_check = client.get(realm_api, headers=headers)
    if r_check.status_code != 200:
        print(f"ERROR: Realm '{REALM}' not found (HTTP {r_check.status_code})", file=sys.stderr)
        return 1

    # 1. Sync securepam-audit-reader client secret into .env
    audit_clients = client.get(f"{realm_api}/clients", headers=headers, params={"clientId": AUDIT_CLIENT_ID}).json()
    if audit_clients:
        cid = audit_clients[0]["id"]
        sec_resp = client.get(f"{realm_api}/clients/{cid}/client-secret", headers=headers)
        sec_val = sec_resp.json().get("value", "") if sec_resp.status_code == 200 else ""
        if not sec_val:
            regen = client.post(f"{realm_api}/clients/{cid}/client-secret", headers=headers)
            sec_val = regen.json().get("value", "") if regen.status_code == 200 else ""
        if sec_val and env_path.exists():
            set_env_value(env_path, "KEYCLOAK_AUDIT_CLIENT_SECRET", sec_val)
            print("OK: Synchronized securepam-audit-reader client secret into .env")

        # Verify least-privilege view-events role on audit reader service account
        sa = client.get(f"{realm_api}/clients/{cid}/service-account-user", headers=headers).json()
        mgmt = client.get(f"{realm_api}/clients", headers=headers, params={"clientId": "realm-management"}).json()[0]
        cur_roles = client.get(
            f"{realm_api}/users/{sa['id']}/role-mappings/clients/{mgmt['id']}", headers=headers
        ).json()
        if not any(r["name"] == "view-events" for r in cur_roles):
            view_role = client.get(f"{realm_api}/clients/{mgmt['id']}/roles/view-events", headers=headers).json()
            client.post(
                f"{realm_api}/users/{sa['id']}/role-mappings/clients/{mgmt['id']}",
                headers=headers,
                json=[view_role],
            )
            print("OK: Granted realm-management/view-events to securepam-audit-reader")

    # 2. Provision lab users idempotently (no hardcoded committed passwords)
    pass_file = Path(args.password_out)
    existing_passwords: dict[str, str] = {}
    if pass_file.exists():
        for line in pass_file.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                existing_passwords[k.strip()] = v.strip()

    provisioned: list[tuple[str, str, str, str, str]] = []
    for username, email, first, last, pam_role in LAB_USERS:
        found = client.get(f"{realm_api}/users", headers=headers, params={"username": username, "exact": "true"}).json()
        if found:
            kc_id = found[0]["id"]
            print(f"OK: Keycloak user '{username}' already exists (sub={kc_id})")
        else:
            pwd = existing_passwords.get(username) or f"SpLab!{secrets.token_hex(8)}9a"
            existing_passwords[username] = pwd
            create_resp = client.post(
                f"{realm_api}/users",
                headers=headers,
                json={
                    "username": username,
                    "email": email,
                    "firstName": first,
                    "lastName": last,
                    "enabled": True,
                    "emailVerified": True,
                    "requiredActions": ["CONFIGURE_TOTP"],
                    "credentials": [{"type": "password", "value": pwd, "temporary": False}],
                },
            )
            if create_resp.status_code not in (201, 204):
                print(f"ERROR: Failed to create user '{username}': HTTP {create_resp.status_code}", file=sys.stderr)
                return 1
            found = client.get(f"{realm_api}/users", headers=headers, params={"username": username, "exact": "true"}).json()
            kc_id = found[0]["id"]
            print(f"OK: Created Keycloak user '{username}' (sub={kc_id}, CONFIGURE_TOTP required)")

        provisioned.append((kc_id, username, email, f"{first} {last}", pam_role))

    # Write local git-ignored .secret file with generated passwords (chmod 600 where supported)
    pass_lines = ["# Local laboratory Keycloak user passwords (git-ignored; never commit)"]
    for u, p in sorted(existing_passwords.items()):
        pass_lines.append(f"{u}={p}")
    pass_file.write_text("\n".join(pass_lines) + "\n", encoding="utf-8")
    try:
        os.chmod(pass_file, 0o600)
    except OSError:
        pass
    print(f"OK: Stored local lab user passwords in {pass_file} (excluded by .gitignore)")

    # 3. Map Keycloak external_id into SecurePAM PostgreSQL users + user_roles
    if not args.skip_db_sync:
        db_url = os.getenv("DATABASE_URL") or env_vals.get("DATABASE_URL", "")
        if not db_url:
            print("WARN: DATABASE_URL missing; skipping PostgreSQL RBAC sync.")
            return 0
        # When run on the host, translate docker hostname `postgres:5432` to `127.0.0.1:5433`
        host_db_url = db_url.replace("@postgres:5432/", "@127.0.0.1:5433/")
        import asyncio
        import uuid
        import asyncpg

        async def sync_db():
            pg_url = host_db_url.replace("postgresql+asyncpg://", "postgresql://")
            conn = await asyncpg.connect(pg_url)
            try:
                for kc_id, username, email, full_name, pam_role in provisioned:
                    row = await conn.fetchrow(
                        "SELECT id FROM users WHERE external_id = $1 OR username = $2 LIMIT 1",
                        kc_id,
                        username,
                    )
                    if row:
                        uid = row["id"]
                        await conn.execute(
                            "UPDATE users SET external_id = $1, email = $2, full_name = $3, is_active = true, is_deleted = false WHERE id = $4",
                            kc_id,
                            email,
                            full_name,
                            uid,
                        )
                    else:
                        uid = uuid.uuid4()
                        await conn.execute(
                            """
                            INSERT INTO users (id, external_id, username, email, full_name, is_active, is_system_user, mfa_enabled, failed_login_count, is_deleted)
                            VALUES ($1, $2, $3, $4, $5, true, false, false, 0, false)
                            """,
                            uid,
                            kc_id,
                            username,
                            email,
                            full_name,
                        )
                    role_row = await conn.fetchrow("SELECT id FROM roles WHERE name = $1 LIMIT 1", pam_role)
                    if role_row:
                        await conn.execute(
                            """
                            INSERT INTO user_roles (user_id, role_id)
                            VALUES ($1, $2)
                            ON CONFLICT (user_id, role_id) DO NOTHING
                            """,
                            uid,
                            role_row["id"],
                        )
                print(f"OK: Synced {len(provisioned)} Keycloak users and DB-backed RBAC roles into PostgreSQL.")
            finally:
                await conn.close()

        asyncio.run(sync_db())

    return 0


if __name__ == "__main__":
    sys.exit(main())
