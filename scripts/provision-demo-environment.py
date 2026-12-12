#!/usr/bin/env python3
"""
SecurePAM_S — University Demonstration Environment Provisioner (Idempotent).

Provisions and synchronizes:
  1. Keycloak `securepam` realm hardening, `securepam` branded theme, `securepam-browser`
     Email OTP authentication flow, and Gmail SMTP configuration (reading the Google App
     Password from local Git-ignored `.smtp.secret` or `KEYCLOAK_SMTP_PASSWORD`).
  2. Five distinct demonstration users with strict separation of duties:
       - tisha.admin    (Tisha Patel, tishavijaypatel17@gmail.com)             -> ADMIN
       - tisha.operator (tishavijaypatel17+operator@gmail.com)                 -> OPERATOR
       - tisha.approver (tishavijaypatel17+approver@gmail.com)                 -> APPROVER
       - tisha.auditor  (tishavijaypatel17+auditor@gmail.com)                  -> AUDITOR
       - tisha.viewer   (tishavijaypatel17+viewer@gmail.com)                   -> VIEWER (restricted)
  3. PostgreSQL RBAC synchronization (Keycloak `sub` -> `users.external_id`, `user_roles`).
  4. Demonstration Policies A, B, C (and Policy D enforced by VIEWER restriction).
  5. Authorized demonstration targets (`securepam-linux-lab`, `securepam-windows-lab`,
     and internal web application targets) + OpenBao `vault_refs` bindings.
  6. Private Git-ignored credentials sheet `DEMO_CREDENTIALS.local.md` (NEVER contains
     Gmail App Password, OpenBao root token, or Shamir unseal keys).
"""

import argparse
import asyncio
import os
import secrets
import sys
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import httpx

REALM = "securepam"
AUDIT_CLIENT_ID = "securepam-audit-reader"
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = "587"
SMTP_USER = "tishavijaypatel17@gmail.com"
SMTP_FROM_NAME = "SecurePAM Security"

DEMO_USERS: List[Tuple[str, str, str, str, str]] = [
    ("tisha.admin", "tishavijaypatel17@gmail.com", "Tisha", "Admin", "ADMIN"),
    ("tisha.operator", "teshapatel17@gmail.com", "Tisha", "Operator", "OPERATOR"),
    ("tisha.auditor", "vijaynpatel22@gmail.com", "SecurePAM", "Auditor", "AUDITOR"),
    ("tisha.approver", "pateltishav@gmail.com", "SecurePAM", "Approver", "APPROVER"),
    ("tisha.viewer", "asmitapatel2802@gmail.com", "SecurePAM", "Viewer", "VIEWER"),
]
APP_ROLE_NAMES = ("ADMIN", "OPERATOR", "APPROVER", "AUDITOR", "VIEWER")


def strong_password() -> str:
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%_-."
    return "Sp" + "".join(secrets.choice(chars) for _ in range(14)) + "9!"


def load_env(env_path: Path) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    if not env_path.exists():
        return vals
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            vals[k.strip()] = v.strip()
    return vals


def set_env_value(env_path: Path, key: str, value: str) -> None:
    if not env_path.exists():
        return
    lines = env_path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines):
        if line.strip().startswith(f"{key}="):
            lines[idx] = f"{key}={value}"
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    lines.append(f"{key}={value}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def read_smtp_password(repo_root: Path) -> str:
    env_val = os.getenv("KEYCLOAK_SMTP_PASSWORD", "").strip()
    if env_val:
        return env_val
    secret_file = repo_root / ".smtp.secret"
    if secret_file.is_file():
        return secret_file.read_text(encoding="utf-8").strip().replace(" ", "")
    return ""


def ensure_email_otp_browser_flow(client: httpx.Client, realm_api: str, headers: dict) -> None:
    """Ensure `securepam-browser` flow with `securepam-email-otp` exists and is bound as browserFlow."""
    flows = client.get(f"{realm_api}/authentication/flows", headers=headers).json()
    existing = next((f for f in flows if f.get("alias") == "securepam-browser"), None)

    # Verify subflow uses basic-flow (not registration-page-form) and has securepam-email-otp REQUIRED
    needs_create = existing is None
    if existing is not None:
        execs = client.get(f"{realm_api}/authentication/flows/securepam-browser/executions", headers=headers).json()
        sub = next((e for e in execs if e.get("displayName") == "securepam-browser-forms"), None)
        otp_ex = next((e for e in execs if e.get("providerId") == "securepam-email-otp"), None)
        # Check subflow providerId on /authentication/flows list
        sub_flow = next((f for f in flows if f.get("alias") == "securepam-browser-forms"), None)
        if not sub or not otp_ex or (sub_flow and sub_flow.get("providerId") != "basic-flow") or otp_ex.get("requirement") != "REQUIRED":
            # Temporarily switch browserFlow back to built-in 'browser' so we can cleanly replace securepam-browser
            realm_rep = client.get(realm_api, headers=headers).json()
            if realm_rep.get("browserFlow") == "securepam-browser":
                client.put(realm_api, headers=headers, json={**realm_rep, "browserFlow": "browser"})
            client.delete(f"{realm_api}/authentication/flows/{existing['id']}", headers=headers)
            needs_create = True

    if needs_create:
        client.post(
            f"{realm_api}/authentication/flows",
            headers=headers,
            json={
                "alias": "securepam-browser",
                "description": "SecurePAM browser login with mandatory Email OTP verification",
                "providerId": "basic-flow",
                "topLevel": True,
                "builtIn": False,
            },
        )
        client.post(
            f"{realm_api}/authentication/flows/securepam-browser/executions/execution",
            headers=headers,
            json={"provider": "auth-cookie"},
        )
        client.post(
            f"{realm_api}/authentication/flows/securepam-browser/executions/flow",
            headers=headers,
            json={
                "alias": "securepam-browser-forms",
                "type": "basic-flow",
                "provider": "basic-flow",
                "description": "Username/email + password followed by mandatory Email OTP",
            },
        )
        client.post(
            f"{realm_api}/authentication/flows/securepam-browser-forms/executions/execution",
            headers=headers,
            json={"provider": "auth-username-password-form"},
        )
        client.post(
            f"{realm_api}/authentication/flows/securepam-browser-forms/executions/execution",
            headers=headers,
            json={"provider": "securepam-email-otp"},
        )

        execs = client.get(f"{realm_api}/authentication/flows/securepam-browser/executions", headers=headers).json()
        for ex in execs:
            if ex.get("providerId") == "auth-cookie" or ex.get("displayName") == "securepam-browser-forms":
                ex["requirement"] = "ALTERNATIVE"
            elif ex.get("providerId") in ("auth-username-password-form", "securepam-email-otp"):
                ex["requirement"] = "REQUIRED"
            client.put(f"{realm_api}/authentication/flows/securepam-browser/executions", headers=headers, json=ex)

    # Keep CONFIGURE_TOTP enabled (optional stronger factor) but NOT defaultAction so Email OTP runs cleanly
    ra_resp = client.get(f"{realm_api}/authentication/required-actions/CONFIGURE_TOTP", headers=headers)
    if ra_resp.status_code == 200:
        ra = ra_resp.json()
        if ra.get("defaultAction") is not False:
            client.put(
                f"{realm_api}/authentication/required-actions/CONFIGURE_TOTP",
                headers=headers,
                json={**ra, "enabled": True, "defaultAction": False},
            )


def configure_keycloak(
    kc_url: str,
    repo_root: Path,
    env_path: Path,
    env_vals: Dict[str, str],
) -> Tuple[List[Tuple[str, str, str, str, str]], Dict[str, str], bool]:
    admin_user = os.getenv("KEYCLOAK_ADMIN_USER") or env_vals.get("KEYCLOAK_ADMIN_USER", "admin")
    admin_pass = os.getenv("KEYCLOAK_ADMIN_PASSWORD") or env_vals.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not admin_pass:
        raise RuntimeError("KEYCLOAK_ADMIN_PASSWORD missing from environment/.env")

    client = httpx.Client(base_url=kc_url.rstrip("/"), timeout=25.0, trust_env=False)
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
        raise RuntimeError(f"Keycloak admin login failed (HTTP {tok.status_code})")

    headers = {"Authorization": f"Bearer {tok.json()['access_token']}"}
    realm_api = f"/admin/realms/{REALM}"

    realm_resp = client.get(realm_api, headers=headers)
    if realm_resp.status_code != 200:
        raise RuntimeError(f"Keycloak realm '{REALM}' not found (HTTP {realm_resp.status_code})")
    realm_rep = realm_resp.json()

    ensure_email_otp_browser_flow(client, realm_api, headers)

    # Configure SMTP if local Google App Password is present
    smtp_pass = read_smtp_password(repo_root)
    smtp_configured = bool(smtp_pass)
    smtp_block = dict(realm_rep.get("smtpServer") or {})
    if smtp_configured:
        smtp_block.update(
            {
                "host": SMTP_HOST,
                "port": SMTP_PORT,
                "auth": "true",
                "starttls": "true",
                "ssl": "false",
                "user": SMTP_USER,
                "from": SMTP_USER,
                "fromDisplayName": SMTP_FROM_NAME,
                "password": smtp_pass,
            }
        )
        print("OK: Configured Gmail SMTP (smtp.gmail.com:587, STARTTLS, auth=true) from protected local secret.")
    else:
        print(
            "WARN: Google App Password not found (.smtp.secret / KEYCLOAK_SMTP_PASSWORD). "
            "Run scripts/configure-gmail-smtp.ps1 to enable live Gmail OTP delivery."
        )

    realm_patch = {
        **realm_rep,
        "loginTheme": "securepam",
        "loginWithEmailAllowed": True,
        "duplicateEmailsAllowed": False,
        "verifyEmail": True,
        "bruteForceProtected": True,
        "failureFactor": 5,
        "waitIncrementSeconds": 60,
        "maxFailureWaitSeconds": 900,
        "browserFlow": "securepam-browser",
        "eventsEnabled": True,
        "smtpServer": smtp_block,
    }
    put_r = client.put(realm_api, headers=headers, json=realm_patch)
    if put_r.status_code not in (200, 204):
        raise RuntimeError(f"Failed updating realm config (HTTP {put_r.status_code})")
    print("OK: Realm 'securepam' configured (theme=securepam, browserFlow=securepam-browser, email login enabled).")

    # Ensure securepam-app client has exact redirectUris, webOrigins, PKCE S256, and securepam-amr-mapper
    app_clients = client.get(f"{realm_api}/clients", headers=headers, params={"clientId": "securepam-app"}).json()
    if app_clients:
        ac = app_clients[0]
        origins = [
            "http://localhost:3000",
            "http://localhost:3002",
            "http://127.0.0.1:3002",
            "http://localhost",
            "https://localhost",
            "https://pam.securepam.test",
        ]
        redirects = [f"{o}/*" for o in origins]
        attrs = dict(ac.get("attributes") or {})
        attrs["pkce.code.challenge.method"] = "S256"
        attrs["post.logout.redirect.uris"] = "##".join(redirects)
        ac_patch = {
            **ac,
            "publicClient": True,
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "redirectUris": redirects,
            "webOrigins": origins,
            "attributes": attrs,
            "authenticationFlowBindingOverrides": {"browser": ""},
        }
        client.put(f"{realm_api}/clients/{ac['id']}", headers=headers, json=ac_patch)

        existing_mappers = client.get(
            f"{realm_api}/clients/{ac['id']}/protocol-mappers/models", headers=headers
        ).json()
        mapper_names = {m.get("name") for m in existing_mappers}
        if "securepam-amr-mapper" not in mapper_names:
            client.post(
                f"{realm_api}/clients/{ac['id']}/protocol-mappers/models",
                headers=headers,
                json={
                    "name": "securepam-amr-mapper",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usersessionmodel-note-mapper",
                    "consentRequired": False,
                    "config": {
                        "user.session.note": "securepam_amr",
                        "claim.name": "securepam_amr",
                        "jsonType.label": "String",
                        "id.token.claim": "true",
                        "access.token.claim": "true",
                    },
                },
            )
        print("OK: Configured securepam-app client (redirectUris :3002, PKCE S256, securepam_amr mapper).")

    # Sync securepam-audit-reader client secret into .env
    audit_clients = client.get(f"{realm_api}/clients", headers=headers, params={"clientId": AUDIT_CLIENT_ID}).json()
    if audit_clients:
        cid = audit_clients[0]["id"]
        sec_r = client.get(f"{realm_api}/clients/{cid}/client-secret", headers=headers)
        sec_val = sec_r.json().get("value", "") if sec_r.status_code == 200 else ""
        if not sec_val:
            sec_val = client.post(f"{realm_api}/clients/{cid}/client-secret", headers=headers).json().get("value", "")
        if sec_val:
            set_env_value(env_path, "KEYCLOAK_AUDIT_CLIENT_SECRET", sec_val)
            print("OK: Synchronized securepam-audit-reader secret into .env.")

    # Load or generate per-account passwords stored strictly in .demo-users.secret
    secret_store = repo_root / ".demo-users.secret"
    passwords: Dict[str, str] = {}
    if secret_store.exists():
        for line in secret_store.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                passwords[k.strip()] = v.strip()

    # Ensure Keycloak realm roles exist so token claims & OTP emails reflect exact assigned roles
    kc_roles: Dict[str, dict] = {}
    for rname in APP_ROLE_NAMES:
        rr = client.get(f"{realm_api}/roles/{rname}", headers=headers)
        if rr.status_code == 404:
            client.post(
                f"{realm_api}/roles",
                headers=headers,
                json={"name": rname, "description": f"SecurePAM {rname} role"},
            )
            rr = client.get(f"{realm_api}/roles/{rname}", headers=headers)
        if rr.status_code == 200:
            kc_roles[rname] = rr.json()

    provisioned: List[Tuple[str, str, str, str, str]] = []
    for username, email, first, last, pam_role in DEMO_USERS:
        found = client.get(f"{realm_api}/users", headers=headers, params={"username": username, "exact": "true"}).json()
        pwd = passwords.get(username) or strong_password()
        passwords[username] = pwd
        email_changed = False
        if found:
            kc_id = found[0]["id"]
            u_rep = found[0]
            prev_email = (u_rep.get("email") or "").strip().lower()
            prev_verified = bool(u_rep.get("emailVerified", False))
            email_changed = prev_email != email.strip().lower()
            # Never auto-verify a newly changed email address; require email ownership verification.
            keep_verified = prev_verified and not email_changed
            req_actions = [a for a in (u_rep.get("requiredActions") or []) if a != "CONFIGURE_TOTP"]
            if not keep_verified and "VERIFY_EMAIL" not in req_actions:
                req_actions.append("VERIFY_EMAIL")
            if keep_verified and "VERIFY_EMAIL" in req_actions:
                req_actions = [a for a in req_actions if a != "VERIFY_EMAIL"]

            client.put(
                f"{realm_api}/users/{kc_id}",
                headers=headers,
                json={
                    **u_rep,
                    "email": email,
                    "firstName": first,
                    "lastName": last,
                    "enabled": True,
                    "emailVerified": keep_verified,
                    "requiredActions": req_actions,
                },
            )
            if email_changed:
                # Invalidate existing sessions following identity/email change
                client.post(f"{realm_api}/users/{kc_id}/logout", headers=headers)
                if smtp_configured:
                    ve = client.put(
                        f"{realm_api}/users/{kc_id}/send-verify-email",
                        headers=headers,
                        params={"client_id": "securepam-app", "redirect_uri": "http://localhost:3002/"},
                    )
                    print(
                        f"OK: Updated '{username}' -> {email} (sub={kc_id} preserved, sessions invalidated, "
                        f"emailVerified=False, verification email HTTP {ve.status_code})."
                    )
                else:
                    print(f"OK: Updated '{username}' -> {email} (sub={kc_id} preserved, emailVerified=False).")
            else:
                print(
                    f"OK: Keycloak demo user '{username}' synced (email={email}, verified={keep_verified}, sub={kc_id})."
                )
        else:
            cr = client.post(
                f"{realm_api}/users",
                headers=headers,
                json={
                    "username": username,
                    "email": email,
                    "firstName": first,
                    "lastName": last,
                    "enabled": True,
                    "emailVerified": False,
                    "requiredActions": ["VERIFY_EMAIL"],
                    "credentials": [{"type": "password", "value": pwd, "temporary": False}],
                },
            )
            if cr.status_code not in (201, 204):
                raise RuntimeError(f"Failed creating Keycloak user '{username}': HTTP {cr.status_code} {cr.text}")
            found = client.get(f"{realm_api}/users", headers=headers, params={"username": username, "exact": "true"}).json()
            kc_id = found[0]["id"]
            if smtp_configured:
                client.put(
                    f"{realm_api}/users/{kc_id}/send-verify-email",
                    headers=headers,
                    params={"client_id": "securepam-app", "redirect_uri": "http://localhost:3002/"},
                )
            print(f"OK: Created Keycloak demo user '{username}' (email={email}, sub={kc_id}, verification email sent).")

        # Enforce exact single Keycloak realm role (remove unintended elevated roles)
        current_roles = client.get(f"{realm_api}/users/{kc_id}/role-mappings/realm", headers=headers).json()
        to_remove = [
            r for r in current_roles
            if r.get("name", "").upper() in APP_ROLE_NAMES and r.get("name", "").upper() != pam_role
        ]
        if to_remove:
            client.request(
                "DELETE",
                f"{realm_api}/users/{kc_id}/role-mappings/realm",
                headers=headers,
                json=to_remove,
            )
            client.post(f"{realm_api}/users/{kc_id}/logout", headers=headers)
        if pam_role in kc_roles:
            have_names = {r.get("name", "").upper() for r in current_roles}
            if pam_role not in have_names:
                client.post(
                    f"{realm_api}/users/{kc_id}/role-mappings/realm",
                    headers=headers,
                    json=[{"id": kc_roles[pam_role]["id"], "name": kc_roles[pam_role]["name"]}],
                )

        provisioned.append((kc_id, username, email, f"{first} {last}", pam_role))

    lines = ["# Git-ignored SecurePAM university demonstration user passwords"]
    for u, p in sorted(passwords.items()):
        lines.append(f"{u}={p}")
    secret_store.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(secret_store, 0o600)
    except OSError:
        pass

    return provisioned, passwords, smtp_configured


async def sync_postgres(
    db_url: str,
    provisioned: List[Tuple[str, str, str, str, str]],
    windows_host: str,
) -> None:
    import asyncpg

    pg_url = db_url.replace("postgresql+asyncpg://", "postgresql://").replace("@postgres:5432/", "@127.0.0.1:5433/")
    conn = await asyncpg.connect(pg_url)
    try:
        # 1. Ensure restricted VIEWER role exists with minimal read-only permissions (no request/session privileges)
        viewer_role = await conn.fetchrow("SELECT id FROM roles WHERE name = 'VIEWER' LIMIT 1")
        if viewer_role is None:
            viewer_role_id = uuid.uuid4()
            await conn.execute(
                """
                INSERT INTO roles (id, name, description, is_system, is_active)
                VALUES ($1, 'VIEWER', 'Restricted lowest-privilege demonstration role (read-only)', false, true)
                """,
                viewer_role_id,
            )
            # Grant only assets:read so viewer can view assets and demonstrate denial when requesting access
            perm_rows = await conn.fetch(
                "SELECT id FROM permissions WHERE (resource = 'assets' AND action = 'read') OR (resource = 'dashboard' AND action = 'read')"
            )
            for pr in perm_rows:
                await conn.execute(
                    "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    viewer_role_id,
                    pr["id"],
                )
            print("OK: Created restricted VIEWER role with minimal read-only permissions.")

        # 2. Sync all 5 demonstration users and strictly enforce single role per user (separation of duties)
        admin_uid: Optional[uuid.UUID] = None
        for kc_id, username, email, full_name, pam_role in provisioned:
            row = await conn.fetchrow(
                "SELECT id FROM users WHERE external_id = $1 OR username = $2 LIMIT 1",
                kc_id,
                username,
            )
            if row:
                uid = row["id"]
                await conn.execute(
                    "UPDATE users SET external_id = $1, username = $2, email = $3, full_name = $4, is_active = true, is_deleted = false WHERE id = $5",
                    kc_id,
                    username,
                    email,
                    full_name,
                    uid,
                )
            else:
                uid = uuid.uuid4()
                await conn.execute(
                    """
                    INSERT INTO users (id, external_id, username, email, full_name, is_active, is_system_user, mfa_enabled, failed_login_count, is_deleted)
                    VALUES ($1, $2, $3, $4, $5, true, false, true, 0, false)
                    """,
                    uid,
                    kc_id,
                    username,
                    email,
                    full_name,
                )
            if pam_role == "ADMIN":
                admin_uid = uid

            role_row = await conn.fetchrow("SELECT id FROM roles WHERE name = $1 LIMIT 1", pam_role)
            if role_row:
                # Replace roles so separation of duties is strictly preserved
                await conn.execute("DELETE FROM user_roles WHERE user_id = $1", uid)
                await conn.execute(
                    "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    uid,
                    role_row["id"],
                )
        print(f"OK: Synchronized {len(provisioned)} demo users with strict DB-backed RBAC roles.")

        # 3. Provision Demonstration Policies A, B, C idempotently
        async def upsert_policy(
            name: str,
            desc: str,
            roles: list[str],
            protocols: list[str],
            max_dur: int,
            risk_thresh: str,
            req_approval: bool,
            req_recording: bool,
        ) -> uuid.UUID:
            existing = await conn.fetchrow("SELECT id FROM policies WHERE name = $1 LIMIT 1", name)
            if existing:
                await conn.execute(
                    """
                    UPDATE policies
                    SET description=$1, enabled=true, is_deleted=false, allowed_roles=$2,
                        allowed_protocols=$3, max_session_duration=$4, risk_threshold=$5,
                        require_approval=$6, jit_required=true, require_mfa=true,
                        require_recording=$7, auto_approve=false, deny_access=false
                    WHERE id=$8
                    """,
                    desc, roles, protocols, max_dur, risk_thresh, req_approval, req_recording, existing["id"],
                )
                return existing["id"]
            pid = uuid.uuid4()
            await conn.execute(
                """
                INSERT INTO policies (
                    id, name, description, enabled, allowed_roles, allowed_protocols,
                    business_hours_only, risk_threshold, min_risk_score,
                    require_approval, jit_required, require_mfa, require_recording,
                    max_session_duration, download_allowed, upload_allowed, clipboard_allowed,
                    auto_approve, deny_access, created_by, updated_by, is_deleted
                )
                VALUES (
                    $1, $2, $3, true, $4, $5,
                    false, $6, 0,
                    $7, true, true, $8,
                    $9, false, false, true,
                    false, false, $10, $10, false
                )
                """,
                pid, name, desc, roles, protocols, risk_thresh, req_approval, req_recording, max_dur, admin_uid,
            )
            return pid

        pol_a = await upsert_policy(
            "Policy A — Routine Linux Maintenance",
            "5-minute JIT SSH maintenance for OPERATOR with mandatory approval, OpenBao credential injection, and session recording.",
            ["OPERATOR", "ADMIN"],
            ["SSH"],
            5,
            "LOW",
            True,
            True,
        )
        pol_b = await upsert_policy(
            "Policy B — Sensitive Windows Administration",
            "Time-bound RDP administration for OPERATOR with mandatory approval, MFA, and Guacamole session recording.",
            ["OPERATOR", "ADMIN"],
            ["RDP"],
            15,
            "MEDIUM",
            True,
            True,
        )
        pol_c = await upsert_policy(
            "Policy C — High-Risk Web Access",
            "High-risk internal web portal access requiring approval, browser isolation, MFA, and MP4 recording.",
            ["OPERATOR", "ADMIN"],
            ["HTTP", "HTTPS"],
            15,
            "HIGH",
            True,
            True,
        )
        print("OK: Provisioned Demonstration Policies A, B, and C.")

        # 4. Register authorized demonstration targets idempotently
        async def upsert_asset(
            name: str,
            hostname: str,
            ip: str,
            port: int,
            protocol: str,
            asset_type: str,
            env: str,
            crit: str,
            desc: str,
            pol_id: uuid.UUID,
            vault_path: str,
            username: str,
        ) -> uuid.UUID:
            existing = await conn.fetchrow(
                "SELECT id FROM assets WHERE name = $1 AND is_deleted = false LIMIT 1", name
            )
            if existing:
                aid = existing["id"]
                await conn.execute(
                    """
                    UPDATE assets
                    SET hostname=$1, ip_address=$2, port=$3, protocol=$4, asset_type=$5,
                        environment=$6, criticality=$7, description=$8, status='ACTIVE',
                        enabled=true, recording_required=true, approval_required=true,
                        jit_required=true, policy_id=$9
                    WHERE id=$10
                    """,
                    hostname, ip, port, protocol, asset_type, env, crit, desc, pol_id, aid,
                )
            else:
                aid = uuid.uuid4()
                await conn.execute(
                    """
                    INSERT INTO assets (
                        id, name, hostname, ip_address, port, protocol, asset_type,
                        environment, criticality, description, status, enabled, owner,
                        recording_required, approval_required, jit_required,
                        policy_id, created_by, updated_by, is_deleted
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, $6, $7,
                        $8, $9, $10, 'ACTIVE', true, 'Tisha Patel (NFSU Lab)',
                        true, true, true,
                        $11, $12, $12, false
                    )
                    """,
                    aid, name, hostname, ip, port, protocol, asset_type, env, crit, desc, pol_id, admin_uid,
                )

            ref = await conn.fetchrow(
                "SELECT id FROM vault_refs WHERE asset_id = $1 AND is_active = true LIMIT 1", aid
            )
            if ref is None:
                await conn.execute(
                    """
                    INSERT INTO vault_refs (
                        id, asset_id, provider, vault_path, secret_type, username,
                        rotation_status, post_session_rotation, quarantined, is_active
                    )
                    VALUES ($1, $2, 'openbao', $3, 'PASSWORD', $4, 'ACTIVE', false, false, true)
                    """,
                    uuid.uuid4(), aid, vault_path, username,
                )
            return aid

        await upsert_asset(
            "securepam-linux-lab",
            "ssh-target.internal",
            "172.29.0.10",
            22,
            "SSH",
            "LINUX_SERVER",
            "STAGING",
            "MEDIUM",
            "Authorized Linux SSH laboratory server with verified host key and OpenBao credential injection.",
            pol_a,
            "securepam/assets/ssh-lab",
            "pamuser",
        )
        import ipaddress
        win_ip: Optional[str] = None
        try:
            ipaddress.ip_address(windows_host)
            win_ip = windows_host
        except ValueError:
            win_ip = "172.18.0.18"
        await upsert_asset(
            "securepam-windows-lab",
            windows_host,
            win_ip,
            3389,
            "RDP",
            "WINDOWS_SERVER",
            "PRODUCTION",
            "HIGH",
            "Authorized RDP laboratory target connected through Apache Guacamole guacd.",
            pol_b,
            "securepam/assets/lab-desktop",
            "ubuntu",
        )

        # Register internal web applications (Isolated Browser + Standard Proxy)
        for app_name, mode, env, crit, desc in [
            (
                "Internal Admin Portal (Isolated Browser)",
                "ISOLATED_BROWSER",
                "PRODUCTION",
                "HIGH",
                "High-risk internal administrative web application routed through Chromium browser isolation with MP4 recording.",
            ),
            (
                "Internal Ops Portal (Standard Proxy)",
                "STANDARD_PROXY",
                "STAGING",
                "MEDIUM",
                "Internal operational web portal accessed via SecurePAM's IP-pinned standard web proxy.",
            ),
        ]:
            ex_app = await conn.fetchrow(
                "SELECT id FROM applications WHERE name = $1 AND is_deleted = false LIMIT 1", app_name
            )
            if ex_app is None:
                await conn.execute(
                    """
                    INSERT INTO applications (
                        id, name, description, target_url, protocol, hostname, port,
                        environment, criticality, access_mode, approval_required,
                        mfa_required, recording_required, download_allowed, upload_allowed,
                        clipboard_allowed, session_timeout, start_path, status, enabled,
                        policy_id, created_by, updated_by, is_deleted
                    )
                    VALUES (
                        $1, $2, $3, 'http://lab-web-target:8088', 'HTTP', 'lab-web-target', 8088,
                        $4, $5, $6, true,
                        true, true, false, false,
                        false, 15, '/', 'ACTIVE', true,
                        $7, $8, $8, false
                    )
                    """,
                    uuid.uuid4(), app_name, desc, env, crit, mode, pol_c, admin_uid,
                )
        print("OK: Registered demonstration assets (securepam-linux-lab, securepam-windows-lab) and internal web targets.")
    finally:
        await conn.close()


def write_credentials_sheet(
    repo_root: Path,
    passwords: Dict[str, str],
    env_vals: Dict[str, str],
    smtp_configured: bool,
) -> Path:
    out = repo_root / "DEMO_CREDENTIALS.local.md"
    smtp_status = (
        "CONFIGURED (live Gmail OTP active)"
        if smtp_configured
        else r"PENDING — run .\scripts\configure-gmail-smtp.ps1"
    )
    content = f"""# SecurePAM — Private University Demonstration Credentials (LOCAL ONLY — GIT-IGNORED)

> **CONFIDENTIAL:** Excluded by `.gitignore`. Never commit this file to GitHub or share it publicly.
> Gmail App Password, OpenBao root token, and Shamir unseal keys are **deliberately omitted** from this sheet.

## Application URLs

| Component | URL |
| --- | --- |
| SecurePAM Portal | http://localhost:3002 |
| Backend API Health | http://localhost:8001/health/detailed |
| Keycloak Login (`securepam` realm) | http://localhost:8080/realms/securepam |
| Keycloak Admin Console | http://localhost:8080/admin |
| Prometheus | http://localhost:9091 |
| Grafana | http://localhost:3003 |
| Wazuh Dashboard (if started with `-WithWazuh`) | https://127.0.0.1:5601 |

## Application Demonstration Accounts (Separation of Duties Enforced)

| Role | Display Name | Username | Registered Email (Receives Role-Specific 6-Digit OTP) | Password |
| --- | --- | --- | --- | --- |
| **ADMIN** | Tisha Admin | `tisha.admin` | `tishavijaypatel17@gmail.com` | `{passwords.get('tisha.admin', '')}` |
| **OPERATOR** | Tisha Operator | `tisha.operator` | `teshapatel17@gmail.com` | `{passwords.get('tisha.operator', '')}` |
| **APPROVER** | SecurePAM Approver | `tisha.approver` | `pateltishav@gmail.com` | `{passwords.get('tisha.approver', '')}` |
| **AUDITOR** | SecurePAM Auditor | `tisha.auditor` | `vijaynpatel22@gmail.com` | `{passwords.get('tisha.auditor', '')}` |
| **VIEWER** (Restricted) | SecurePAM Viewer | `tisha.viewer` | `asmitapatel2802@gmail.com` | `{passwords.get('tisha.viewer', '')}` |

> Gmail SMTP status at provisioning time: **{smtp_status}**

## Infrastructure Administration Credentials (Separate from App Accounts)

| Service | Username | Password |
| --- | --- | --- |
| Keycloak Admin Console | `{env_vals.get('KEYCLOAK_ADMIN_USER', 'admin')}` | `{env_vals.get('KEYCLOAK_ADMIN_PASSWORD', '')}` |
| Grafana Dashboard | `admin` | `{env_vals.get('GRAFANA_ADMIN_PASSWORD', '')}` |
| Wazuh Dashboard (`https://127.0.0.1:5601`) | `{env_vals.get('WAZUH_INDEXER_USER', 'admin')}` | `{env_vals.get('WAZUH_INDEXER_PASSWORD', '')}` |
| Wazuh Manager API (`https://127.0.0.1:55000`) | `{env_vals.get('WAZUH_USER', 'wazuh-wui')}` | `{env_vals.get('WAZUH_PASSWORD', '')}` |

## Authorized Demonstration Targets

| Target Name | Protocol | Host / Endpoint | Policy |
| --- | --- | --- | --- |
| `securepam-linux-lab` | SSH | `ssh-target.internal` (`172.29.0.10:22`) | Policy A — Routine Linux Maintenance (5 min, approval + recording) |
| `securepam-windows-lab` | RDP | `desktop-target-01:3389` (or configured Windows VM) | Policy B — Sensitive Windows Administration (15 min, approval + recording) |
| `Internal Admin Portal (Isolated Browser)` | HTTP | `lab-web-target:8088` | Policy C — High-Risk Web Access (isolated Chromium + MP4) |
| `Internal Ops Portal (Standard Proxy)` | HTTP | `lab-web-target:8088` | Policy C — High-Risk Web Access (IP-pinned proxy) |

## Quick Service Commands

```powershell
# Start existing demo stack without resetting data:
.\\scripts\\start-demo.ps1

# Verify all services & health checks:
.\\scripts\\check-demo.ps1

# Stop safely without deleting volumes:
.\\scripts\\stop-demo.ps1
```
"""
    out.write_text(content, encoding="utf-8")
    txt_out = repo_root / "demo-credentials.local.txt"
    txt_lines = [
        "SecurePAM — Protected Local Demonstration Credentials (DO NOT COMMIT TO GIT)",
        "==============================================================================",
        "Portal URL:         http://localhost:3002",
        "Keycloak Login URL: http://localhost:8080/realms/securepam",
        "Grafana URL:        http://localhost:3003",
        "Wazuh Dashboard:    https://127.0.0.1:5601",
        f"Gmail SMTP Status:  {smtp_status}",
        "",
        "Application Accounts (Individual Passwords & Role-Specific Email OTP)",
        "------------------------------------------------------------------------------",
    ]
    for username, email, first, last, pam_role in DEMO_USERS:
        txt_lines.extend([
            f"Role:         {pam_role}",
            f"Display Name: {first} {last}",
            f"Username:     {username}",
            f"Email:        {email}",
            f"Password:     {passwords.get(username, '')}",
            "",
        ])
    txt_lines.extend([
        "Infrastructure Admin Accounts (Separate from Application Accounts)",
        "------------------------------------------------------------------------------",
        f"Keycloak Admin: {env_vals.get('KEYCLOAK_ADMIN_USER', 'admin')} / {env_vals.get('KEYCLOAK_ADMIN_PASSWORD', '')}",
        f"Grafana Admin:  admin / {env_vals.get('GRAFANA_ADMIN_PASSWORD', '')}",
        f"Wazuh Dashboard: {env_vals.get('WAZUH_INDEXER_USER', 'admin')} / {env_vals.get('WAZUH_INDEXER_PASSWORD', '')}",
        f"Wazuh API:       {env_vals.get('WAZUH_USER', 'wazuh-wui')} / {env_vals.get('WAZUH_PASSWORD', '')}",
        "",
    ])
    txt_out.write_text("\n".join(txt_lines), encoding="utf-8")
    for p in (out, txt_out):
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    print(f"OK: Generated private credentials files at {txt_out} and {out} (excluded by .gitignore).")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision SecurePAM university demonstration environment.")
    parser.add_argument("--keycloak-url", default="http://127.0.0.1:8080")
    parser.add_argument("--windows-host", default="desktop-target-01")
    parser.add_argument("--skip-db", action="store_true")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    env_path = repo_root / ".env"
    env_vals = load_env(env_path)

    provisioned, passwords, smtp_ok = configure_keycloak(args.keycloak_url, repo_root, env_path, env_vals)

    if not args.skip_db:
        db_url = os.getenv("DATABASE_URL") or env_vals.get("DATABASE_URL", "")
        if not db_url:
            print("ERROR: DATABASE_URL not found in .env", file=sys.stderr)
            return 1
        asyncio.run(sync_postgres(db_url, provisioned, args.windows_host))

    write_credentials_sheet(repo_root, passwords, env_vals, smtp_ok)
    return 0


if __name__ == "__main__":
    sys.exit(main())
