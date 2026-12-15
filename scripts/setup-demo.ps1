<#
.SYNOPSIS
    Idempotent database migration, Keycloak ID sync, OpenBao verification, and demo target setup.
.DESCRIPTION
    Preserves all existing volumes, databases, Keycloak realm settings, SMTP settings, and credentials.
    Safely verifies/provisions missing demo targets, VIEWER role, SSH known_hosts, and Wazuh setup
    without creating duplicate rows.
#>
param(
    [switch]$DryRun,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path
    exit 0
}

$ErrorActionPreference = "SilentlyContinue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir "_common.ps1")
$Paths = Get-SecurePamPaths -ScriptDir $ScriptDir
$EnvMap = Read-EnvMap -EnvPath $Paths.EnvFile

if ($DryRun) {
    Write-Step "Dry Run: Setup Plan"
    Write-Info "[dry-run] Verify OpenBao unsealed & scoped tokens ready"
    Write-Info "[dry-run] Run alembic upgrade head inside securepam-backend"
    Write-Info "[dry-run] Verify/sync Keycloak user external_ids & VIEWER role cleanly"
    Write-Info "[dry-run] Verify Linux & web demo targets, policies, and OpenBao KV refs without duplicates"
    Write-Info "[dry-run] Verify /data/ssh/known_hosts contains 172.29.0.11 & 172.29.0.12"
    Write-Info "[dry-run] Verify Wazuh rules, agent enrollment, and dashboard saved objects"
    exit 0
}

Write-Step "1/6 Verifying OpenBao Unseal & Scoped Tokens"
$baoHealth = Test-HttpEndpoint -Url "https://127.0.0.1:8200/v1/sys/health" -TimeoutSec 5
if (-not $baoHealth -or $baoHealth.StatusCode -ne 200) {
    Write-Info "OpenBao sealed or starting; triggering idempotent openbao-init helper..."
    $composeArgs = Get-SecurePamComposeArgs -Paths $Paths -IncludeProfile
    & docker compose @($composeArgs + @("up", "-d", "openbao-init")) | Out-Null
    & docker start -a securepam-openbao-init | Out-Null
    [void](Wait-ContainerReady -ContainerName "securepam-openbao-init" -TimeoutSeconds 90 -ExpectExitedZero)
}
$baoStatus = & docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/etc/ssl/securepam/ca.crt securepam-openbao bao status 2>$null
if ($LASTEXITCODE -ne 0 -or ($baoStatus -match "Sealed\s+true")) {
    Write-Fail "OpenBao is sealed or unreachable. Check openbao-init logs or use scripts\unseal-openbao.ps1."
}
Write-Ok "OpenBao is initialized, unsealed, and serving scoped tokens"

Write-Step "2/6 Running Database Migrations"
if (-not (Wait-ContainerReady -ContainerName "securepam-backend" -TimeoutSeconds 90)) {
    Write-Fail "securepam-backend is not healthy"
}
@'
import os, subprocess, sys
env = os.environ.copy()
if os.path.exists("/run/openbao/app-token"):
    env["OPENBAO_TOKEN"] = open("/run/openbao/app-token").read().strip()
    env["SECRET_PROVIDER"] = "openbao"
    env["OPENBAO_ADDR"] = "https://openbao:8200"
    env["OPENBAO_CA_CERT"] = "/etc/ssl/securepam/ca.crt"
sys.exit(subprocess.call(["alembic", "upgrade", "head"], env=env))
'@ | docker exec -i securepam-backend python -
if ($LASTEXITCODE -ne 0) {
    Write-Fail "alembic upgrade head failed"
}
Write-Ok "Alembic migrations up to date"

Write-Step "3/6 Syncing Keycloak User IDs & Verifying RBAC Roles"
$kcPairs = & docker exec securepam-keycloak-postgres psql -U keycloak -d keycloak -t -A -F "|" -c "SELECT u.username, u.id FROM user_entity u JOIN realm r ON u.realm_id = r.id WHERE r.name = 'securepam' AND u.username IN ('admin','operator','approver','auditor','viewer');" 2>$null
$kcMap = @{}
if ($LASTEXITCODE -eq 0 -and $kcPairs) {
    foreach ($row in ($kcPairs -split "`r?`n")) {
        $parts = $row.Trim().Split("|")
        if ($parts.Length -eq 2 -and $parts[0] -and $parts[1]) {
            $kcMap[$parts[0]] = $parts[1]
        }
    }
}
$kcJson = ($kcMap | ConvertTo-Json -Compress)
if (-not $kcJson) { $kcJson = "{}" }
$kcB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($kcJson))

$provisionPy = @'
import asyncio, base64, json, os, sys
if os.path.exists("/run/openbao/app-token"):
    os.environ["OPENBAO_TOKEN"] = open("/run/openbao/app-token").read().strip()
    os.environ["SECRET_PROVIDER"] = "openbao"
    os.environ["OPENBAO_ADDR"] = "https://openbao:8200"
    os.environ["OPENBAO_CA_CERT"] = "/etc/ssl/securepam/ca.crt"
from sqlalchemy import select
from app.database.session import async_session_factory
from app.models.user import User, UserRole
from app.models.role import Role, Permission, role_permissions
from app.models.asset import Asset
from app.models.application import Application
from app.models.vault_ref import VaultRef
from app.models.policy import Policy

kc_map = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8")) if len(sys.argv) > 1 else {}

async def run():
    async with async_session_factory() as db:
        viewer_role = (await db.execute(select(Role).where(Role.name == "VIEWER"))).scalar_one_or_none()
        if not viewer_role:
            viewer_role = Role(name="VIEWER", description="Read-only dashboard and asset inventory", is_system=True, is_active=True)
            db.add(viewer_role)
            await db.flush()
        for code in ("dashboard:read", "assets:read"):
            perm = (await db.execute(select(Permission).where(Permission.name == code))).scalar_one_or_none()
            if perm:
                link = (await db.execute(
                    select(role_permissions).where(
                        role_permissions.c.role_id == viewer_role.id,
                        role_permissions.c.permission_id == perm.id,
                    )
                )).first()
                if not link:
                    await db.execute(
                        role_permissions.insert().values(role_id=viewer_role.id, permission_id=perm.id)
                    )

        viewer_user = (await db.execute(select(User).where(User.username == "viewer"))).scalar_one_or_none()
        if not viewer_user:
            viewer_user = User(
                username="viewer",
                email="viewer@securepam.local",
                full_name="Demonstration Viewer",
                is_active=True,
                mfa_enabled=False,
                external_id=kc_map.get("viewer"),
            )
            db.add(viewer_user)
            await db.flush()
            db.add(UserRole(user_id=viewer_user.id, role_id=viewer_role.id))
        else:
            ur = (await db.execute(
                select(UserRole).where(UserRole.user_id == viewer_user.id, UserRole.role_id == viewer_role.id)
            )).scalar_one_or_none()
            if not ur:
                db.add(UserRole(user_id=viewer_user.id, role_id=viewer_role.id))

        for uname, kc_id in kc_map.items():
            u = (await db.execute(select(User).where(User.username == uname))).scalar_one_or_none()
            if u and u.external_id != kc_id:
                u.external_id = kc_id

        # Idempotently verify demo assets without duplicating existing records
        demo_assets = [
            dict(
                name="Ubuntu Production Server", hostname="securepam-linux-prod", ip_address="172.29.0.11",
                port=22, protocol="SSH", asset_type="LINUX_SERVER", environment="PRODUCTION",
                criticality="HIGH", description="Simulated Ubuntu LTS production target",
                status="ACTIVE", enabled=True, recording_required=True, approval_required=True, jit_required=True,
                vault_path="securepam/assets/linux-prod", vault_user=os.environ.get("LINUX_PROD_USER", "pamprod"),
            ),
            dict(
                name="Ubuntu Development Server", hostname="securepam-linux-dev", ip_address="172.29.0.12",
                port=22, protocol="SSH", asset_type="LINUX_SERVER", environment="DEVELOPMENT",
                criticality="LOW", description="Simulated Ubuntu LTS development target",
                status="ACTIVE", enabled=True, recording_required=False, approval_required=False, jit_required=True,
                vault_path="securepam/assets/linux-dev", vault_user=os.environ.get("LINUX_DEV_USER", "pamdev"),
            ),
        ]
        for item in demo_assets:
            vp, vu = item.pop("vault_path"), item.pop("vault_user")
            asset = (await db.execute(
                select(Asset).where(Asset.name == item["name"], Asset.is_deleted == False)
            )).scalar_one_or_none()
            if not asset:
                asset = Asset(**item)
                db.add(asset)
                await db.flush()
            vref = (await db.execute(
                select(VaultRef).where(VaultRef.asset_id == asset.id, VaultRef.is_active == True)
            )).scalar_one_or_none()
            if not vref:
                db.add(VaultRef(
                    asset_id=asset.id, provider="openbao", vault_path=vp,
                    secret_type="PASSWORD", username=vu, is_active=True,
                ))

        demo_apps = [
            dict(
                name="Internal Administration Portal", hostname="internal-admin-portal", port=8080,
                protocol="HTTP", target_url="http://internal-admin-portal:8080",
                environment="DEVELOPMENT", criticality="MEDIUM", access_mode="STANDARD_PROXY",
                description="Internal administrative portal via SecurePAM standard HTTP proxy",
                approval_required=True, mfa_required=False, recording_required=False,
                download_allowed=False, upload_allowed=True, clipboard_allowed=True,
                session_timeout=15, start_path="/", status="ACTIVE", enabled=True,
            ),
            dict(
                name="Sensitive Finance Portal", hostname="sensitive-finance-portal", port=8080,
                protocol="HTTP", target_url="http://sensitive-finance-portal:8080",
                environment="PRODUCTION", criticality="HIGH", access_mode="ISOLATED_BROWSER",
                description="High-criticality finance portal with synthetic laboratory records via isolated Chromium",
                approval_required=True, mfa_required=True, recording_required=True,
                download_allowed=False, upload_allowed=False, clipboard_allowed=False,
                session_timeout=10, start_path="/", status="ACTIVE", enabled=True,
            ),
        ]
        for app_data in demo_apps:
            app_obj = (await db.execute(
                select(Application).where(Application.name == app_data["name"], Application.is_deleted == False)
            )).scalar_one_or_none()
            if not app_obj:
                db.add(Application(**app_data))

        await db.commit()
        assets_cnt = len((await db.execute(select(Asset).where(Asset.is_deleted == False, Asset.enabled == True))).scalars().all())
        apps_cnt = len((await db.execute(select(Application).where(Application.is_deleted == False, Application.enabled == True))).scalars().all())
        pol_cnt = len((await db.execute(select(Policy).where(Policy.enabled == True))).scalars().all())
        print(json.dumps({"assets": assets_cnt, "applications": apps_cnt, "policies": pol_cnt}))

asyncio.run(run())
'@

$syncOut = $provisionPy | docker exec -i securepam-backend python - $kcB64
if ($LASTEXITCODE -ne 0) {
    Write-Fail "Database/Keycloak verification script failed"
}
Write-Ok "Database inventory verified without duplicates: $($syncOut.Trim())"

Write-Step "4/6 Verifying OpenBao Demo Target Secrets"
$baoCheckPy = @'
import asyncio, os
if os.path.exists("/run/openbao/app-token"):
    os.environ["OPENBAO_TOKEN"] = open("/run/openbao/app-token").read().strip()
    os.environ["SECRET_PROVIDER"] = "openbao"
    os.environ["OPENBAO_ADDR"] = "https://openbao:8200"
    os.environ["OPENBAO_CA_CERT"] = "/etc/ssl/securepam/ca.crt"
from app.secret_providers import get_secret_provider
async def main():
    p = get_secret_provider()
    for path in (
        "securepam/assets/linux-prod",
        "securepam/assets/linux-dev",
        "securepam/applications/internal-admin-portal",
        "securepam/applications/sensitive-finance-portal",
    ):
        await p.read_secret(path)
        print(f"OK {path}")
asyncio.run(main())
'@
$baoOut = $baoCheckPy | docker exec -i securepam-backend python - 2>$null
if ($LASTEXITCODE -eq 0) {
    foreach ($line in ($baoOut -split "`r?`n")) {
        if ($line.Trim()) { Write-Ok "OpenBao backend retrieval verified: $($line.Trim())" }
    }
} else {
    Write-Warn "OpenBao secret missing or unreadable for linux-prod / linux-dev"
}

Write-Step "5/6 Verifying Persistent SSH known_hosts"
$khOut = docker exec securepam-backend cat /data/ssh/known_hosts 2>$null
$hasProd = ($khOut -match "172\.29\.0\.11") -or ($khOut -match "securepam-linux-prod")
$hasDev  = ($khOut -match "172\.29\.0\.12") -or ($khOut -match "securepam-linux-dev")
if ($hasProd -and $hasDev) {
    Write-Ok "SSH known_hosts contains pinned host keys for both Ubuntu lab targets"
} else {
    Write-Warn "SSH known_hosts missing an expected host key entry; restart linux-prod / linux-dev cleanly"
}

Write-Step "6/6 Verifying Wazuh Agents & Dashboard Objects"
$agents = & docker exec securepam-wazuh-manager /var/ossec/bin/agent_control -l 2>$null
if (-not ($agents -match "securepam-linux-prod")) {
    Write-Info "Re-enrolling securepam-linux-prod Wazuh agent..."
    & docker exec securepam-linux-prod /var/ossec/bin/agent-auth -m wazuh.manager -A securepam-linux-prod | Out-Null
    & docker exec securepam-linux-prod /var/ossec/bin/wazuh-control restart | Out-Null
}
if (-not ($agents -match "securepam-linux-dev")) {
    Write-Info "Re-enrolling securepam-linux-dev Wazuh agent..."
    & docker exec securepam-linux-dev /var/ossec/bin/agent-auth -m wazuh.manager -A securepam-linux-dev | Out-Null
    & docker exec securepam-linux-dev /var/ossec/bin/wazuh-control restart | Out-Null
}
Write-Ok "Wazuh agents checked"

& (Join-Path $ScriptDir "init-wazuh.ps1")
if ($LASTEXITCODE -ne 0) {
    Write-Warn "Wazuh Dashboard import reported non-zero status; check Wazuh Dashboard readiness"
}
