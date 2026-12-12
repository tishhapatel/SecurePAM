"""Tests for Phase 4 OpenBao credential rotation endpoint and fail-closed controls."""

from unittest.mock import AsyncMock, patch

from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.vault_ref import VaultRef
from app.services.credential_provisioning import ProvisioningResult
from tests.conftest import auth_header


async def test_rotate_requires_vault_manage_permission(client: AsyncClient, db_session, operator_token: str):
    asset = (await db_session.execute(select(Asset).where(Asset.name == "LINUX-DEV-01"))).scalar_one()
    resp = await client.post(f"/api/v1/assets/{asset.id}/credential/rotate", headers=auth_header(operator_token))
    assert resp.status_code == 403


async def test_rotate_credential_success_with_server_entropy_and_audit(
    client: AsyncClient, db_session, admin_token: str
):
    asset = (await db_session.execute(select(Asset).where(Asset.name == "LINUX-DEV-01"))).scalar_one()
    ref = VaultRef(
        asset_id=asset.id,
        provider="openbao",
        vault_path=f"{settings.OPENBAO_SECRET_PATH_PREFIX}/assets/ssh-lab",
        secret_type="PASSWORD",
        username="pamuser",
        secret_version=1,
        is_active=True,
    )
    db_session.add(ref)
    await db_session.commit()

    captured_secrets = []

    async def fake_provision(db, *, asset_id, secret_name, username, secret, secret_type):
        captured_secrets.append(secret)
        return ProvisioningResult(
            vault_ref=ref,
            path=f"{settings.OPENBAO_SECRET_PATH_PREFIX}/assets/{secret_name}",
            version=2,
        )

    with patch("app.api.v1.asset_credentials.provision", side_effect=fake_provision):
        resp = await client.post(
            f"/api/v1/assets/{asset.id}/credential/rotate",
            headers=auth_header(admin_token),
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["version"] == 2
    assert body["verified"] is True
    assert "password" not in body
    assert len(captured_secrets) == 1
    assert len(captured_secrets[0]) >= 24

    audit = (
        await db_session.execute(select(AuditLog).where(AuditLog.action == "CREDENTIAL_ROTATED"))
    ).scalars().first()
    assert audit is not None
    assert captured_secrets[0] not in str(audit.details)
