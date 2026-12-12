"""Tests for Wazuh/security asset types and the /api/v1/asset-activity endpoints."""

from datetime import datetime, timezone

from httpx import AsyncClient

from tests.conftest import auth_header

WAZUH_ASSET_PAYLOAD = {
    "name": "WAZUH-SIEM-01",
    "hostname": "wazuh-agent-01.internal",
    "ip_address": "10.0.10.50",
    "port": 1514,
    "protocol": "SSH",
    "asset_type": "WAZUH_AGENT",
    "environment": "PRODUCTION",
    "criticality": "HIGH",
}


async def test_admin_can_create_wazuh_and_security_tool_assets(
    client: AsyncClient, admin_token: str
):
    for asset_type, name, ip in [
        ("WAZUH_AGENT", "WAZUH-NODE-1", "10.0.10.51"),
        ("SECURITY_TOOL", "SEC-SCANNER-1", "10.0.10.52"),
    ]:
        resp = await client.post(
            "/api/v1/assets",
            json={**WAZUH_ASSET_PAYLOAD, "name": name, "ip_address": ip, "asset_type": asset_type},
            headers=auth_header(admin_token),
        )
        assert resp.status_code == 201
        assert resp.json()["asset_type"] == asset_type


async def test_asset_activity_rbac_and_crud(
    client: AsyncClient,
    admin_token: str,
    auditor_token: str,
    operator_token: str,
):
    asset_resp = await client.post(
        "/api/v1/assets",
        json=WAZUH_ASSET_PAYLOAD,
        headers=auth_header(admin_token),
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    event_payload = {
        "asset_id": asset_id,
        "actor_username": "operator",
        "activity_type": "COMMAND",
        "command": "systemctl status wazuh-agent",
        "wazuh_rule_id": "5501",
        "wazuh_rule_description": "Privileged command executed on monitored host",
        "wazuh_level": 7,
        "source_ip": "10.0.0.25",
        "severity": "MEDIUM",
        "result": "SUCCESS",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }

    # Operator cannot ingest or read admin asset activity logs
    op_post = await client.post(
        "/api/v1/asset-activity",
        json=event_payload,
        headers=auth_header(operator_token),
    )
    assert op_post.status_code == 403

    op_get = await client.get(
        "/api/v1/asset-activity",
        headers=auth_header(operator_token),
    )
    assert op_get.status_code == 403

    # Auditor can read, cannot create
    aud_post = await client.post(
        "/api/v1/asset-activity",
        json=event_payload,
        headers=auth_header(auditor_token),
    )
    assert aud_post.status_code == 403

    # Admin creates activity record
    create_resp = await client.post(
        "/api/v1/asset-activity",
        json=event_payload,
        headers=auth_header(admin_token),
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["asset_id"] == asset_id
    assert created["asset_name"] == "WAZUH-SIEM-01"
    assert created["command"] == "systemctl status wazuh-agent"
    assert created["wazuh_rule_id"] == "5501"
    activity_id = created["id"]

    # Both Admin and Auditor can list and retrieve detail
    for token in (admin_token, auditor_token):
        list_resp = await client.get(
            f"/api/v1/asset-activity?asset_id={asset_id}&severity=MEDIUM",
            headers=auth_header(token),
        )
        assert list_resp.status_code == 200
        data = list_resp.json()
        assert data["total"] == 1
        assert data["items"][0]["id"] == activity_id

        detail_resp = await client.get(
            f"/api/v1/asset-activity/{activity_id}",
            headers=auth_header(token),
        )
        assert detail_resp.status_code == 200
        assert detail_resp.json()["wazuh_level"] == 7


async def test_get_missing_asset_activity_returns_404(
    client: AsyncClient, admin_token: str
):
    resp = await client.get(
        "/api/v1/asset-activity/00000000-0000-0000-0000-000000000000",
        headers=auth_header(admin_token),
    )
    assert resp.status_code == 404
