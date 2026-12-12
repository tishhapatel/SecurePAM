"""Tests for Phase 7 Browser Isolation FFmpeg MP4 recording, finalization, fail-closed checks, and streaming."""

import hashlib
import importlib.util
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.core.security import generate_request_number
from app.models.access_request import AccessRequest
from app.models.application import Application
from app.models.recording import Recording
from app.models.session import Session
from app.models.user import User
from app.services.browser_isolation import BrowserIsolationGateway
from tests.conftest import auth_header


def _load_daemon(monkeypatch, tmp_path):
    tok = tmp_path / "iso_tok"
    tok.write_text("test-isolation-token")
    monkeypatch.setenv("TOKEN_FILE", str(tok))
    spec = importlib.util.spec_from_file_location(
        "iso_daemon",
        Path(__file__).resolve().parents[2] / "infrastructure" / "browser-isolation" / "daemon.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def test_daemon_recording_required_fails_closed_when_ffmpeg_missing(monkeypatch, tmp_path):
    daemon = _load_daemon(monkeypatch, tmp_path)
    monkeypatch.setattr(daemon, "SESSIONS_DIR", str(tmp_path / "sessions"))
    s = daemon.Session("00000000-0000-0000-0000-000000000001", 0, {
        "scheme": "http", "host": "10.0.0.10", "port": 80, "path": "/", "vnc_password": "abcd1234",
        "recording": True,
    })
    with patch.object(daemon.shutil, "which", return_value=None), \
         patch.object(daemon.subprocess, "Popen"):
        # Fail before/when ffmpeg is checked cleanly without needing Xvfb binary on Windows
        with patch("socket.SOCK_STREAM", 1):
            import socket
            loop = __import__("asyncio").get_running_loop()
            monkeypatch.setattr(loop, "getaddrinfo", lambda *a, **kw: __import__("asyncio").sleep(0, result=[(2, 1, 6, "", ("10.0.0.10", 80))]))
            with pytest.raises(RuntimeError, match="RECORDING_UNAVAILABLE"):
                await s.start()
        if s.proxy_server:
            s.proxy_server.close()


async def test_gateway_maps_recording_unavailable_error():
    gw = BrowserIsolationGateway()

    class _FakeResp:
        status_code = 503
        headers = {"content-type": "application/json"}
        def json(self):
            return {"error": "RECORDING_UNAVAILABLE"}

    with patch.object(gw, "_call", new_callable=AsyncMock, return_value=_FakeResp()):
        from app.services.browser_isolation import IsolationError
        with pytest.raises(IsolationError) as exc:
            await gw.launch(
                session_id="s1", scheme="https", host="app.internal", port=443, path="/",
                tls_pin=None, clipboard_allowed=False, ttl_seconds=600, recording=True,
            )
        assert exc.value.code == "RECORDING_UNAVAILABLE"


async def test_completed_mp4_recording_streams_with_verified_sha256(
    client: AsyncClient, db_session, auditor_token: str, tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "RECORDING_STORAGE_PATH", str(tmp_path))
    web_dir = tmp_path / "web" / "00000000-0000-0000-0000-000000000099"
    web_dir.mkdir(parents=True)
    mp4 = web_dir / "recording.mp4"
    mp4_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom"
    mp4.write_bytes(mp4_bytes)
    digest = hashlib.sha256(mp4_bytes).hexdigest()

    operator = (await db_session.execute(select(User).where(User.username == "operator"))).scalar_one()
    app_row = Application(
        name="Isolated Browser App", hostname="app.internal", port=443, protocol="HTTPS",
        target_url="https://app.internal:443/", start_path="/", environment="PRODUCTION",
        criticality="HIGH", access_mode="ISOLATED_BROWSER", enabled=True, status="ACTIVE",
        recording_required=True,
    )
    db_session.add(app_row)
    await db_session.flush()
    req = AccessRequest(
        request_number=generate_request_number(), user_id=operator.id, application_id=app_row.id,
        protocol="HTTPS", reason="Verify MP4 playback", requested_duration=30, status="ACTIVE",
        approval_required=False, jit_required=True, mfa_required=False, recording_required=True,
    )
    db_session.add(req)
    await db_session.flush()
    sess = Session(
        session_number=generate_request_number().replace("REQ-", "SES-"), user_id=operator.id,
        application_id=app_row.id, request_id=req.id, protocol="HTTPS", status="COMPLETED",
    )
    db_session.add(sess)
    await db_session.flush()
    rec = Recording(
        session_id=sess.id, recording_type="VIDEO", status="COMPLETED",
        file_path=str(mp4), file_size=len(mp4_bytes), file_hash=digest,
        duration_seconds=12, metadata_={"protocol": "HTTPS", "mode": "ISOLATED_BROWSER", "format": "mp4"},
    )
    db_session.add(rec)
    await db_session.commit()

    list_resp = await client.get("/api/v1/recordings/", headers=auth_header(auditor_token))
    assert list_resp.status_code == 200
    item = next(i for i in list_resp.json()["items"] if i["id"] == str(rec.id))
    assert item["format"] == "mp4"
    assert item["integrity"] == "verified"

    stream_resp = await client.get(f"/api/v1/recordings/{rec.id}/stream", headers=auth_header(auditor_token))
    assert stream_resp.status_code == 200
    assert stream_resp.headers["content-type"].startswith("video/mp4")
    assert stream_resp.content == mp4_bytes
