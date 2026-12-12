"""
Lightweight internal laboratory web application target for SecurePAM.

Exercises real web-application proxy and browser-isolation behaviors:
  - HTML login form (POST /login)
  - HttpOnly session cookies (Set-Cookie / Cookie)
  - 302 redirects (/ -> /login or /dashboard, post-login redirect)
  - Protected dashboard (/dashboard) with CSRF-protected settings form (POST /settings)
  - External static CSS (/static/style.css) and JS (/static/app.js)
  - Live WebSocket status channel (/ws/status)
  - Health endpoint (/health)
"""

import asyncio
import hashlib
import hmac
import html
import os
import secrets
import time
from typing import Dict

from fastapi import Cookie, FastAPI, Form, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

app = FastAPI(title="SecurePAM Lab Internal Admin Portal")

DEMO_USER = os.getenv("LAB_WEB_USER", "opsadmin")
DEMO_PASSWORD = os.getenv("LAB_WEB_PASSWORD", "LabWebPass2026!")
COOKIE_NAME = "lab_portal_session"
_SESSIONS: Dict[str, dict] = {}
_SETTINGS_STATE: Dict[str, str] = {
    "maintenance_banner": "Normal Operations",
    "backup_window": "02:00 UTC",
}

STYLE_CSS = """
body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
.card { max-width: 720px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 1.5rem; }
h1 { margin-top: 0; color: #38bdf8; font-size: 1.4rem; }
label { display: block; margin-top: 0.75rem; font-size: 0.9rem; color: #94a3b8; }
input { width: 100%; padding: 0.5rem; margin-top: 0.25rem; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; box-sizing: border-box; }
button { margin-top: 1rem; padding: 0.55rem 1.1rem; border: none; border-radius: 6px; background: #0284c7; color: #fff; cursor: pointer; font-weight: 600; }
button:hover { background: #0369a1; }
.badge { display: inline-block; padding: 0.2rem 0.5rem; border-radius: 4px; background: #064e3b; color: #6ee7b7; font-size: 0.8rem; }
.error { padding: 0.6rem; background: #7f1d1d; color: #fecaca; border-radius: 6px; margin-bottom: 1rem; }
.row { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
#ws-status { font-family: monospace; font-size: 0.85rem; color: #a7f3d0; }
"""

APP_JS = """
(function() {
  const el = document.getElementById('ws-status');
  if (!el) return;
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const basePath = window.location.pathname.replace(/\\/dashboard\\/?$/, '');
  const wsUrl = proto + '//' + window.location.host + basePath + '/ws/status';
  try {
    const ws = new WebSocket(wsUrl);
    ws.onopen = () => { el.textContent = 'WebSocket connected'; ws.send('ping'); };
    ws.onmessage = (ev) => { el.textContent = 'Live telemetry: ' + ev.data; };
    ws.onerror = () => { el.textContent = 'WebSocket error'; };
    ws.onclose = () => { el.textContent = 'WebSocket closed'; };
  } catch (e) {
    el.textContent = 'WebSocket unavailable';
  }
})();
"""


def _get_session(cookie_val: str | None) -> dict | None:
    if not cookie_val:
        return None
    sess = _SESSIONS.get(cookie_val)
    if not sess:
        return None
    if sess["expires_at"] < time.time():
        _SESSIONS.pop(cookie_val, None)
        return None
    return sess


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "lab-web-target"}


@app.get("/static/style.css")
async def static_css():
    return Response(content=STYLE_CSS, media_type="text/css")


@app.get("/static/app.js")
async def static_js():
    return Response(content=APP_JS, media_type="application/javascript")


@app.get("/")
async def index(lab_portal_session: str | None = Cookie(default=None)):
    if _get_session(lab_portal_session):
        return RedirectResponse(url="dashboard", status_code=302)
    return RedirectResponse(url="login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(error: str = ""):
    err_html = f'<div class="error">{html.escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Internal Admin Portal — Sign In</title>
<link rel="stylesheet" href="static/style.css"></head>
<body>
<div class="card">
  <h1>Internal Admin Portal (Lab Target)</h1>
  {err_html}
  <form method="post" action="login">
    <label>Username <input name="username" autocomplete="username" required /></label>
    <label>Password <input name="password" type="password" autocomplete="current-password" required /></label>
    <button type="submit">Sign In</button>
  </form>
</div>
</body></html>"""


@app.post("/login")
async def login_submit(username: str = Form(...), password: str = Form(...)):
    ok_user = hmac.compare_digest(username.strip(), DEMO_USER)
    ok_pass = hmac.compare_digest(password, DEMO_PASSWORD)
    if not (ok_user and ok_pass):
        return RedirectResponse(url="login?error=Invalid+credentials", status_code=302)
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    _SESSIONS[sid] = {
        "username": username.strip(),
        "csrf": csrf,
        "expires_at": time.time() + 3600,
    }
    resp = RedirectResponse(url="dashboard", status_code=302)
    resp.set_cookie(
        key=COOKIE_NAME,
        value=sid,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    saved: str = "",
    lab_portal_session: str | None = Cookie(default=None),
):
    sess = _get_session(lab_portal_session)
    if not sess:
        return RedirectResponse(url="login", status_code=302)
    banner_msg = '<p class="badge">Settings saved</p>' if saved else ""
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Internal Admin Portal — Dashboard</title>
<link rel="stylesheet" href="static/style.css"></head>
<body>
<div class="card">
  <div class="row">
    <h1>Protected Internal Dashboard</h1>
    <form method="post" action="logout"><button type="submit">Sign Out</button></form>
  </div>
  <p>Authenticated as <strong>{html.escape(sess['username'])}</strong></p>
  <p id="ws-status">Connecting WebSocket...</p>
  {banner_msg}
  <form method="post" action="settings">
    <input type="hidden" name="csrf_token" value="{html.escape(sess['csrf'])}" />
    <label>Maintenance Banner
      <input name="maintenance_banner" value="{html.escape(_SETTINGS_STATE['maintenance_banner'])}" />
    </label>
    <label>Backup Window
      <input name="backup_window" value="{html.escape(_SETTINGS_STATE['backup_window'])}" />
    </label>
    <button type="submit">Update Configuration</button>
  </form>
</div>
<script src="static/app.js"></script>
</body></html>"""


@app.post("/settings")
async def update_settings(
    csrf_token: str = Form(...),
    maintenance_banner: str = Form(...),
    backup_window: str = Form(...),
    lab_portal_session: str | None = Cookie(default=None),
):
    sess = _get_session(lab_portal_session)
    if not sess:
        return RedirectResponse(url="login", status_code=302)
    if not hmac.compare_digest(csrf_token, sess["csrf"]):
        return PlainTextResponse("Invalid CSRF token", status_code=403)
    _SETTINGS_STATE["maintenance_banner"] = maintenance_banner[:120]
    _SETTINGS_STATE["backup_window"] = backup_window[:60]
    return RedirectResponse(url="dashboard?saved=1", status_code=302)


@app.post("/logout")
async def logout(lab_portal_session: str | None = Cookie(default=None)):
    if lab_portal_session:
        _SESSIONS.pop(lab_portal_session, None)
    resp = RedirectResponse(url="login", status_code=302)
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


@app.websocket("/ws/status")
async def ws_status(websocket: WebSocket):
    sid = websocket.cookies.get(COOKIE_NAME)
    sess = _get_session(sid)
    if not sess:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    try:
        while True:
            msg = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
            await websocket.send_text(f"ok:{sess['username']}:{msg}:{int(time.time())}")
    except (WebSocketDisconnect, asyncio.TimeoutError):
        try:
            await websocket.close()
        except Exception:
            pass
