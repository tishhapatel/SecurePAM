"""
Lightweight functional internal web applications for SecurePAM demonstration.
Runs either:
  APP_MODE=admin   -> Internal Administration Portal (STANDARD_PROXY target)
  APP_MODE=finance -> Sensitive Finance Portal (ISOLATED_BROWSER target, synthetic lab data)
Uses server-side sessions + HMAC-signed HttpOnly cookies (zero external dependencies).
"""

import hashlib
import hmac
import html
import http.cookies
import json
import os
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_MODE = os.environ.get("APP_MODE", "admin").strip().lower()
PORT = int(os.environ.get("APP_PORT", "8080"))
APP_USER = os.environ.get("APP_USER", "portaladmin" if APP_MODE == "admin" else "financeuser")
APP_PASSWORD = os.environ.get("APP_PASSWORD")
if not APP_PASSWORD:
    raise RuntimeError("APP_PASSWORD must be set")
SESSION_SIGNING_KEY = os.environ.get("SESSION_SIGNING_KEY", secrets.token_hex(32)).encode("utf-8")
SESSION_TTL_SECONDS = 3600

SESSIONS_LOCK = threading.Lock()
SESSIONS: dict[str, dict] = {}
ADMIN_STATE = {
    "maintenance_mode": False,
    "telemetry_flush_count": 0,
    "last_action": "Initialized",
}

SYNTHETIC_LEDGER = [
    {"id": "LAB-TXN-1001", "dept": "Cyber Research Lab", "category": "Compute Grant", "amount_inr": "145,000.00", "status": "APPROVED (SYNTHETIC)"},
    {"id": "LAB-TXN-1002", "dept": "Forensic Telemetry", "category": "SIEM Storage", "amount_inr": "82,400.00", "status": "SETTLED (SYNTHETIC)"},
    {"id": "LAB-TXN-1003", "dept": "Identity Engineering", "category": "HSM Maintenance", "amount_inr": "210,000.00", "status": "PENDING AUDIT (SYNTHETIC)"},
    {"id": "LAB-TXN-1004", "dept": "Network Security", "category": "Bastion Licensing", "amount_inr": "64,500.00", "status": "APPROVED (SYNTHETIC)"},
]


def _sign_sid(sid: str) -> str:
    sig = hmac.new(SESSION_SIGNING_KEY, sid.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{sid}.{sig}"


def _verify_sid(cookie_val: str) -> str | None:
    if "." not in cookie_val:
        return None
    sid, sig = cookie_val.rsplit(".", 1)
    expected = hmac.new(SESSION_SIGNING_KEY, sid.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    with SESSIONS_LOCK:
        sess = SESSIONS.get(sid)
        if not sess or sess["expires_at"] < time.time():
            SESSIONS.pop(sid, None)
            return None
        return sid


def _layout(title: str, body: str, badge: str) -> bytes:
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 2rem; }}
  .container {{ max-width: 920px; margin: 0 auto; }}
  .card {{ background: #111b2e; border: 1px solid #23334d; border-radius: 12px; padding: 1.5rem; margin-bottom: 1rem; }}
  .banner {{ background: #3b1f0b; border: 1px solid #d97706; color: #fcd34d; padding: 0.75rem 1rem; border-radius: 8px; margin-bottom: 1rem; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.75rem; background: #1e3a5f; color: #93c5fd; }}
  input, button {{ font: inherit; padding: 0.55rem 0.9rem; border-radius: 8px; border: 1px solid #334155; }}
  input {{ background: #0f172a; color: #f8fafc; width: 100%; box-sizing: border-box; margin-bottom: 0.75rem; }}
  button {{ background: #2563eb; color: #fff; border: none; cursor: pointer; font-weight: 600; }}
  button.secondary {{ background: #334155; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.75rem; }}
  th, td {{ text-align: left; padding: 0.6rem; border-bottom: 1px solid #1e293b; font-size: 0.9rem; }}
  .row {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
  .err {{ color: #fca5a5; margin-top: 0.5rem; }}
</style>
</head>
<body><div class="container">
<div class="row" style="margin-bottom: 1rem;">
  <h1 style="margin:0;">{html.escape(title)}</h1>
  <span class="badge">{html.escape(badge)}</span>
</div>
{body}
</div></body></html>"""
    return doc.encode("utf-8")


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "SecurePAM-LabPortal/1.0"

    def log_message(self, fmt, *args):
        print(f"[{APP_MODE}] {self.address_string()} - {fmt % args}", flush=True)

    def _current_session(self) -> tuple[str | None, dict | None]:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None, None
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None, None
        morsel = jar.get("pam_portal_sid")
        if not morsel:
            return None, None
        sid = _verify_sid(morsel.value)
        if not sid:
            return None, None
        with SESSIONS_LOCK:
            return sid, SESSIONS.get(sid)

    def _send(self, code: int, content: bytes, content_type: str = "text/html; charset=utf-8", extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(content)

    def _redirect(self, location: str, extra_headers=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            payload = json.dumps({"ok": True, "app": APP_MODE, "host": socket.gethostname()}).encode("utf-8")
            return self._send(200, payload, "application/json")

        sid, sess = self._current_session()

        if path == "/":
            return self._redirect("/dashboard" if sess else "/login")

        if path == "/login":
            if sess:
                return self._redirect("/dashboard")
            title = "Internal Administration Portal" if APP_MODE == "admin" else "Sensitive Finance Portal"
            badge = "STANDARD_PROXY LAB" if APP_MODE == "admin" else "ISOLATED_BROWSER LAB"
            notice = (
                "<div class='banner'>SYNTHETIC LABORATORY PORTAL — All records are synthetic M.Tech demonstration data.</div>"
                if APP_MODE == "finance"
                else ""
            )
            body = f"""{notice}
<div class="card" style="max-width:420px;margin:2rem auto;">
  <h2 style="margin-top:0;">Sign In</h2>
  <p style="color:#94a3b8;font-size:0.9rem;">Server-side session authentication required.</p>
  <form method="POST" action="login">
    <label>Username<input name="username" required autocomplete="username" /></label>
    <label>Password<input name="password" type="password" required autocomplete="current-password" /></label>
    <button type="submit">Authenticate</button>
  </form>
</div>"""
            return self._send(200, _layout(title, body, badge))

        if not sess:
            if path.startswith("/api/"):
                return self._send(401, json.dumps({"detail": "Authentication required"}).encode(), "application/json")
            return self._redirect("/login")

        if path == "/api/status":
            with SESSIONS_LOCK:
                active = len(SESSIONS)
            return self._send(200, json.dumps({
                "ok": True,
                "app_mode": APP_MODE,
                "user": sess["user"],
                "host": socket.gethostname(),
                "active_portal_sessions": active,
                "admin_state": ADMIN_STATE if APP_MODE == "admin" else None,
            }).encode(), "application/json")

        if path == "/export.csv" and APP_MODE == "finance":
            lines = ["id,department,category,amount_inr,status"]
            for row in SYNTHETIC_LEDGER:
                lines.append(f"{row['id']},{row['dept']},{row['category']},\"{row['amount_inr']}\",{row['status']}")
            data = ("\n".join(lines) + "\n").encode("utf-8")
            return self._send(
                200,
                data,
                "text/csv; charset=utf-8",
                [("Content-Disposition", 'attachment; filename="synthetic-lab-ledger.csv"')],
            )

        if path == "/dashboard":
            if APP_MODE == "admin":
                with SESSIONS_LOCK:
                    active_cnt = len(SESSIONS)
                body = f"""
<div class="card">
  <div class="row">
    <div><strong>Signed in as:</strong> {html.escape(sess['user'])} &nbsp;|&nbsp; <strong>Host:</strong> {html.escape(socket.gethostname())}</div>
    <form method="POST" action="logout" style="margin:0;"><button class="secondary" type="submit">Sign Out</button></form>
  </div>
</div>
<div class="card">
  <h2 style="margin-top:0;">Administrative Operations</h2>
  <p>Maintenance Mode: <strong>{'ENABLED' if ADMIN_STATE['maintenance_mode'] else 'DISABLED'}</strong></p>
  <p>Telemetry Flush Count: <strong>{ADMIN_STATE['telemetry_flush_count']}</strong></p>
  <p>Last Operation: <strong>{html.escape(ADMIN_STATE['last_action'])}</strong></p>
  <p>Active Portal Sessions: <strong>{active_cnt}</strong></p>
  <div class="row" style="justify-content:flex-start;margin-top:1rem;">
    <form method="POST" action="action" style="margin:0;">
      <input type="hidden" name="op" value="toggle_maintenance" />
      <button type="submit">Toggle Maintenance Flag</button>
    </form>
    <form method="POST" action="action" style="margin:0;">
      <input type="hidden" name="op" value="flush_telemetry" />
      <button type="submit" class="secondary">Run Harmless Config Check</button>
    </form>
  </div>
</div>"""
                return self._send(200, _layout("Internal Administration Portal", body, "STANDARD_PROXY LAB"))

            rows_html = "".join(
                f"<tr><td>{html.escape(r['id'])}</td><td>{html.escape(r['dept'])}</td>"
                f"<td>{html.escape(r['category'])}</td><td>INR {html.escape(r['amount_inr'])}</td>"
                f"<td>{html.escape(r['status'])}</td></tr>"
                for r in SYNTHETIC_LEDGER
            )
            body = f"""
<div class="banner">SYNTHETIC LABORATORY FINANCIAL RECORDS — FOR M.TECH PAM ISOLATED BROWSER DEMONSTRATION ONLY (NO REAL FINANCIAL DATA)</div>
<div class="card">
  <div class="row">
    <div><strong>Analyst:</strong> {html.escape(sess['user'])} &nbsp;|&nbsp; <strong>Host:</strong> {html.escape(socket.gethostname())}</div>
    <div class="row">
      <a href="export.csv" style="color:#93c5fd;font-weight:600;">Download Synthetic CSV</a>
      <form method="POST" action="logout" style="margin:0;"><button class="secondary" type="submit">Sign Out</button></form>
    </div>
  </div>
</div>
<div class="card">
  <h2 style="margin-top:0;">Protected Treasury &amp; Budget Ledger (Synthetic)</h2>
  <table>
    <thead><tr><th>Ref ID</th><th>Department</th><th>Category</th><th>Allocation</th><th>Status</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
</div>"""
            return self._send(200, _layout("Sensitive Finance Portal", body, "ISOLATED_BROWSER LAB"))

        return self._send(404, _layout("Not Found", "<div class='card'><p>Resource not found.</p></div>", APP_MODE.upper()))

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw_body).items()}

        if path == "/login":
            user = form.get("username", "").strip()
            pw = form.get("password", "")
            if hmac.compare_digest(user, APP_USER) and hmac.compare_digest(pw, APP_PASSWORD):
                sid = secrets.token_urlsafe(24)
                with SESSIONS_LOCK:
                    SESSIONS[sid] = {"user": user, "expires_at": time.time() + SESSION_TTL_SECONDS}
                cookie_val = _sign_sid(sid)
                return self._redirect(
                    "/dashboard",
                    [("Set-Cookie", f"pam_portal_sid={cookie_val}; Path=/; HttpOnly; SameSite=Lax")],
                )
            title = "Internal Administration Portal" if APP_MODE == "admin" else "Sensitive Finance Portal"
            body = """
<div class="card" style="max-width:420px;margin:2rem auto;">
  <h2 style="margin-top:0;">Sign In</h2>
  <p class="err">Invalid credentials.</p>
  <form method="POST" action="login">
    <label>Username<input name="username" required /></label>
    <label>Password<input name="password" type="password" required /></label>
    <button type="submit">Authenticate</button>
  </form>
</div>"""
            return self._send(401, _layout(title, body, APP_MODE.upper()))

        sid, sess = self._current_session()
        if not sess:
            return self._redirect("/login")

        if path == "/logout":
            with SESSIONS_LOCK:
                if sid:
                    SESSIONS.pop(sid, None)
            return self._redirect(
                "/login",
                [("Set-Cookie", "pam_portal_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")],
            )

        if path == "/action" and APP_MODE == "admin":
            op = form.get("op", "")
            if op == "toggle_maintenance":
                ADMIN_STATE["maintenance_mode"] = not ADMIN_STATE["maintenance_mode"]
                ADMIN_STATE["last_action"] = f"Maintenance flag set to {ADMIN_STATE['maintenance_mode']} by {sess['user']}"
            elif op == "flush_telemetry":
                ADMIN_STATE["telemetry_flush_count"] += 1
                ADMIN_STATE["last_action"] = f"Config verification run #{ADMIN_STATE['telemetry_flush_count']} by {sess['user']}"
            return self._redirect("/dashboard")

        return self._send(404, _layout("Not Found", "<div class='card'><p>Unknown action.</p></div>", APP_MODE.upper()))


if __name__ == "__main__":
    print(f"Starting {APP_MODE} portal on 0.0.0.0:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), PortalHandler).serve_forever()
