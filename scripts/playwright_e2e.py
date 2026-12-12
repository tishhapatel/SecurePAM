"""
Playwright E2E smoke test for SecurePAM (DEV_MODE).

Requires the live SecurePAM frontend & backend to be running (defaults:
FRONTEND_URL=http://localhost:3002). Run with the Python interpreter that has
`playwright` installed (e.g. `python scripts/playwright_e2e.py`).
"""

import os
import sys
from playwright.sync_api import sync_playwright

FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:3002").rstrip("/")
if FRONTEND_URL.startswith("http://") and FRONTEND_URL.endswith(":80"):
    FRONTEND_URL = FRONTEND_URL[:-3]
USERNAME = os.environ.get("SECUREPAM_USER", "admin")
PASSWORD = os.environ.get("SECUREPAM_PASSWORD", "admin123")


def main() -> int:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()

        page.goto(f"{FRONTEND_URL}/login", wait_until="networkidle")
        page.get_by_placeholder("Username").fill(USERNAME)
        page.get_by_placeholder("Password").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()

        page.wait_for_url(f"{FRONTEND_URL}/", timeout=15000)

        page.goto(f"{FRONTEND_URL}/assets", wait_until="networkidle")
        page.wait_for_selector("h1", timeout=10000)

        page.goto(f"{FRONTEND_URL}/admin/asset-activity", wait_until="networkidle")
        heading = page.locator("h1").inner_text()
        assert "Asset Activity" in heading, f"Unexpected heading: {heading!r}"
        body_text = page.locator("body").inner_text()
        assert "/var/ossec/bin/agent_control -l" in body_text or "No asset activity" in body_text

        browser.close()
        print(f"Playwright E2E smoke test PASSED ({FRONTEND_URL})")
        return 0


if __name__ == "__main__":
    sys.exit(main())
