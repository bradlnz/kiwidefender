#!/usr/bin/env python3
"""Browser regression test. Requires Playwright; never contacts an AI provider."""
import json
import os
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright, expect
from portal_smoke import PortalHarness, fixture


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    h = PortalHarness(binary)
    try:
        with sync_playwright() as pw:
            executable = os.environ.get("CHROMIUM_PATH")
            browser = pw.chromium.launch(executable_path=executable, headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(h.origin)
            page.locator("#admin-token").fill(h.admin)
            page.get_by_role("button", name="Unlock console").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            expect(page.get_by_text("Not scanned yet.", exact=False)).to_be_visible()
            page.locator("[data-view=findings]").click()
            page.locator("#scan-file").set_input_files({"name": "fixture.json", "mimeType": "application/json", "buffer": json.dumps(fixture()).encode()})
            expect(page.get_by_text("TEST-ADVISORY-001", exact=True)).to_be_visible()
            page.get_by_role("button", name="Review →").click()
            expect(page.locator("#detail")).to_be_visible()
            assert page.evaluate("window.pwned === undefined")
            page.get_by_label("Finding triage status").select_option("investigating")
            page.get_by_role("button", name="Save status").click()
            expect(page.locator("#detail")).not_to_be_visible()
            page.locator("[data-view=settings]").click()
            page.locator("#openai-model").fill("test-model")
            page.locator("#openai-key").fill("synthetic-browser-test-key-never-send")
            page.get_by_role("button", name="Save settings").first.click()
            expect(page.get_by_text("KEY SAVED", exact=True)).to_be_visible()
            expect(page.locator("#openai-key")).to_have_value("")
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
            assert "synthetic-browser-test-key-never-send" not in page.content()
            # View all real empty states without introducing fake runtime counters.
            for section in ("processes", "containers", "calls", "audit", "overview"):
                page.locator(f"[data-view={section}]").click()
                expect(page.locator(f"[data-view={section}]")).to_have_attribute("aria-current", "page")
            screenshots = os.environ.get("PORTAL_SCREENSHOTS")
            if screenshots:
                dest = Path(screenshots)
                dest.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(dest / "portal-overview.png"), full_page=True)
                page.locator("[data-view=settings]").click()
                expect(page.locator("#openai-model")).to_be_visible()
                page.screenshot(path=str(dest / "portal-settings.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator("[data-view=overview]").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            if screenshots:
                page.screenshot(path=str(dest / "portal-mobile.png"), full_page=True)
            page.get_by_role("button", name="Sign out").click()
            expect(page.locator("#login-form")).to_be_visible()
            assert not errors, errors
            browser.close()
            print("PASS: desktop/mobile navigation, login/logout, scan import, XSS-safe rendering, triage, write-only keys, no browser-storage credentials")
    finally:
        h.close()


if __name__ == "__main__":
    main()
