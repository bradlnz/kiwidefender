#!/usr/bin/env python3
"""Browser regression test. Requires Playwright; never contacts an AI provider."""

import os
from pathlib import Path
import sys
import time

from playwright.sync_api import sync_playwright, expect
from portal_smoke import PortalHarness, fixture


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    h = PortalHarness(binary)
    try:
        assert h.ingest(fixture())[0] == 200
        with sync_playwright() as pw:
            executable = os.environ.get("CHROMIUM_PATH")
            browser = pw.chromium.launch(executable_path=executable, headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            overview_requests = []
            page.on(
                "request",
                lambda request: (
                    overview_requests.append(request.url)
                    if request.url.endswith("/api/overview")
                    else None
                ),
            )
            page.goto(h.origin)
            # Actual WASM assets load under a policy that still blocks JS eval.
            expect(page.locator("#login-form")).to_be_visible()
            # CDP page.evaluate can bypass CSP. Execute a same-origin script normally.
            page.route("**/csp-check.js", lambda route: route.fulfill(content_type="application/javascript", body="try { (0, eval)('1'); document.documentElement.dataset.evalBlocked = 'false'; } catch (e) { document.documentElement.dataset.evalBlocked = String(e instanceof EvalError); }"), times=1)
            page.evaluate("() => { const script = document.createElement('script'); script.src = '/csp-check.js'; document.head.append(script); }")
            # Playwright's wait_for_function itself uses eval in bundled Chromium.
            expect(page.locator("html")).to_have_attribute("data-eval-blocked", "true")
            response = page.request.get(h.origin + "/portal.wasm")
            assert response.status == 200 and response.headers["content-type"] == "application/wasm"
            assert response.body()[:4] == b"\0asm"
            page.locator("#admin-token").fill(h.admin)
            page.get_by_role("button", name="Unlock console").click()
            expect(
                page.get_by_role("heading", name="Your security, in focus.")
            ).to_be_visible()
            # An idle console must not poll or replace the current view.
            loaded = len(overview_requests)
            page.evaluate(
                "window.initialContent = document.querySelector('#content').firstChild"
            )
            page.wait_for_timeout(5500)
            assert len(overview_requests) == loaded
            assert page.evaluate(
                "window.initialContent === document.querySelector('#content').firstChild"
            )
            with page.expect_response(
                lambda response: response.url.endswith("/api/overview")
            ):
                page.locator("#refresh").click()
            assert len(overview_requests) == loaded + 1
            page.locator("[data-view=findings]").click()
            expect(page.locator('input[type="file"]')).to_have_count(0)
            expect(page.get_by_text("TEST-ADVISORY-001", exact=True)).to_be_visible()
            page.get_by_label("Search findings").fill("environment=production")
            expect(page.get_by_text("No matching findings", exact=True)).to_be_visible()
            page.get_by_label("Search findings").fill("environment=test")
            expect(page.get_by_text("TEST-ADVISORY-001", exact=True)).to_be_visible()
            page.get_by_role("button", name="Review →").click()
            expect(page.locator("#detail")).to_be_visible()
            assert page.evaluate("window.pwned === undefined")
            page.get_by_label("Finding triage status").select_option("investigating")
            page.get_by_role("button", name="Save status").click()
            expect(page.locator("#detail")).not_to_be_visible()
            page.locator("[data-view=index]").click()
            expect(
                page.get_by_role("heading", name="Search your fleet.")
            ).to_be_visible()
            page.get_by_label("Record type", exact=True).select_option("package")
            page.get_by_label("Exact tag", exact=True).fill("environment=test")
            with page.expect_response(
                lambda response: (
                    "/api/search?" in response.url and "kind=package" in response.url
                )
            ):
                page.get_by_role("button", name="Search", exact=True).click()
            expect(
                page.get_by_text("example-package v1.0.0", exact=True)
            ).to_be_visible()
            expect(
                page.get_by_role("button", name="Inspect", exact=True)
            ).to_have_count(1)
            page.get_by_role("button", name="Inspect", exact=True).click()
            expect(page.locator("#detail-content")).to_contain_text("test-edge")
            page.get_by_role("button", name="Close finding detail").click()
            expect(page.locator('[data-view="settings"]')).to_have_count(0)
            page.evaluate("location.hash = 'settings'")
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
            # Two host scans expose both a known OS fix and an observed version change.
            host = fixture()
            host.update(
                artifact="host:browser-test",
                artifact_type="linux_host",
                coverage="partial",
                updates={"status": "available", "source": "synthetic checkupdates", "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "packages": [{"name": "linux", "manager": "pacman", "installed": "6.1", "available": "6.4"}]},
            )
            host["inventory"][0].update(
                name="linux",
                version="6.1",
                manager="pacman",
                target="/var/lib/pacman/local/linux-6.1/desc",
                ecosystem="",
            )
            host["findings"][0].update(
                advisory="TEST-OS-001",
                package="linux",
                installed="6.1",
                fixed="6.3",
                target="/var/lib/pacman/local/linux-6.1/desc",
            )
            host["scanned_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 2)
            )
            assert h.ingest(host)[0] == 200
            host["inventory"][0].update(
                version="6.2", target="/var/lib/pacman/local/linux-6.2/desc"
            )
            host["updates"]["packages"][0]["installed"] = "6.2"
            host["findings"][0].update(
                installed="6.2", target="/var/lib/pacman/local/linux-6.2/desc"
            )
            host["scanned_at"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1)
            )
            assert h.ingest(host)[0] == 200
            with page.expect_response(
                lambda response: response.url.endswith("/api/overview")
            ):
                page.locator("#refresh").click()
            page.locator("[data-view=patches]").click()
            expect(
                page.get_by_role("heading", name="Track OS security patches.")
            ).to_be_visible()
            expect(page.get_by_text("TEST-OS-001", exact=True)).to_be_visible()
            expect(page.get_by_text("6.3", exact=True)).to_be_visible()
            expect(page.get_by_text("6.4", exact=True)).to_be_visible()
            expect(page.get_by_text("6.1", exact=True)).to_be_visible()

            # Synthetic detection verifies UI defaults without using a real account.
            def local_login(route):
                response = route.fetch()
                payload = response.json()
                payload["providers"].insert(
                    0,
                    {
                        "id": "codex",
                        "local": True,
                        "model": "CLI default",
                        "configured": True,
                        "enabled": True,
                    },
                )
                route.fulfill(response=response, json=payload)

            page.route("**/api/overview", local_login, times=1)
            with page.expect_response(
                lambda response: response.url.endswith("/api/overview")
            ):
                page.locator("#refresh").click()
            page.locator("[data-view=patches]").click()
            page.get_by_role("button", name="Review →", exact=True).click()
            expect(page.get_by_label("AI provider", exact=True)).to_have_value("codex")
            page.get_by_role("button", name="Close finding detail").click()
            # View all real empty states without introducing fake runtime counters.
            for section in ("processes", "containers", "calls", "audit", "overview"):
                page.locator(f"[data-view={section}]").click()
                expect(page.locator(f"[data-view={section}]")).to_have_attribute(
                    "aria-current", "page"
                )
            screenshots = os.environ.get("PORTAL_SCREENSHOTS")
            if screenshots:
                dest = Path(screenshots)
                dest.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(dest / "portal-overview.png"), full_page=True)
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator("[data-view=index]").click()
            expect(
                page.get_by_role("heading", name="Search your fleet.")
            ).to_be_visible()
            assert page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            page.locator("[data-view=overview]").click()
            expect(
                page.get_by_role("heading", name="Your security, in focus.")
            ).to_be_visible()
            assert page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            if screenshots:
                page.screenshot(path=str(dest / "portal-mobile.png"), full_page=True)
            page.get_by_role("button", name="Sign out").click()
            expect(page.locator("#login-form")).to_be_visible()
            assert not errors, errors
            browser.close()
            print(
                "PASS: desktop/mobile navigation, login/logout, appliance ingestion, tagged search, XSS-safe rendering, triage, removed settings route"
            )
    finally:
        h.close()


if __name__ == "__main__":
    main()
