#!/usr/bin/env python3
"""Real portal UI: delayed requests, runtime details, gauges and mobile layout."""
import os
from datetime import datetime, timezone
import sys

from playwright.sync_api import expect, sync_playwright
from portal_smoke import PortalHarness, runtime_fixture


def main():
    h = PortalHarness(sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal")
    try:
        repo_root = h.root / "repositories"
        repo = repo_root / "ui-repository"
        repo.mkdir(parents=True)
        (repo / "Dockerfile").write_text("FROM scratch\nUSER root\n")
        (repo / "app.py").write_text("def broken():\n    return missing_name\n")
        h.stop()
        h.command.append(f"--repositories-root={repo_root}")
        h.start()
        fixture = runtime_fixture()
        for event in fixture["events"]:
            if event["id"] == "demo-docker.sample-1":
                event["data"].update(memory_bytes=0, pids=0, rx_bytes=0, tx_bytes=0)
        assert h.ingest(fixture, "/v1/events")[0] == 200
        now = datetime.now(timezone.utc).isoformat()
        host = dict(format="kiwidefender.scan/v1", artifact="test-host", artifact_type="linux_host", source="kiwidefender_osv", scanned_at=now, packages=1, coverage="partial", findings=[],
                    inventory=[dict(name="test-kernel",version="1.0",manager="pacman",architecture="x86_64",target="/test/packages")],
                    updates=dict(status="available",source="synthetic-test-repository",checked_at=now,packages=[dict(name="test-kernel",manager="pacman",installed="1.0",available="1.1")]))
        assert h.ingest(host)[0] == 200
        repo = dict(host, artifact="/test/repository", artifact_type="repository", updates=None)
        repo.pop("updates")
        assert h.ingest(repo)[0] == 200
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"), headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            held = []
            page.route("**/api/auth", lambda route: held.append(route), times=1)
            page.goto(h.origin)
            expect(page.locator("#boot .skeleton")).to_be_visible()
            # Static startup feedback precedes the WASM application's auth request.
            for _ in range(100):
                if held:
                    break
                page.wait_for_timeout(50)
            assert held, "WASM did not request authentication within five seconds"
            assert page.locator(".skeleton-line").first.evaluate("e => getComputedStyle(e).animationName") == "none"
            held.pop().continue_()
            expect(page.locator("#login-form")).to_be_visible()
            page.route("**/api/overview", lambda route: held.append(route), times=1)
            page.locator("#admin-token").fill(h.admin)
            page.get_by_role("button", name="Unlock console").click()
            expect(page.locator("#content .skeleton")).to_be_visible()
            expect(page.locator("#content")).to_have_attribute("aria-busy", "true")
            held.pop().continue_()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()

            # A failed refresh retains the current screen and clears its busy state.
            page.route("**/api/overview", lambda route: held.append(route), times=1)
            page.locator("#refresh").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            held.pop().fulfill(status=503, content_type="application/json", body='{"error":"Synthetic unavailable response"}')
            expect(page.locator("#refresh")).to_be_enabled()
            expect(page.locator("#content .skeleton")).to_have_count(0)

            for section, title in (("index", "Loading fleet records…"), ("findings", "Loading findings…"), ("users", "Loading users…")):
                pattern = "**/api/users" if section == "users" else "**/api/search?*"
                page.route(pattern, lambda route: held.append(route), times=1)
                page.locator(f"[data-view={section}]").click()
                expect(page.locator("#content .skeleton")).to_be_visible()
                expect(page.locator("#content .skeleton")).to_contain_text(title)
                held.pop().continue_()
                expect(page.locator("#content .skeleton")).to_have_count(0)

            page.locator("[data-view=index]").click()
            expect(page.get_by_role("heading", name="Fleet records", exact=True)).to_be_visible()
            page.route("**/api/search?*", lambda route: held.append(route), times=1)
            page.get_by_role("button", name="Search", exact=True).click()
            expect(page.get_by_role("heading", name="Fleet records", exact=True)).to_be_visible()
            expect(page.locator("#content .skeleton")).to_have_count(0)
            held.pop().continue_()

            for width in (1440, 390):
                page.set_viewport_size({"width": width, "height": 1000})
                for section, title, evidence in (
                    ("processes", "Process details", "demo-namespace"),
                    ("containers", "Container details", "demo/workload:documentation"),
                    ("calls", "Agent call details", "unmatched_self_reported_identity"),
                ):
                    page.locator(f"[data-view={section}]").click()
                    expect(page.locator(f"[data-view={section}]")).to_have_attribute("aria-current", "page")
                    expect(page.locator(".chart-bar").first).to_be_visible()
                    # Chart bars are real keyboard-operable buttons opening details.
                    page.locator(".chart-bar").first.focus()
                    page.keyboard.press("Enter")
                    expect(page.get_by_role("heading", name=title, exact=True)).to_be_visible()
                    expect(page.locator("#detail-content")).to_contain_text(evidence)
                    if section == "containers":
                        meter = page.locator("#detail-content meter")
                        expect(meter).to_have_attribute("value", str(192 * 1024 * 1024))
                        expect(meter).to_have_attribute("max", str(256 * 1024 * 1024))
                    page.get_by_text("Collected metadata (JSON)", exact=True).click()
                    expect(page.locator("#detail-content pre")).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.keyboard.press("Escape")
                    expect(page.locator("#detail")).not_to_be_visible()
                    page.get_by_role("button", name="Inspect", exact=True).first.click()
                    expect(page.get_by_role("heading", name=title, exact=True)).to_be_visible()
                    if section == "containers":
                        expect(page.locator("#detail-content meter")).to_have_attribute("value", "0")
                        expect(page.locator("#detail-content .runtime-gauges")).to_contain_text("0 B / 256.0 MiB")
                    page.locator("#close-detail").click()
                for section in ("patches",):
                    page.locator(f"[data-view={section}]").click()
                    expect(page.locator(f"[data-view={section}]")).to_have_attribute("aria-current", "page")
                    expect(page.locator("#content .skeleton")).to_have_count(0)
                    page.get_by_role("button", name="Inspect package", exact=True).first.click()
                    expect(page.get_by_role("dialog", name="Package details", exact=True)).to_be_visible()
                    expect(page.locator("#detail-content")).to_contain_text("x86_64")
                    expect(page.locator("#detail-content")).to_contain_text("/test/packages")
                    if section == "patches": expect(page.locator("#detail-content")).to_contain_text("1.1")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.keyboard.press("Escape")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.locator("[data-view=code]").click()
            row = page.get_by_role("row").filter(has_text="ui-repository")
            expect(row).to_be_visible()
            row.get_by_role("button", name="Analyze folder", exact=True).click()
            expect(page.locator("#content")).to_contain_text("local-repository:ui-repository", timeout=30000)
            expect(page.get_by_role("heading", name="Source files", exact=True)).to_be_visible()
            page.get_by_role("row").filter(has_text="app.py").filter(has=page.get_by_role("button", name="View issues", exact=True)).get_by_role("button", name="View issues", exact=True).click()
            page.get_by_role("button", name="Review issue", exact=True).first.click()
            expect(page.get_by_role("dialog", name="Code issue details", exact=True)).to_be_visible()
            expect(page.locator("#detail-content")).to_contain_text("app.py:")
            page.keyboard.press("Escape")
            page.get_by_label("Code issue category", exact=True).select_option("reliability")
            expect(page.locator("#content")).to_contain_text("ruff:F821")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.locator("[data-view=integrations]").click()
            expect(page.get_by_role("heading", name="MCP not configured", exact=True)).to_be_visible()
            expect(page.locator("#content")).not_to_contain_text("security.example")
            assert not errors, errors
            browser.close()
        print("PASS: bootstrap/screen/search/user skeletons, refresh failure recovery, reduced motion, runtime charts, detail panels, keyboard and mobile")
    finally:
        h.close()


if __name__ == "__main__":
    main()
