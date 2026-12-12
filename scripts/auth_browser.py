#!/usr/bin/env python3
"""Isolated local-login and RBAC browser check; no live provider requests."""
import os
import sys

from playwright.sync_api import sync_playwright, expect
from portal_smoke import navigate, refresh, PortalHarness, fixture


def main():
    h = PortalHarness(sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal")
    try:
        h.stop()
        h.command = [arg for arg in h.command if not arg.startswith(("--admin-token-file=", "--auth-mode="))]
        h.command.append("--auth-mode=local")
        h.start()
        assert h.ingest(fixture())[0] == 200
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"), headless=True)
            page = browser.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(h.origin)
            expect(page.get_by_role("heading", name="Set up your administrator.")).to_be_visible()
            page.locator("#username").fill("admin")
            page.locator("#admin-token").fill("synthetic-browser-password")
            page.locator("#confirm-password").fill("synthetic-browser-password")
            page.get_by_role("button", name="Create administrator", exact=True).click()
            expect(page.get_by_role("heading", name="Security overview")).to_be_visible()
            expect(page.locator("#login")).to_be_hidden()
            expect(page.locator("#logout")).to_be_hidden()
            navigate(page, "users")
            for name, role in (("admin", "admin"), ("reviewer", "operator"), ("reader", "viewer")):
                page.locator("#user-name").fill(name)
                page.locator("#user-password").fill("synthetic-browser-password")
                page.locator("#user-role").select_option(role)
                with page.expect_response(lambda r: r.url.endswith("/api/users") and r.request.method == "POST") as saved:
                    page.get_by_role("button", name="Save user", exact=True).click()
                assert saved.value.status == 200
                expect(page.locator("#user-password")).to_have_value("")
            assert "synthetic-browser-password" not in page.content()
            h.stop()
            h.command[-1] = "--auth-mode=users"
            h.start()
            page.goto(h.origin)
            expect(page.locator("#username")).to_be_visible()
            for name, role in (("reader", "viewer"), ("reviewer", "operator"), ("admin", "admin")):
                page.locator("#username").fill(name)
                page.locator("#admin-token").fill("synthetic-browser-password")
                page.get_by_role("button", name="Unlock console").click()
                expect(page.locator("#login")).to_be_hidden()
                assert page.request.get(h.origin + "/api/session").json()["user"]["role"] == role
                page.locator(".nav-group > summary").filter(has_text="Workspace").click()
                if role == "admin":
                    expect(page.locator('[data-view="users"]')).to_be_visible()
                else:
                    expect(page.locator('[data-view="users"]')).to_be_hidden()
                    assert page.request.get(h.origin + "/api/users").status == 403
                navigate(page, "findings")
                page.get_by_role("button", name="Review →").click()
                if role == "viewer":
                    expect(page.get_by_role("button", name="Save status")).to_have_count(0)
                    expect(page.get_by_text("Your account has read-only access to this finding.")).to_be_visible()
                else:
                    expect(page.get_by_role("button", name="Save status")).to_be_visible()
                page.locator("#close-detail").click()
                page.locator("#logout").click()
                expect(page.locator("#login")).to_be_visible()
            assert not errors, errors
            browser.close()
        print("PASS: token-free local login, user management, role-specific controls and logout")
    finally:
        h.stop()
        h.temp.cleanup()


if __name__ == "__main__":
    main()
