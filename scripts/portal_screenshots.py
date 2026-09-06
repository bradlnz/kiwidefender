#!/usr/bin/env python3
"""Capture the actual portal for documentation, using disposable demo evidence.

Requires the same Playwright installation as portal_browser.py. Never starts a
scanner, collects host telemetry, or contacts an AI provider. No credentials,
sessions, or temporary portal state are exported. The UI is not restyled/mocked.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from playwright.sync_api import expect, sync_playwright
from portal_smoke import PortalHarness


def demo_report():
    findings = []
    for number, severity, package, installed, fixed in (
        (1, "CRITICAL", "demo-parser", "2.4.0", "2.4.1"),
        (2, "HIGH", "demo-http-client", "1.8.2", "1.8.3"),
        (3, "MEDIUM", "demo-archive", "3.1.0", "3.2.0"),
        (4, "LOW", "demo-config", "1.0.0", "1.0.1"),
    ):
        findings.append({
            "VulnerabilityID": f"DEMO-ADVISORY-{number:03d}",
            "PkgName": package,
            "InstalledVersion": installed,
            "FixedVersion": fixed,
            "Severity": severity,
            "Title": "Synthetic documentation example - not a real vulnerability",
            "SeveritySource": "demo-fixture",
        })
    return {
        "SchemaVersion": 2,
        "ArtifactName": "DEMO / sample-app - synthetic report, not a deployed image",
        "ArtifactType": "container_image",
        "Results": [{"Target": "demo-packages", "Vulnerabilities": findings}],
    }


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    dest = Path(os.environ.get("PORTAL_SCREENSHOTS", "test-results/readme"))
    dest.mkdir(parents=True, exist_ok=True)
    harness = PortalHarness(binary)
    demo_key = "synthetic-readme-key-not-valid-never-send"
    external_requests, browser_errors, captures = [], [], []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=os.environ.get("CHROMIUM_PATH"), headless=True)
            context = browser.new_context(
                viewport={"width": 1440, "height": 1000},
                device_scale_factor=1, locale="en-AU", timezone_id="Australia/Brisbane",
                color_scheme="light", reduced_motion="reduce")

            def local_only(route):
                if route.request.url.startswith(harness.origin + "/"):
                    route.continue_()
                else:
                    external_requests.append(route.request.url)
                    route.abort()

            context.route("**/*", local_only)
            page = context.new_page()
            page.on("pageerror", lambda error: browser_errors.append(str(error)))
            page.goto(harness.origin)
            page.locator("#admin-token").fill(harness.admin)
            page.get_by_role("button", name="Unlock console").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            expect(page.get_by_text("Not scanned yet.", exact=False)).to_be_visible()
            page.locator("[data-view=findings]").click()
            page.locator("#scan-file").set_input_files({
                "name": "demo-documentation-report.json", "mimeType": "application/json",
                "buffer": json.dumps(demo_report()).encode()})
            expect(page.get_by_text("DEMO-ADVISORY-001", exact=True)).to_be_visible()
            expect(page.get_by_text("DEMO-ADVISORY-004", exact=True)).to_be_visible()
            critical = page.get_by_role("row").filter(has_text="DEMO-ADVISORY-001")
            critical.get_by_role("button", name="Review →").click()
            page.get_by_label("Finding triage status").select_option("investigating")
            page.get_by_role("button", name="Save status").click()
            expect(page.locator("#detail")).not_to_be_visible()
            page.locator("[data-view=settings]").click()
            page.locator("#openai-model").fill("demo-model-not-connected")
            page.locator("#openai-key").fill(demo_key)
            page.get_by_role("button", name="Save settings").first.click()
            expect(page.get_by_text("KEY SAVED", exact=True)).to_be_visible()
            expect(page.locator("#openai-key")).to_have_value("")
            # Verify that saving did not enable outbound AI operations.
            harness.login()
            status, body, _ = harness.request("GET", "/api/overview")
            state = json.loads(body)
            assert status == 200 and all(not p["enabled"] for p in state["providers"])
            assert len(state["findings"]) == 4
            assert state["telemetry"]["processes"] == []
            assert state["telemetry"]["containers"] == []
            assert state["telemetry"]["calls"] == []

            def capture(name, section, heading):
                page.locator(f"[data-view={section}]").click()
                expect(page.get_by_role("heading", name=heading, exact=True)).to_be_visible()
                expect(page.locator(f"[data-view={section}]")).to_have_attribute("aria-current", "page")
                expect(page.locator("#toast")).not_to_be_visible(timeout=10000)
                page.evaluate("document.fonts.ready")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
                assert demo_key not in page.content() and harness.admin not in page.content()
                assert page.locator("#admin-token").input_value() == ""
                if section == "settings":
                    assert page.locator("#openai-key").input_value() == ""
                output = dest / name
                page.screenshot(path=str(output), full_page=True, animations="disabled")
                captures.append({
                    "file": name, "view": section, "viewport": page.viewport_size,
                    "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                    "bytes": output.stat().st_size})

            capture("portal-overview.png", "overview", "Your security, in focus.")
            capture("portal-findings.png", "findings", "Evidence before assumptions.")
            capture("portal-ai-settings.png", "settings", "AI assistance. Your rules.")
            page.set_viewport_size({"width": 390, "height": 844})
            capture("portal-mobile.png", "overview", "Your security, in focus.")
            page.get_by_role("button", name="Sign out").click()
            expect(page.locator("#login-form")).to_be_visible()
            assert not browser_errors, browser_errors
            assert not external_requests, external_requests
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            evidence = {
                "source_commit": revision,
                "portal_source_commit": "a11357f7a4f6b1874d1ac2f12e0d811b9829d929",
                "browser": browser.version,
                "method": "Live loopback portal rendered by Chromium/Playwright; no UI restyling or mocked API responses",
                "data": "Four synthetic DEMO advisories; empty runtime telemetry; one disabled synthetic provider credential",
                "provider_requests": 0,
                "browser_errors": browser_errors,
                "captures": captures}
            (dest / "capture.json").write_text(json.dumps(evidence, indent=2) + "\n")
            browser.close()
            print("PASS: four live portal screenshots; labelled synthetic findings; no exposed keys, browser errors or outbound browser requests")
    finally:
        harness.close()


if __name__ == "__main__":
    main()
