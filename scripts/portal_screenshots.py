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
import signal
import time
import sys

from playwright.sync_api import expect, sync_playwright
from observability_browser import demo_trace
from portal_smoke import PortalHarness, runtime_fixture, navigate


def demo_report():
    findings = []
    for number, severity, package, installed, fixed in (
        (1, "CRITICAL", "demo-parser", "2.4.0", "2.4.1"),
        (2, "HIGH", "demo-http-client", "1.8.2", "1.8.3"),
        (3, "MEDIUM", "demo-archive", "3.1.0", "3.2.0"),
        (4, "LOW", "demo-config", "1.0.0", "1.0.1"),
    ):
        findings.append({
            "advisory": f"DEMO-ADVISORY-{number:03d}",
            "package": package,
            "installed": installed,
            "fixed": fixed,
            "severity": severity,
            "title": "Synthetic documentation example - not a real vulnerability",
            "severity_source": "demo-fixture",
            "target": "demo-packages",
        })
    return {
        "format": "kiwidefender.scan/v1",
        "artifact": "DEMO / sample-app - synthetic report, not a deployed image",
        "artifact_type": "container_image",
        "scanned_at": "2026-09-07T00:00:00Z",
        "source": "kiwidefender_osv",
        "scanner_version": "demo",
        "tags": {"environment": "demo", "region": "brisbane"},
        "packages": 4,
        "findings": findings,
    }


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    dest = Path(os.environ.get("PORTAL_SCREENSHOTS", "test-results/readme"))
    dest.mkdir(parents=True, exist_ok=True)
    harness = PortalHarness(binary)
    harness.stop()
    harness.command = [arg for arg in harness.command if not arg.startswith(("--admin-token-file=", "--auth-mode="))]
    repo_root = harness.root / "repositories"
    (repo_root / "demo-repository" / ".git").mkdir(parents=True)
    harness.command.append(f"--repositories-root={repo_root}")
    harness.start()
    second_token = "synthetic-second-appliance-token-" + "b" * 32
    (harness.secrets / "appliances.json").write_text(json.dumps({"demo-edge-a": harness.appliance, "demo-edge-b": second_token}))
    harness.process.send_signal(signal.SIGHUP)
    time.sleep(0.2)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    external_requests, browser_errors, captures = [], [], []
    try:
        report = demo_report()
        report["scanned_at"] = now
        assert harness.ingest(report)[0] == 200
        for node, token in (("demo-edge-a", harness.appliance), ("demo-edge-b", second_token)):
            host = dict(format="kiwidefender.scan/v1", artifact="host:" + node,
                        artifact_type="linux_host", scanned_at=now, source="kiwidefender_osv",
                        scanner_version="documentation-fixture", coverage="partial", warnings=["Synthetic documentation inventory; not a host assessment"],
                        tags={"environment": "demo", "region": "brisbane"}, packages=1, findings=[],
                        inventory=[dict(name="demo-kernel", version="6.1", manager="pacman", architecture="x86_64", target="/demo/package-db")],
                        updates=dict(status="available", source="synthetic repository fixture", checked_at=now,
                                     packages=[dict(name="demo-kernel", manager="pacman", installed="6.1", available="6.2")]))
            assert harness.ingest(host, token=token)[0] == 200
            assert harness.ingest(dict(format="kiwidefender.heartbeat/v1", at=now, complete=False,
                                       tags=host["tags"]), "/v1/heartbeat", token)[0] == 200
        repo = dict(format="kiwidefender.scan/v1", artifact="/demo/repos/sample-service", artifact_type="repository", scanned_at=now, source="kiwidefender_osv", scanner_version="documentation-fixture", coverage="partial", warnings=["Synthetic repository documentation fixture; not an assessment of real code"], packages=1, inventory=[dict(name="demo-library",version="1.0",manager="npm",ecosystem="npm",target="package-lock.json")], findings=[])
        assert harness.ingest(repo)[0] == 200
        assert harness.ingest(runtime_fixture(), "/v1/events")[0] == 200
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
            expect(page.get_by_role("heading", name="Set up your administrator.")).to_be_visible()
            setup_image = dest / "portal-setup.png"
            page.screenshot(path=str(setup_image), full_page=True, animations="disabled")
            captures.append({"file": setup_image.name, "view": "setup", "viewport": page.viewport_size,
                             "sha256": hashlib.sha256(setup_image.read_bytes()).hexdigest(), "bytes": setup_image.stat().st_size})
            page.locator("#username").fill("demo-admin")
            page.locator("#admin-token").fill("synthetic-readme-password")
            page.locator("#confirm-password").fill("synthetic-readme-password")
            page.get_by_role("button", name="Create administrator", exact=True).click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            navigate(page, "findings")
            expect(page.get_by_text("DEMO-ADVISORY-001", exact=True)).to_be_visible()
            expect(page.get_by_text("DEMO-ADVISORY-004", exact=True)).to_be_visible()
            critical = page.get_by_role("row").filter(has_text="DEMO-ADVISORY-001")
            critical.get_by_role("button", name="Review →").click()
            page.get_by_label("Finding triage status").select_option("investigating")
            page.get_by_role("button", name="Save status").click()
            expect(page.locator("#detail")).not_to_be_visible()
            status, body, headers = harness.request("POST", "/api/login", {"username": "demo-admin", "password": "synthetic-readme-password"}, auth=False)
            assert status == 200
            harness.cookie = headers["Set-Cookie"].split(";", 1)[0]
            harness.csrf = json.loads(body)["csrf"]
            status, body, _ = harness.request("GET", "/api/overview")
            state = json.loads(body)
            assert status == 200 and all(not p["enabled"] for p in state["providers"])
            assert len(state["findings"]) == 4
            assert len(state["telemetry"]["processes"]) == 3
            assert len(state["telemetry"]["containers"]) == 3
            assert len(state["telemetry"]["calls"]) == 3

            def capture(name, section, heading, detail=False):
                if not detail:
                    navigate(page, section)
                expect(page.get_by_role("heading", name=heading, exact=True).last).to_be_visible()
                expect(page.locator(f"[data-view={section}]")).to_have_attribute("aria-current", "page")
                expect(page.locator("#toast")).not_to_be_visible(timeout=10000)
                expect(page.locator("#content .skeleton")).to_have_count(0)
                page.evaluate("document.fonts.ready")
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
                assert harness.admin not in page.content()
                assert page.locator("#admin-token").input_value() == ""
                output = dest / name
                page.screenshot(path=str(output), full_page=not detail, animations="disabled")
                captures.append({
                    "file": name, "view": section, "viewport": page.viewport_size,
                    "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                    "bytes": output.stat().st_size})

            capture("portal-overview.png", "overview", "Your security, in focus.")
            capture("portal-findings.png", "findings", "Evidence before assumptions.")
            capture("portal-fleet.png", "index", "Search your fleet.")
            capture("portal-patches.png", "patches", "Track OS security patches.")
            page.get_by_role("button", name="Inspect package", exact=True).first.click()
            expect(page.locator("#detail-content .skeleton")).to_have_count(0)
            capture("portal-package-details.png", "patches", "demo-kernel", detail=True)
            page.locator("#close-detail").click()
            capture("portal-code.png", "code", "Inspect local repositories.")
            capture("portal-processes.png", "processes", "Processes")
            capture("portal-containers.png", "containers", "Containers")
            page.locator(".chart-bar").first.click()
            capture("portal-container-details.png", "containers", "Container details", detail=True)
            page.locator("#close-detail").click()
            capture("portal-calls.png", "calls", "Instrumented calls")
            # Record only an authenticated session: onboarding and credentials stay out of video.
            original_page = page
            video_context = browser.new_context(viewport={"width": 1440, "height": 1000},
                storage_state=context.storage_state(), color_scheme="light", reduced_motion="reduce",
                record_video_dir=str(harness.root / "video"), record_video_size={"width": 1440, "height": 1000})
            video_context.route("**/*", local_only)
            page = video_context.new_page()
            page.on("pageerror", lambda error: browser_errors.append(str(error)))
            page.goto(harness.origin)
            navigate(page, "observability")
            expect(page.get_by_text("No supported SQL database spans in this range", exact=True)).to_be_visible()
            page.wait_for_timeout(1200)
            assert harness.ingest(demo_trace(), "/v1/traces")[0] == 200
            page.get_by_role("button", name="Update charts", exact=True).click()
            page.get_by_role("button", name="Analyze SQL", exact=True).scroll_into_view_if_needed()
            page.wait_for_timeout(1800)
            page.get_by_role("button", name="Analyze SQL", exact=True).click()
            expect(page.locator("#detail")).to_contain_text("Large result (≥10,000 rows)")
            capture("portal-sql-analysis.png", "observability", "SQL call analysis", detail=True)
            page.wait_for_timeout(2400)
            page.get_by_role("button", name="Open latest trace", exact=True).click()
            expect(page.locator(".trace-row")).to_have_count(4)
            capture("portal-trace.png", "observability", "Trace waterfall", detail=True)
            page.wait_for_timeout(3000)
            page.get_by_role("button", name="Inspect SELECT orders", exact=True).click()
            expect(page.get_by_role("heading", name="Database query", exact=True)).to_be_visible()
            page.wait_for_timeout(2200)
            page.locator("#detail").get_by_role("button", name="Inspect exception", exact=True).click()
            expect(page.get_by_role("heading", name="Stack trace", exact=True)).to_be_visible()
            page.wait_for_timeout(2200)
            page.get_by_role("button", name="Back", exact=True).click()
            page.get_by_role("button", name="Back", exact=True).click()
            page.wait_for_timeout(1500)
            video = page.video
            video_context.close()
            gif = dest / "portal-live-trace.gif"
            subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-i", str(video.path()),
                "-vf", "fps=8,scale=1200:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=3",
                "-loop", "0", str(gif)], check=True)
            captures.append({"file": gif.name, "view": "observability", "viewport": {"width": 1440, "height": 1000},
                "sha256": hashlib.sha256(gif.read_bytes()).hexdigest(), "bytes": gif.stat().st_size,
                "method": "Authenticated live browser recording, 8 fps GIF; synthetic OTLP ingestion, explicit chart refresh, SQL, trace and exception investigation"})
            page = original_page
            page.locator("#theme").select_option("dark")
            capture("portal-overview-dark.png", "overview", "Your security, in focus.")
            page.locator("#theme").select_option("light")
            page.set_viewport_size({"width": 390, "height": 844})
            capture("portal-mobile.png", "overview", "Your security, in focus.")
            page.get_by_role("button", name="Sign out").click()
            expect(page.locator("#login-form")).to_be_visible()
            assert not browser_errors, browser_errors
            assert not external_requests, external_requests
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
            evidence = {
                "source_commit": revision,
                "source_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], text=True).strip()),
                "portal_binary_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                "ui_framework": "Vugu v0.5.1 / Go WebAssembly",
                "ui_sources_sha256": {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path("ui").glob("*")) if p.suffix in (".vugu", ".go") and not p.name.endswith("_gen.go")},
                "captured_at": now,
                "browser": browser.version,
                "method": "Live loopback portal rendered by Chromium/Playwright; no UI restyling or mocked API responses",
                "data": "Four synthetic DEMO advisories; two synthetic appliance inventories and repository updates; one synthetic linked repository; three synthetic processes, containers and calls; one synthetic four-span SQL trace and linked exception; providers disabled",
                "provider_requests": 0,
                "browser_errors": browser_errors,
                "captures": captures}
            (dest / "capture.json").write_text(json.dumps(evidence, indent=2) + "\n")
            browser.close()
            print("PASS: live portal screenshots and trace GIF; labelled synthetic findings; no exposed keys, browser errors or outbound browser requests")
    finally:
        harness.close()


if __name__ == "__main__":
    main()
