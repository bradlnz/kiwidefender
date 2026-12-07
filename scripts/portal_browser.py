#!/usr/bin/env python3
"""Browser regression test. Requires Playwright; never contacts an AI provider."""

import os
from pathlib import Path
import sys
import time

from playwright.sync_api import sync_playwright, expect
from portal_smoke import PortalHarness, fixture, runtime_fixture


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    h = PortalHarness(binary)
    try:
        h.stop()
        repos = h.root / "repositories"
        repos.mkdir()
        (repos / "Dockerfile").write_text("FROM scratch\nUSER root\n")
        h.command.append(f"--repositories-root={repos}")
        h.start()
        assert h.ingest(fixture())[0] == 200
        code = fixture()
        code.update(artifact="modal-fixture", artifact_type="repository", source="kiwidefender_code", packages=0, inventory=[], code={"files":[{"path":"Example.cs","language":"C#","lines":10},{"path":"src/nested/Helper.cs","language":"C#","lines":5}], "analyzers":[{"name":"Roslyn","status":"complete"}]})
        code["findings"] = [{"advisory":"CA5351", "package":"example", "installed":"working-tree", "target":"Example.cs:3", "severity":"MEDIUM", "category":"security", "title":"Weak hash", "snippet":{"start_line":2,"text":"// <img src=x onerror=window.pwned=true>\nMD5.HashData(value);"}}]
        assert h.ingest(code)[0] == 200
        assert h.ingest(runtime_fixture(), path="/v1/events")[0] == 200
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
                    if request.url.split("?")[0].endswith("/api/overview")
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
            page.locator("[data-view=observability]").click()
            expect(page.get_by_role("heading", name="Observability", exact=True)).to_be_visible()
            expect(page.locator(".trend-chart > svg")).to_have_count(7)
            expect(page.get_by_label("Observability time range")).to_have_value("1h")
            charts = page.locator(".trend-chart")
            assert charts.nth(2).bounding_box()["width"] == charts.nth(0).bounding_box()["width"]
            telemetry = page.request.get(h.origin + "/api/overview?view=observability&window=1h").json()["observability"]
            assert telemetry["calls"] == 3 and telemetry["p95_ms"] == 1200 and telemetry["errors"] == 1
            assert telemetry["buckets"][-1]["cpu_percent"] == 105
            if os.environ.get("PORTAL_SCREENSHOTS"):
                dest = Path(os.environ["PORTAL_SCREENSHOTS"])
                dest.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(dest / "portal-observability.png"), full_page=True)
            chart = page.locator(".trend-chart").first
            chart.get_by_role("button", name="Show data table").click()
            expect(chart.locator("tbody tr")).to_have_count(60)
            chart.get_by_role("button", name="Hide data table").click()
            traces = page.locator("#content section.card").filter(has=page.get_by_role("heading", name="Recent traces", exact=True))
            traces.locator("tbody tr").first.locator("td").first.click()
            expect(page.get_by_role("dialog", name="Trace details", exact=True)).to_be_visible()
            page.get_by_role("button", name="Inspect execute_tool", exact=True).click()
            expect(page.get_by_role("dialog", name="Agent call details", exact=True)).to_be_visible()
            page.get_by_role("button", name="Back", exact=True).click()
            expect(page.get_by_role("dialog", name="Trace details", exact=True)).to_be_visible()
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            with page.expect_response(lambda r: "view=observability" in r.url and "window=15m" in r.url):
                page.get_by_label("Observability time range").select_option("15m")
            with page.expect_response(lambda r: "view=observability" in r.url and "appliance=test-edge" in r.url):
                page.get_by_label("Observability appliance").select_option("test-edge")
            # Standard OTLP spans and exception logs feed the same UI, with lazy stacks.
            now_ns = time.time_ns() - 1_000_000_000
            attrs = [{"key":"exception.type", "value":{"stringValue":"ExampleError"}}, {"key":"exception.message", "value":{"stringValue":"<img src=x onerror=window.pwned=true>"}}, {"key":"exception.stacktrace", "value":{"stringValue":"ExampleError: failed\n  at checkout (app.go:42)\n  at handler (server.go:12)"}}]
            trace_id, span_id = "a" * 32, "b" * 16
            otlp = {"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeSpans":[{"spans":[{"traceId":trace_id,"spanId":span_id,"name":"GET /checkout","kind":2,"startTimeUnixNano":str(now_ns-100_000_000),"endTimeUnixNano":str(now_ns),"status":{"code":2},"events":[{"name":"exception","timeUnixNano":str(now_ns),"attributes":attrs}]}]}]}]}
            assert h.ingest(otlp, path="/v1/traces")[0] == 200
            logs = {"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"worker"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":str(now_ns),"severityNumber":17,"attributes":attrs}]}]}]}
            assert h.ingest(logs, path="/v1/logs")[0] == 200
            page.get_by_role("button", name="Update charts", exact=True).click()
            exceptions = page.locator("#content section.card").filter(has=page.get_by_role("heading",name="Recent exceptions",exact=True))
            expect(exceptions.locator("tbody tr")).to_have_count(2)
            telemetry = page.request.get(h.origin + "/api/overview?view=observability&window=15m").json()["observability"]
            assert telemetry["incoming_calls"] == 1 and telemetry["exceptions"] == 2
            assert "stack_trace" not in telemetry["recent_exceptions"][0]
            page.get_by_label("Filter recent exceptions").fill("checkout")
            expect(exceptions.locator("tbody tr")).to_have_count(1)
            issues = page.locator("#content section.card").filter(has=page.get_by_role("heading", name="Exception issues", exact=True))
            expect(issues.locator("tbody tr")).to_have_count(1)
            issues.get_by_role("button", name="Open issue", exact=True).click()
            expect(page.get_by_role("heading", name="Recent occurrences", exact=True)).to_be_visible()
            page.get_by_label("Issue status", exact=True).select_option("resolved")
            page.get_by_role("button", name="Save issue status", exact=True).click()
            expect(page.locator("#detail")).not_to_be_visible()
            expect(issues.locator("tbody tr")).to_contain_text("resolved")
            # A distinct, later occurrence reopens the same issue.
            otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["events"][0]["timeUnixNano"] = str(time.time_ns())
            assert h.ingest(otlp, path="/v1/traces")[0] == 200
            page.get_by_role("button", name="Update charts", exact=True).click()
            expect(issues.locator("tbody tr")).to_contain_text("open (regressed)")
            issues.get_by_role("button", name="Open issue", exact=True).click()
            with page.expect_response(lambda r: "/api/observability/exception?" in r.url):
                page.locator("#detail").get_by_role("button", name="Inspect exception", exact=True).first.click()
            expect(page.get_by_role("heading", name="Stack trace", exact=True)).to_be_visible()
            expect(page.locator("#detail pre")).to_contain_text("app.go:42")
            assert page.evaluate("window.pwned === undefined")
            if os.environ.get("PORTAL_SCREENSHOTS"):
                page.screenshot(path=str(dest / "portal-exception-stack.png"), full_page=True)
            page.locator("#detail").get_by_role("button", name="Open trace", exact=True).click()
            expect(page.get_by_role("heading", name="Trace waterfall", exact=True)).to_be_visible()
            page.get_by_role("button", name="Inspect GET /checkout", exact=True).click()
            expect(page.get_by_role("dialog", name="OpenTelemetry span", exact=True)).to_be_visible()
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            page.locator("[data-view=code]").click()
            expect(page.get_by_role("button", name="View analysis")).to_be_visible()
            expect(page.get_by_role("heading", name="Source files", exact=True)).to_have_count(0)
            folder_row = page.locator("#content tbody tr").filter(has=page.get_by_role("button", name="View analysis"))
            folder_row.locator("td").first.scroll_into_view_if_needed()
            content_bounds = page.locator("#content").bounding_box()
            # Observe the first paint, then cancel while the deferred fill is pending.
            first_paint = folder_row.locator("button").first.evaluate("""button => new Promise(resolve => {
                button.click();
                requestAnimationFrame(() => {
                    const pane = document.querySelector('#detail');
                    const result = {open: pane.open, skeleton: pane.textContent.includes('Loading details…'), fullWidth: Math.abs(pane.getBoundingClientRect().width-innerWidth)<1};
                    document.querySelector('#close-detail').click();
                    requestAnimationFrame(() => requestAnimationFrame(() => resolve({...result, cancelled: !pane.open})));
                });
            })""")
            assert first_paint == {"open": True, "skeleton": True, "fullWidth": True, "cancelled": True}, first_paint
            folder_row.locator("td").first.click()
            modal = page.get_by_role("dialog", name="Code analysis", exact=True)
            expect(modal).to_be_visible()
            assert modal.evaluate("el => el.matches(':modal')")
            assert modal.evaluate("el => Math.abs(el.getBoundingClientRect().width-innerWidth)<1")
            assert modal.evaluate("el => getComputedStyle(el).transitionProperty.includes('transform')")
            assert page.locator("#content").bounding_box() == content_bounds, (content_bounds, page.locator("#content").bounding_box())
            expect(modal.get_by_role("heading", name="Source files", exact=True)).to_be_visible()
            # Transformed dialogs can produce fractional-pixel bounding boxes.
            assert modal.locator(".source-explorer").bounding_box()["width"] <= 281
            modal.locator("summary").filter(has_text="src").click()
            modal.locator("summary").filter(has_text="nested").click()
            modal.get_by_role("button", name="Open file src/nested/Helper.cs", exact=True).click()
            expect(modal.get_by_role("heading", name="src/nested/Helper.cs", exact=True)).to_be_visible()
            expect(modal.get_by_text("No matching code issues", exact=True)).to_be_visible()
            modal.get_by_role("button", name="Open file Example.cs", exact=True).click()
            expect(modal.get_by_role("heading", name="Source files", exact=True)).to_be_visible()
            expect(modal.get_by_role("heading", name="Example.cs", exact=True)).to_be_visible()
            if os.environ.get("PORTAL_SCREENSHOTS"):
                page.screenshot(path=str(dest / "portal-source-explorer.png"), full_page=True)
            modal.get_by_role("button", name="Review issue").click()
            editor = page.frame_locator('iframe[title="Code snippet editor"]')
            assert page.locator("#detail").evaluate("el => Math.abs(el.getBoundingClientRect().width-innerWidth)<1")
            expect(editor.locator("#status")).to_contain_text("Read-only source")
            expect(editor.locator(".view-lines")).to_contain_text("MD5.HashData(value);")
            assert editor.locator(".monaco-editor").count() == 1
            assert page.evaluate("window.pwned === undefined")
            page.get_by_role("button", name="Back to analysis").click()
            expect(modal).to_be_visible()
            expect(modal.get_by_role("heading", name="Example.cs", exact=True)).to_be_visible()
            modal.get_by_role("button", name="Back to scan overview").click()
            expect(modal.get_by_role("heading", name="Source files", exact=True)).to_be_visible()
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            assert page.locator("#content").bounding_box() == content_bounds, (content_bounds, page.locator("#content").bounding_box())
            page.locator("[data-view=overview]").click()
            # Graph assets/data load only on navigation. Canvas rendering runs in a worker.
            assert not any("view=graph" in url for url in overview_requests)
            page.locator("[data-view=graph]").click()
            graph = page.frame_locator('iframe[title="Dependency graph canvas"]')
            expect(graph.locator("#status")).to_contain_text("findings across")
            expect(graph.locator("canvas")).to_be_visible()
            expect(graph.locator("#error")).to_be_empty()
            graph.get_by_label("Select graph node").select_option(label="appliance: test-edge")
            graph.get_by_role("button", name="Explore connections", exact=True).click()
            expect(graph.locator("#title")).to_have_text("test-edge")
            graph.get_by_label("Search graph", exact=True).fill("TEST-ADVISORY-001")
            expect(graph.locator("#title")).to_contain_text("Search:")
            graph.get_by_label("Select graph node").select_option(label="finding: TEST-ADVISORY-001")
            expect(graph.locator("#details")).to_contain_text("example-package")
            assert page.evaluate("window.pwned === undefined")
            graph.get_by_role("button", name="Explore connections", exact=True).click()
            expect(graph.locator("#title")).to_have_text("TEST-ADVISORY-001")
            graph.get_by_role("button", name="Zoom in", exact=True).click()
            graph.get_by_role("button", name="Fit", exact=True).click()
            graph.get_by_role("button", name="All appliances", exact=True).click()
            expect(graph.locator("#title")).to_have_text("Your fleet")
            page.locator("[data-view=overview]").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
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
                lambda response: response.url.split("?")[0].endswith("/api/overview")
            ):
                page.locator("#refresh").click()
            assert len(overview_requests) == loaded + 1
            # A slow tab must not block navigation or overwrite the next view.
            pending = []
            page.route("**/api/overview?view=kubernetes", lambda route: pending.append(route))
            page.locator("[data-view=kubernetes]").click()
            expect(page.get_by_text("Loading workspace…", exact=True)).to_be_visible()
            page.locator("[data-view=findings]").click()
            expect(page.get_by_role("heading", name="Evidence before assumptions.")).to_be_visible()
            assert pending
            pending[0].abort()
            page.unroute("**/api/overview?view=kubernetes")

            # Large synthetic cluster: bounded DOM, lazy packages and cached revisits.
            payload = page.request.get(h.origin + "/api/overview").json()
            source = payload["scans"][0]
            payload["scans"] = [dict(source, id=f"cluster-{i}", artifact=f"production/deployment/service-{i:04}", artifact_type="kubernetes_resource", tags={"cluster":"test-cluster", "namespace":"production" if i % 2 == 0 else "development", "kind":"deployment" if i % 2 == 0 else "service"}) for i in range(1000)]
            payload["findings"] = [dict(payload["findings"][0], id=f"finding-{i}", artifact=f"production/deployment/service-{i:04}") for i in range(1000)]
            payload["telemetry"] = None
            cluster_requests, package_requests = [], []
            def cluster_response(route):
                cluster_requests.append(route.request.url)
                route.fulfill(json=payload)
            page.route("**/api/overview?view=kubernetes", cluster_response)
            page.route("**/api/packages?*", lambda route: (package_requests.append(route.request.url), route.fulfill(json={"items": [], "total": 0})))
            page.locator("[data-view=kubernetes]").click()
            resources = page.locator("section.card").filter(has=page.get_by_role("heading", name="Cluster resources", exact=True))
            expect(resources.locator("tbody tr")).to_have_count(25)
            expect(resources.locator(".device-icon svg")).to_have_count(25)
            assert not package_requests
            expect(page.get_by_role("navigation", name="Resource types")).to_be_visible()
            page.get_by_label("Namespace", exact=True).select_option("production")
            expect(resources.locator("tbody tr")).to_have_count(25)
            expect(resources).not_to_contain_text("service-0001")
            resources.locator("tbody tr").first.locator("td").first.click()
            expect(page.get_by_role("dialog", name="Cluster resource", exact=True)).to_be_visible()
            expect(page.locator("#detail")).to_contain_text("production")
            expect(page.get_by_role("heading", name="Resource findings", exact=True)).to_be_visible()
            assert not package_requests
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            page.get_by_label("Namespace", exact=True).select_option("")
            page.get_by_label("Search cluster resources").fill("service-0007")
            expect(resources.locator("tbody tr")).to_have_count(1)
            page.get_by_label("Search cluster resources").fill("")
            expect(resources.locator("tbody tr")).to_have_count(25)
            resources.get_by_role("button", name="Next", exact=True).click()
            expect(resources).to_contain_text("service-0025")
            resources.get_by_role("button", name="Load packages", exact=True).first.click()
            expect(page.get_by_role("heading", name="Installed packages", exact=True)).to_be_visible()
            expect(page.get_by_text("No packages match", exact=True)).to_be_visible()
            expect(resources.locator("tr[data-detail-selected]")).to_have_count(1)
            assert len(package_requests) == 1
            screenshots = os.environ.get("PORTAL_SCREENSHOTS")
            if screenshots:
                dest = Path(screenshots)
                dest.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(dest / "portal-kubernetes.png"), full_page=True)
            page.locator("[data-view=overview]").click()
            expect(page.get_by_role("heading", name="Your security, in focus.")).to_be_visible()
            page.locator("[data-view=kubernetes]").click()
            expect(resources.locator("tbody tr")).to_have_count(25)
            assert len(cluster_requests) == 1 and len(package_requests) == 1
            page.unroute("**/api/packages?*")
            page.unroute("**/api/overview?view=kubernetes")
            page.locator("[data-view=findings]").click()
            expect(page.locator('input[type="file"]')).to_have_count(0)
            expect(page.get_by_text("TEST-ADVISORY-001", exact=True)).to_be_visible()
            finding_rows = page.locator("#content tr.inspect-row")
            expect(finding_rows).to_have_count(2)
            finding_rows.nth(0).locator("td").first.click()
            finding_rows.nth(1).locator("td").first.click()
            expect(page.locator("#detail h1")).to_have_text(finding_rows.nth(1).locator("td strong").first.inner_text())
            expect(finding_rows.nth(1)).to_have_attribute("data-detail-selected", "true")
            page.keyboard.press("Escape")
            page.get_by_label("Search findings").fill("environment=production")
            expect(page.get_by_text("No matching findings", exact=True)).to_be_visible()
            page.get_by_label("Search findings").fill("environment=test")
            expect(page.get_by_text("TEST-ADVISORY-001", exact=True)).to_be_visible()
            page.get_by_role("row").filter(has_text="TEST-ADVISORY-001").get_by_role("button", name="Review →").click()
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
            record_row = page.locator("#content tbody tr").filter(has=page.get_by_role("button", name="Inspect", exact=True))
            record_row.locator("td").first.click()
            expect(record_row).to_have_attribute("data-detail-selected", "true")
            # Closing must hide the native pane in the click handler, before WASM rebuilds.
            page.locator("#detail").evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))")
            closing = page.evaluate("""() => {
                const pane = document.querySelector('#detail');
                document.querySelector('#close-detail').click();
                return {closed: !pane.open, sliding: pane.getAnimations().some(a => a.transitionProperty === 'transform'), content: pane.querySelector('#detail-content').textContent};
            }""")
            assert closing["closed"] and closing["sliding"] and "test-edge" in closing["content"], closing
            expect(page.locator("#detail")).not_to_be_visible()
            expect(record_row.get_by_role("button", name="Inspect", exact=True)).to_be_focused()
            record_row.get_by_role("button", name="Inspect", exact=True).press("Enter")
            expect(page.locator("#detail")).to_be_visible()
            expect(page.locator("#detail-content")).to_contain_text("test-edge")
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            expect(record_row.get_by_role("button", name="Inspect", exact=True)).to_be_focused()
            expect(page.get_by_label("Exact tag", exact=True)).to_have_value("environment=test")
            record_row.locator("td").first.click()
            expect(page.locator("#detail")).to_be_visible()
            page.locator("#detail h1").click()
            expect(page.locator("#detail")).to_be_visible()
            page.get_by_role("heading", name="Search your fleet.").click()
            expect(page.locator("#detail")).not_to_be_visible()
            page.get_by_role("button", name="Advanced", exact=True).click()
            expect(page.get_by_role("heading", name="Fleet records", exact=True)).to_be_hidden()
            query = page.frame_locator('iframe[title="Advanced fleet SQL query"]')
            expect(query.get_by_role("button", name="Run query")).to_be_enabled()
            query.get_by_role("button", name="Run query").click()
            expect(query.locator("#results")).to_be_visible()
            expect(query.locator("#rows")).to_contain_text("test-edge")
            editor = query.get_by_role("textbox", name="Fleet SQL query", exact=True)
            query.get_by_role("button", name="View JSON: data", exact=True).first.scroll_into_view_if_needed()
            table_bounds = query.locator(".query-table").bounding_box()
            query.get_by_role("button", name="View JSON: data", exact=True).first.click()
            expect(page.get_by_role("dialog", name="JSON data", exact=True)).to_be_visible()
            expect(page.locator("#detail pre")).to_be_visible()
            assert query.locator(".query-table").bounding_box() == table_bounds
            assert not page.locator("#detail").evaluate("el => el.matches(':modal')")
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            editor.press("Control+A")
            page.keyboard.insert_text("SELECT '{\"nested\":{\"message\":\"<img src=x onerror=window.pwned=true>\"}}' AS data, '[1,2]' AS tags, 'plain text' AS label;")
            editor.press("Control+Enter")
            expect(query.get_by_role("button", name="View JSON: tags", exact=True)).to_be_visible()
            expect(query.locator("#rows")).not_to_contain_text("nested")
            query.get_by_role("button", name="View JSON: data", exact=True).click()
            expect(page.locator("#detail pre")).to_contain_text('"nested": {')
            assert page.evaluate("window.pwned === undefined")
            query.get_by_role("button", name="View JSON: tags", exact=True).click()
            expect(page.locator("#detail h1")).to_have_text("tags")
            expect(page.locator("#detail pre")).to_have_text('[\n  1,\n  2\n]')
            if os.environ.get("PORTAL_SCREENSHOTS"):
                page.screenshot(path=str(dest / "portal-json-pane.png"))
            query.get_by_role("heading", name="SQL query", exact=True).click(position={"x": 5, "y": 5})
            expect(page.locator("#detail")).not_to_be_visible()
            # A message from the parent page is not the authenticated query iframe.
            page.evaluate("window.postMessage({type:'kiwi-query-json',column:'forged',value:'{}'},location.origin)")
            page.wait_for_timeout(100)
            expect(page.locator("#detail")).not_to_be_visible()
            editor.press("Control+A")
            page.keyboard.insert_text("SELECT '<script>window.pwned=true</script>' AS sample, NULL AS missing;")
            editor.press("Control+Enter")
            expect(query.locator("#rows")).to_contain_text("<script>window.pwned=true</script>")
            expect(query.locator("#rows")).to_contain_text("NULL")
            assert page.evaluate("window.pwned === undefined")
            with page.expect_response(lambda response: response.url.split("?")[0].endswith("/api/overview")):
                page.locator("#refresh").click()
            expect(query.locator("#rows")).to_contain_text("<script>window.pwned=true</script>")
            editor.press("Control+A")
            page.keyboard.insert_text("DELETE FROM fleet")
            query.get_by_role("button", name="Run query").click()
            expect(query.locator("#error")).not_to_be_empty()
            expect(query.locator("#results")).to_be_hidden()
            page.get_by_role("button", name="Standard", exact=True).click()
            expect(page.get_by_label("Record type", exact=True)).to_have_value("package")
            expect(page.get_by_text("example-package v1.0.0", exact=True)).to_be_visible()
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
                lambda response: response.url.split("?")[0].endswith("/api/overview")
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

            page.route("**/api/overview?*", local_login, times=1)
            with page.expect_response(
                lambda response: response.url.split("?")[0].endswith("/api/overview")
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
            page.get_by_role("button", name="Inspect", exact=True).first.click()
            expect(page.locator("#detail")).to_be_visible()
            assert page.locator("#detail").evaluate("el => el.matches(':modal')")
            assert abs(page.locator("#detail").bounding_box()["width"] - 390) < 1
            page.keyboard.press("Escape")
            expect(page.locator("#detail")).not_to_be_visible()
            page.locator("[data-view=overview]").click()
            expect(
                page.get_by_role("heading", name="Your security, in focus.")
            ).to_be_visible()
            assert page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            if screenshots:
                page.screenshot(path=str(dest / "portal-mobile.png"), full_page=True)
            page.locator("[data-view=code]").click()
            page.get_by_role("button", name="Queue scan", exact=True).click()
            expect(page.get_by_role("button", name="View latest results")).to_be_visible(timeout=30000)
            jobs = page.request.get(h.origin + "/api/repositories/jobs").json()["jobs"]
            assert len(jobs) == 1 and jobs[0]["status"] == "completed" and jobs[0]["scan_id"]
            page.get_by_role("button", name="View latest results").click()
            expect(page.get_by_role("heading", name="Scan jobs", exact=True).first).to_be_visible()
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
