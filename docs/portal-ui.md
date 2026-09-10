# Portal UI: Vugu and WebAssembly

The console is a Go browser application. `ui/root.vugu` owns authentication,
navigation and the screen shell; sibling components implement dialogs, package
inspection, repository browsing, account forms, tables, skeletons and gauges.
Screen actions and API requests are Go code. Existing API authentication, CSRF
protection, roles and CouchDB storage remain enforced by the server.

Run `make portal` to generate components with pinned Vugu v0.5.1, compile for
`GOOS=js GOARCH=wasm`, compress and embed the application in the portal binary.
Generated `ui/*_gen.go`, WASM and runtime assets are ignored by Git. Rebuild before
building the server directly with `go build`. CI and release builds generate these
assets before embedding. End users need only the portal binary and a modern
WebAssembly-capable browser.

The Advanced fleet view embeds a same-origin Monaco SQL editor. Its pinned npm
packages are bundled locally by `scripts/build_portal_ui.py`; building now also
requires Node.js and npm. No editor assets load from a CDN. The editor
frame navigates only when created, so Vugu renders preserve its query and results.
Its dynamic styles are allowed only inside its frame; the main console retains its strict
style policy. Query results use text nodes, and SQL errors are shown beneath the editor.

The main application also uses a WASM loader and visible startup-error retry.
Go's matching `wasm_exec.js` and Vugu's renderer helper are served locally.
`scripts/build_portal_ui.py` copies the pinned Vugu module to a temporary directory
and replaces its one eval-based helper initialization with a check for the
preloaded static helper. It does not alter the module cache. The build fails if
that initialization or the pinned version changes. This modification keeps
JavaScript `unsafe-eval` and inline scripts forbidden; CSP allows only the
separate `wasm-unsafe-eval` capability needed to compile WebAssembly. Dynamic
text uses Vugu's escaped string bindings, never trusted HTML from API responses.

Gzip reduces the initial WASM transfer; assets and authenticated API responses
retain the portal's no-store policy. The loader reports errors with a retry button.
Cold loads include the WASM download/compile; subsequent screen changes render
inside the running application. Tabs fetch `/api/overview?view=…` on first visit
and cache their data in memory until Refresh or sign-out. Leaving a tab cancels
its pending snapshot request. The server filters inventory and computes overview
counts; the browser renders 25 Kubernetes/host resources at a time. Package
inventory loads only when **Load packages** is selected. Idle tabs do not poll.
Refresh keeps the last successful view visible,
and request sequence checks prevent stale searches or repository listings from
replacing newer results. No credentials are written to browser storage.

Validation: `make portal-browser` runs the existing browser journeys against the
actual compiled application. `make test` regenerates assets before Go race tests.
Official references: [Vugu components](https://www.vugu.org/doc/components),
[Go WebAssembly](https://go.dev/wiki/WebAssembly).

The console uses local SVG icons for navigation and reported resource types.
Device platform icons come from explicit OS/platform tags; unknown devices use
a generic server icon. Long tables scroll beneath sticky column headings.

The Dependency graph tab lazily opens a same-origin canvas frame. A dedicated
worker fetches `/api/graph`, indexes scanner relationships, lays out nodes and
draws with OffscreenCanvas. Exploration shows 25 neighbours per page, with
search, pan, zoom and a keyboard-accessible node selector and inspector. Leaving
the tab terminates its worker. Edges connect appliances, scanned artifacts,
reported dependencies/source locations and findings; matching ecosystem, name
and version joins known shared dependencies. These edges establish scanner
evidence, not runtime connectivity or exploitability.


### Background scan jobs

The Code scans screen queues folders and shows queued, scanning, indexing,
completed and failed jobs. One worker runs up to 16 pending jobs in order;
duplicate pending folders are rejected. The latest 100 jobs are recorded in
`repository-jobs.json` in the portal state directory. Keep that directory on
persistent storage even with CouchDB. After a restart, unfinished jobs are
marked failed for explicit retry. Completed scan results use the existing
crash-safe local store or configured CouchDB backend.

Scan ingestion prepares a complete search index before publishing the new
results. During indexing, readers retain the previous completed snapshot.
Search requests reuse that index rather than building one on navigation or
filter changes. Startup rebuilds the index from durable results. Advanced SQL
lazily prepares one read-only SQLite snapshot per index version and reuses it;
the first SQL query after ingestion still pays that preparation cost.

The job list polls `/api/repositories/jobs` every two seconds only while jobs
are pending on the Code scans screen. Completion refreshes stored results;
**View latest results** opens the latest scan for that folder. Job history does
not retain separate historical finding inventories. Operators and admins can
queue, inspect and retry jobs; viewers cannot access local filesystem paths.


### Detail panes and console views

Rows open an overlay pane without resizing the table. A skeleton paints before
preparing details or fetching data. Close, Escape, and clicks outside dismiss it;
selecting another row switches directly. Deferred results cannot reopen a closed
pane. Small screens use a full-width modal pane.

Code analysis fills the viewport, including its initial skeleton and code issue
drill-down. Close or Escape returns to the underlying table without changing its
layout. It includes a folder/file explorer built from reported source paths.
Folders expand on demand; large folders show 100 entries at a time. Selecting a
file shows its issues; recorded snippets remain read-only. Cluster resources use
cluster/namespace selectors, resource-type navigation and a searchable, paginated
table. Resource details reflect received scans, not live cluster health or a shell.

### Observability

Observability charts existing instrumented agent/tool/MCP calls and process and
container samples. Select 15 minutes, one hour, six hours or 24 hours and optionally
one appliance. Charts show incoming server-call and span throughput, P50/P95 latency, errors, exceptions, process CPU,
process RSS and container memory. Data tables expose chart values. Service and
trace panes drill down into recorded spans.

Metrics use retained telemetry (at most 50,000 records / seven days), split into
60 time buckets. Percentiles use nearest rank. Duplicate span IDs within an
appliance/trace count once. Errors exclude cancelled calls, which are counted
separately. Trace duration spans earliest start to latest end rather than summing
overlapping spans. Missing measurements remain gaps; a zero call count means no
received calls. Process/container charts sum per-entity sample averages; process
RSS can count shared pages more than once. Capacity and malformed-sample notices
identify incomplete coverage. OpenTelemetry ingestion accepts instrumented application traces and exception logs; see docs/opentelemetry.md. It does not automatically instrument an application.

JSON objects and arrays in Advanced query results appear as compact View JSON
buttons. They open the shared side pane and format after its skeleton paints.
Clicks in the underlying query view and Escape dismiss the pane. Code analysis
keeps its file explorer at a maximum of 280 px on desktop.
