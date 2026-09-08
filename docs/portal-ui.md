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

The only application JavaScript is the WASM loader and visible startup-error retry.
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
inside the running application. Refresh keeps the last successful view visible,
and request sequence checks prevent stale searches or repository listings from
replacing newer results. No credentials are written to browser storage.

Validation: `make portal-browser` runs the existing browser journeys against the
actual compiled application. `make test` regenerates assets before Go race tests.
Official references: [Vugu components](https://www.vugu.org/doc/components),
[Go WebAssembly](https://go.dev/wiki/WebAssembly).
