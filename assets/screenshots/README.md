# Portal screenshots

These twelve PNGs are unmodified Chromium/Playwright captures of the running Vugu WebAssembly portal,
captured locally on 8 September 2026 using disposable state and credentials.
No UI styles or API responses were mocked. They show first-administrator setup,
overview, findings, two-appliance fleet inventory, OS updates, resource/latency charts, container details with a memory gauge, and the mobile layout.

The four `DEMO-ADVISORY` entries, two `demo-edge` appliances, their package inventory
and available updates are deliberately synthetic documentation fixtures. They are
not scanner assessments of real hosts. Three synthetic processes, containers and calls illustrate resource charts and
latency/outcome panels. These are metadata fixtures, not real measured workloads. Providers are disabled; no real key or provider request is used.
The separate `make docker-fleet-test` validates real containerized processes.

[capture.json](capture.json) records capture time, base commit, dirty working-tree
status, exact portal binary SHA-256, Chromium version, viewports and image hashes.
The base commit alone does not identify this uncommitted implementation. These
images document behavior and are not production-readiness evidence.

## Reproduce

From the checkout with the project Go toolchain and Playwright installed as in
[the portal guide](../../docs/portal.md):

```sh
make portal
PORTAL_SCREENSHOTS=test-results/readme \
  python3 scripts/portal_screenshots.py bin/kiwidefender-portal
```

Set `CHROMIUM_PATH` to an installed Chromium executable if needed. Review all
images before copying them into this directory. The script checks onboarding,
login/logout, mobile document overflow, empty secret inputs, no browser-stored
credentials, no browser errors and no outbound browser requests. It removes its
private temporary workspace after capture. The optional manual CI workflow stores
artifacts only; it does not write Git blobs, update branches or publish anything.

Code scans and package details use labelled synthetic records, alongside the runtime and appliance fixtures. The AI settings page is removed.

## License

Licensed under the [Apache License 2.0](../../LICENSE).
