# Portal screenshots

These PNGs are unmodified full-page browser captures of the running
KiwiDefender portal, not generated mockups or screenshots of a static recreation.
They were captured on 6 September 2026 in a disposable GitHub Actions workspace.

## Evidence and scope

[Capture run 34018731035](https://github.com/bradlnz/kiwidefender/actions/runs/34018731035)
launched the actual portal, signed in, imported a synthetic report, changed one
finding to investigating, and saved a disabled synthetic provider credential
before capturing the views. The preview process was stopped and its temporary
credentials/state were removed after the capture.

The four `DEMO-ADVISORY` records are deliberately fabricated documentation fixtures,
not real CVEs, scanner output from a real image, or findings from customer systems.
Runtime telemetry is empty. Provider settings show one disabled example key; the
replacement field is empty and no real credentials or provider requests were used.
No page styles, API responses, or application counts were mocked for the screenshots.

The source revision, Chromium version, viewport sizes and SHA-256 digests are in
[capture.json](capture.json). The portal application code is from
`a11357f7a4f6b1874d1ac2f12e0d811b9829d929`; capture commit
`ec1bbf22bbf70d190916f6eb8cdaaabb5591f684` adds only capture tooling.
The portal implementation was subsequently merged into `main` through
[PR #3](https://github.com/bradlnz/kiwidefender/pull/3). These images document the
interface; they are not evidence of a production deployment or security assessment.

| File | Browser viewport | Full-page PNG |
| --- | --- | --- |
| `portal-overview.png` | 1440 × 1000 | 1440 × 1260 |
| `portal-findings.png` | 1440 × 1000 | 1440 × 1184 |
| `portal-ai-settings.png` | 1440 × 1000 | 1440 × 1094 |
| `portal-mobile.png` | 390 × 844 | 390 × 2123 |

Table and navigation regions retain the application's normal scrolling behaviour.
The capture checks document-level mobile overflow, login/logout, empty saved-key
inputs, absence of browser-stored credentials, and absence of browser errors and
non-local browser requests. It does not certify workload security or fleet readiness.

## Reproduce

On `main`, use the project Go toolchain and install Playwright as described in
[docs/portal.md](../../docs/portal.md). From the repository root:

```sh
make portal
python3 -m venv /tmp/kdf-readme-browser
/tmp/kdf-readme-browser/bin/pip install playwright==1.62.0
/tmp/kdf-readme-browser/bin/python -m playwright install --with-deps chromium
PORTAL_SCREENSHOTS=test-results/readme \
  /tmp/kdf-readme-browser/bin/python scripts/portal_screenshots.py bin/kiwidefender-portal
```

The harness provisions temporary local secrets; never substitute production state
or keys. It does not start the host collector, access Docker, run scans, enable AI,
or test provider access. Timestamps and browser/font updates can alter pixel hashes
on later captures. Review each image before replacing the checked-in originals.
