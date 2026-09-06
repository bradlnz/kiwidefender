# KiwiDefender security portal

The optional `kiwidefender-portal` executable is a **local, single-administrator web
console**. It runs independently of the collector and does not receive the Docker
socket or execute scanners, shell commands, tools, or remediation actions.

## What is implemented

| View | Data and controls |
| --- | --- |
| Overview | Unresolved scanner finding counts, recent process/container counts, telemetry freshness and portal storage health |
| Findings | Import Trivy JSON vulnerability reports; search/filter by severity and status; inspect affected package, installed/fixed versions and source advisory; persistent manual triage |
| Processes / Containers | Bounded recent observations from the collector's JSONL, not direct process or Docker control |
| Agent calls | Most recent instrumented calls, duration, status, and self-reported process correlation |
| AI settings | OpenAI and Anthropic API keys, model selection, enable/disable, model-access test, key replacement and local deletion |
| Activity log | Latest 500 administrative operations and outbound AI request intents; no keys or model outputs |

No fake findings, invented risk scores, or demo runtime counts are shown. An empty
scan collection is **not scanned**, not a declaration that the host is safe.

## Start locally

Build on Linux with the project toolchain. `make portal` is a development build;
CI packages the portal alongside the collector in its release archives.

```sh
make portal
umask 077
mkdir -p portal-secrets
chmod 700 portal-secrets
# First-time provisioning only: never overwrite an existing encryption key.
(set -C; openssl rand -hex 32 > portal-secrets/admin.token)
(set -C; openssl rand -hex 32 > portal-secrets/master.key)

./bin/kiwidefender-portal \
  --events-dir=./data \
  --state-dir=./portal-data \
  --admin-token-file=./portal-secrets/admin.token \
  --master-key-file=./portal-secrets/master.key
```

Open `http://127.0.0.1:4320` and sign in with the value in `admin.token`. Do not use
the collector's ingestion token or a provider API key as the administrator token.
The collector must be running separately for runtime observations. The portal can
still manage scan reports and provider settings when the collector is unavailable.

The origin is strict: use the printed literal IP/port, not `localhost` or a custom
hostname. Bindings to non-loopback IPs are refused. Remote operators should use an
SSH local forward with the **same port** (`ssh -L 4320:127.0.0.1:4320 host`) and
open the same loopback URL. Do not expose this service through a public proxy.
For local TLS, supply both `--tls-cert` and `--tls-key`; the browser must trust the
certificate and it must match the configured IP. TLS sessions set Secure cookies;
plain loopback HTTP uses HttpOnly/SameSite=Strict cookies without Secure. Never use
that HTTP mode across an unencrypted network. A loopback listener is not isolation
from other programs running on the same machine.

## Import vulnerability evidence

Use an independently installed, trusted, up-to-date scanner. For example:

```sh
# Replace IMAGE_REFERENCE with an image you are authorised to scan.
trivy image --scanners vuln --format json --output report.json IMAGE_REFERENCE
```

Choose **Findings → Import scan** and select the report. The portal accepts Trivy
schema-2 JSON, up to 8 MiB, 5,000 total normalised findings, and 32 distinct latest
artifact/type reports. Reports replace the previous snapshot for that artifact;
older timestamped reports are rejected. Reimporting the same normalised report is
idempotent. Existing triage carries forward only for the same advisory/package/
installed-version/path identity. Deleting a report also deletes its associated
triage. Unchanged vulnerabilities can therefore retain an operator's resolved or
accepted-risk status on a new scan; review these decisions rather than assuming
the scanner verified a fix.

Only selected vulnerability fields are retained. Arbitrary descriptions, secret
scanner matches, image configuration and raw report bodies are discarded. Metadata
labels themselves can still contain sensitive information; this is not a universal
secret scrubber. Report signatures, complete scanner coverage and image-to-running-
container identity are **not independently verified**. Mutable image tags can point
to a different image after scanning. Imported timestamps and image IDs are evidence
provided by the uploader, not an attestation.

Statuses are `open`, `investigating`, `accepted_risk`, and `resolved`. Changing status
never changes the workload. Severity is scanner-reported; it is not an exploitability
assessment. No automatic scan scheduler, dependency inventory collector, or continuous
CVE database synchronization is implemented in this portal version.

## Configure AI providers

In **AI settings**, enter the provider API key and a model ID accessible to that key.
Keys are write-only through the API: later reads return only configured/enabled flags,
model and update time. Leave the replacement-key field blank to retain the saved key.
Saving settings makes **no provider call**. Enable a provider before testing it or
requesting an explanation. Test model access performs a server-side metadata request;
it does not guarantee a particular model supports all inference settings or has quota.

A finding explanation requires a second, explicit confirmation after previewing the
exact evidence fields: advisory ID, package name, installed version, reported fixed
version, severity and severity source. Artifact names, filesystem paths, titles,
descriptions, event logs and other provider keys are omitted. Fixed provider HTTPS
hosts are used; custom endpoints, environment proxies and redirects are disabled.
No tool access is supplied to a model. Treat all AI output as unverified advice;
it is rendered as plain text, never persisted as evidence and never executed.

OpenAI uses the Responses API with `store=false`; Anthropic uses the Messages API.
Provider retention policies still apply. Output is capped at 1,200 tokens, requests
at 25 seconds, concurrency at two, and total provider operations at five/minute.
Some reasoning models can exhaust that output budget before producing visible text.
No automatic retries are made. Provider charges can apply; this is not a currency-
based budget manager. Tests use synthetic credentials and mock provider transports;
live provider billing, permissions and response behaviour require operator validation.

## Credential storage and administration

Provider keys are encrypted with AES-256-GCM and a fresh nonce per save. The 256-bit
master key must be separately provisioned in a private file **outside both state
directories**, along with a distinct portal administrator token. State files are
0600; state and immediate credential directories are 0700 and owned by the service
user. Single-writer locking and atomic file replacement protect routine concurrent
writes and restarts. Unsafe leaf symlinks/hardlinks/FIFOs are rejected. Parent path
components, the service user and the OS remain trusted.

Keep the master key in a separately controlled backup or provision it using your
secret-management system. Do not bundle it with portal state backups. Losing the key
loses access to stored API keys. A process/OS compromise that can read both ciphertext
and master key defeats this protection. This is not an HSM or managed secret vault.
To rotate the administrator token, atomically replace its file and restart the portal;
all sessions are invalidated. Master-key rotation/migration is not yet automated.
Deleting a local provider credential does not revoke it at the provider or erase
historical filesystem snapshots; revoke exposed keys at the provider.

Login sessions last 30 minutes, are memory-only, and are invalidated by restart or
logout. Requests require strict Host/origin checks; state changes require session
CSRF tokens and JSON. Login attempts are limited to 10/minute globally, mutations to
120/minute, HTTP connections to 64 and active API handlers to 16. There are no CORS
permissions, third-party browser scripts, browser-stored keys or anonymous data APIs.
No multi-user accounts, SSO, RBAC or multi-tenant/fleet isolation is implemented.

## Telemetry and deployment limits

The reader tails `events.jsonl` once per second with an 8-MiB/tick read budget,
32-KiB record limit, 5,000 recent processes, 2,000 recent containers and 1,000 calls.
It starts at the last 8 MiB of the active file; it is not a historical query engine.
Processes/containers expire after two minutes without observations, including when
the source is missing, inaccessible or rejected as unsafe. Fresh observations remain
visible until that expiry; unavailable source status is separate from their age. Rapid log rotation
can skip intermediate segments, and the UI reports truncation/incomplete history.
Adjusting collector intervals beyond the expiry window makes this view incomplete.
Portal memory and API payload sizes scale with these configured fixed limits; they
are not measured performance guarantees. Browser refresh pauses while editing AI
settings or inspecting a finding.

`deploy/kiwidefender-portal.service` is a reviewed-on-install template. It shares the
collector UID to read its private logs, mounts that directory read-only inside the
service sandbox, and blocks the conventional Docker socket paths. Shared UID is not
strong process isolation. Rootless Docker paths, host ACLs, LSM rules, service resource
limits and full systemd behaviour require target-host testing. Keep secrets and state
separate and never run a public, unauthenticated dashboard.

The activity journal and encrypted vault are separate files, not a transactional or
tamper-evident audit database. If journaling fails after a key update, the UI reports
an error even though the key may have changed; re-read the settings after fixing
storage. Filesystem sync failures fail storage health. Metadata snapshots and the
last 500 journal entries are bounded; old entries expire.

## Verification

```sh
go test -race -count=1 ./internal/portal
make portal-test                    # live HTTP + forced-termination recovery
python3 -m venv /tmp/kdf-browser
/tmp/kdf-browser/bin/pip install playwright==1.62.0
/tmp/kdf-browser/bin/python -m playwright install chromium
/tmp/kdf-browser/bin/python scripts/portal_browser.py bin/kiwidefender-portal
```

The browser harness uses clearly labelled synthetic scan fixtures, not real findings.
It exercises desktop/mobile navigation, XSS-safe rendering, scan import, triage, saved
key redaction and logout. API/provider tests never use real provider credentials.

## Primary references

- [Trivy reporting](https://trivy.dev/docs/latest/configuration/reporting/)
- [OWASP secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/)
- [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create)
