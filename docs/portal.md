# KiwiDefender security portal

For token-free local development, CouchDB, and user roles, follow
[local setup and RBAC](auth-and-couchdb.md). The token setup below is the legacy mode.

The optional `kiwidefender-portal` executable is a **local web console with optional account roles**. It runs independently of the collector and does not receive the Docker
socket or execute scanners or remediation. Local AI can invoke the fixed Codex,
Claude or Gemini CLI with tools disabled for an explicitly requested explanation.

## What is implemented

| View                   | Data and controls                                                                                                                             |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Overview               | Unresolved scanner finding counts, recent process/container counts, telemetry freshness and portal storage health                             |
| Findings               | Search native appliance scans by appliance, tag, artifact, package, advisory, severity and status; inspect evidence and persist manual triage |
| Fleet index            | Server-side paginated inventory/runtime search, exact tags, record inspection and appliance freshness                                         |
| Kubernetes | Namespaced image CVEs and configuration/RBAC evidence from cluster appliances; see [cluster setup](kubernetes.md). |
| Code scans | Linked local repository dependency CVEs and static audit evidence; see [code scanning](code-scanning.md). |
| OS patches             | Available repository updates, advisory-reported security fixes and observed OS package version changes between scans                            |
| Processes / Containers | Bounded recent observations from the collector's JSONL, not direct process or Docker control                                                  |
| Agent calls            | Most recent instrumented calls, duration, status, and self-reported process correlation                                                       |
| Activity log           | Latest 500 administrative operations and outbound AI request intents; no keys or model outputs                                                |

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
  --auth-mode=token \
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

## Connect scanner appliances

The portal owns the central index. Its separate ingestion listener accepts native
scan reports, runtime batches and heartbeats. There is no file import or Trivy path. Provision
one random token per appliance; the server derives appliance identity from that token,
not from report JSON.

```json
{ "edge-01": "replace-with-a-random-32-or-more-character-token" }
```

Keep that JSON file mode 0600 in a 0700 directory, then add these portal flags:

```sh
--ingest-listen=127.0.0.1:4330 \
--appliance-tokens-file=./portal-secrets/appliances.json
```

Non-loopback ingestion refuses to start without `--ingest-tls-cert` and
`--ingest-tls-key`. On each Linux appliance, install the scanner and its own private
token file, then run it continuously:

```sh
./bin/kiwidefender-scan \
  --index-url=https://index.example:4330 \
  --token-file=/etc/kiwidefender/scanner.token \
  --docker-socket=/var/run/docker.sock \
  --tag environment=production \
  --tag region=brisbane
```

The scanner detects Linux package databases independently of distro branding:
dpkg, apk, pacman, RPM, XBPS, Portage, Slackware, opkg, pkgsrc and supported native
profile/application queries. Optional Docker container filesystems and a Go module
supplied with `--go-dir` are also supported. Inventory is broader than advisory
matching; missing coverage is explicit. See the [coverage and deployment guide](fleet.md)
for the exact support matrix, durable spool, telemetry forwarding, TLS and rotation.
Reports run hourly by default. Environment proxies and redirects are disabled.
Bounded `key=value` tags support exact server-side filters and pagination.

Reports replace the previous snapshot for the same authenticated appliance and
artifact; older reports are acknowledged as superseded and duplicates are idempotent.
The index uses one crash-safe local snapshot capped at 256 latest appliance/artifact
scans, 100,000 packages, 25,000 findings, 50,000 runtime/history records and 64 MiB.
Runtime/history records also have a 32 MiB encoded size limit, leaving room for
scans and configuration. Retention reserves space for calls, exceptions, package
changes and security indicators before filling the remaining space with recent records.
Each report is limited to 10,000 findings and an 8 MiB request body.
Retention, stale heartbeat and removed-artifact handling are described in the fleet guide.

CouchDB write failures disable further mutations until the portal reloads durable
state. This also prevents Keycloak sign-in because its audit record must be saved.
Check the portal's `portal database write failed` log and CouchDB logs before
restarting; a working Keycloak redirect alone does not verify completed sign-in.
The in-memory retention limits do not bound CouchDB tombstones or compaction files.
Monitor database file size, deleted-document count and free disk space separately.

Only selected inventory, vulnerability and runtime fields are retained. Tags and artifact names can still
contain sensitive metadata. A valid appliance token can submit false scan contents and
tags; authentication is identity, not host attestation. Mutable image tags can point to
a different image after scanning. Statuses are `open`, `investigating`, `accepted_risk`,
and `resolved`; changing status never changes a workload. The scanner schedules
collection, while the portal does not execute scanners or remediation.

## Configure AI providers

Local runs detect the current portal user's authenticated Codex, Claude and Gemini
CLIs by default, in that preference order. The first detected login is selected for
explanations; the operator can choose another available provider. No API key is
needed for these local providers. The CLI uses its default model and its account's
access, allowance and provider policies. A detected login is not a verified paid
subscription or a guarantee of remaining quota. Gemini detection checks its selected
Google-login method and the presence of its cache; the first request verifies access.

Sign in using the CLI, then restart the portal to detect it. CLI credentials stay
in their existing stores; KiwiDefender does not copy OAuth tokens into its vault or
send them to the browser. Start the portal as your own user to use your desktop
logins. The dedicated systemd service user cannot inherit them through `sudo`, and
the appliance installer does not copy desktop credentials. Use `--local-ai=false`
to disable CLI detection and execution completely.

Local requests run in temporary directories with fixed arguments, a restricted
environment, tools/hooks/extensions disabled, no repository context, bounded output
and a 90-second timeout. Current CLI versions supporting these restrictions are
required; unsupported flags fail the request. CLI-managed account refresh and
provider requests still require network access. No automatic provider fallback is
performed after a failed request. Codex and Claude sessions are ephemeral; Gemini
may retain session data in its own CLI store under its normal policies.

The supported interfaces are documented by [Codex](https://developers.openai.com/codex/noninteractive),
[Claude Code](https://code.claude.com/docs/en/cli-reference) and
[Gemini CLI](https://geminicli.com/docs/get-started/authentication/).

The AI settings page has been removed. Existing encrypted provider credentials
and the authenticated provider API remain compatible; the portal no longer offers
a provider configuration form. External clients use the optional [OAuth MCP endpoint](mcp.md).

A finding explanation requires a second, explicit confirmation after previewing the
exact evidence fields: advisory ID, package name, installed version, reported fixed
version, severity and severity source. Artifact names, filesystem paths, titles,
descriptions, event logs and other provider keys are omitted. Direct API requests use
fixed provider HTTPS hosts; custom endpoints, environment proxies and redirects are
disabled. Local CLIs retain their own authentication transport. Model tools are
disabled. Treat all AI output as unverified advice;
it is rendered as plain text, never persisted as evidence and never executed.

OpenAI uses the Responses API with `store=false`; Anthropic uses the Messages API.
Provider retention policies still apply. Direct API output is capped at 1,200 tokens, requests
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
Account mode supports Admin, Operator and Viewer roles; SSO, MFA and hostile-tenant isolation are not implemented.
Ingestion identities separate appliances, but the administrator sees the whole fleet.

## Telemetry and deployment limits

The local-view reader tails `events.jsonl` once per second with an 8-MiB/tick read budget,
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
It exercises desktop/mobile navigation, XSS-safe rendering, appliance ingestion, triage, saved
key redaction and logout. API/provider tests never use real provider credentials.

## Primary references

- [OSV API](https://google.github.io/osv.dev/api/)
- [OWASP secrets management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [OWASP session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP CSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OpenAI Responses](https://developers.openai.com/api/reference/resources/responses/methods/create/)
- [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create)
