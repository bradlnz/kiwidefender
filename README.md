<p align="center">
  <img src="assets/kiwidefender-logo.webp" alt="KiwiDefender — a green kiwi guarding a shield with process nodes" width="192" height="192">
</p>

<h1 align="center">KiwiDefender</h1>

<p align="center">
  <strong>Know what runs. Understand what your agents do.</strong><br>
  Linux process monitoring, container context, and a local security console.<br>
  Built in Go. Evidence-led findings. AI assistance on your terms.
</p>

<p align="center">
  <img alt="Built in Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8?logo=go&amp;logoColor=white">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-162b30">
  <img alt="Docker monitoring" src="https://img.shields.io/badge/containers-Docker-2496ED">
  <img alt="Local security console" src="https://img.shields.io/badge/console-local%20first-65d46e">
</p>

<p align="center">
  <a href="#portal-preview">Screenshots</a> ·
  <a href="#quick-start">Collector</a> ·
  <a href="#security-portal">Security portal</a> ·
  <a href="#agent-instrumentation">Instrumentation</a> ·
  <a href="#docker-and-deployment">Deployment</a> ·
  <a href="docs/production.md">Release contract</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

## Why KiwiDefender?

An agent run can invoke tools, create child processes, and execute work inside
containers. KiwiDefender makes those observations useful without collecting prompts
or tool payloads. Its independent local console adds scanner-backed finding review
and optional AI explanations without giving a browser control of the Docker daemon.

- **Observe execution:** process identities, parent relationships, CPU, memory, Docker resource counters, and instrumented agent traces.
- **Investigate evidence:** search tagged appliance scans, inspect affected packages and fixed versions, and record review decisions.
- **Control AI access:** encrypted provider keys, write-only settings, and explicit confirmation before sending selected finding metadata.

All executables use the Go standard library and embed their assets. There is no
Node runtime, frontend CDN, mandatory cloud account, or automatic outbound telemetry.
Bounded queues, fixed worker pools, and limited recent views are design choices—not
unmeasured claims of zero overhead. The collector and portal do not block or remediate
workloads. Separate opt-in protection libraries can reject covered requests/tool calls
before invoking the downstream handler.

> **Status:** `main` includes the hardened collector and the optional
> **0.3.0-rc.1 security portal**, merged through
> [PR #1](https://github.com/bradlnz/kiwidefender/pull/1) and
> [PR #3](https://github.com/bradlnz/kiwidefender/pull/3).
> The portal remains a local, single-admin preview—not a production certification,
> or a deployment to your infrastructure. A separate authenticated HTTPS index accepts
> appliance reports; see [fleet deployment and coverage](docs/fleet.md).

## Inline application protection preview

`main` also includes the opt-in libraries from [PR #7](https://github.com/bradlnz/kiwidefender/pull/7):
Go [`pkg/protection`](pkg/protection) and the private [Node SDK](sdks/node) provide
local request/tool admission; Go [`pkg/inspection`](pkg/inspection) adds bounded
payload inspection and a local ClamAV gate. They are not automatically enabled in
the collector or portal. Follow [integration and policy semantics](docs/inline-protection.md)
and [payload coverage and limits](docs/payload-inspection.md) before using them.

These are cooperative call-site guards, not kernel-level process prevention or
complete OWASP coverage. Rails/.NET SDKs, Node payload inspection, a mature CRS
integration, signed policy distribution, portal decision views and Kubernetes
integration still require implementation and validation. Track the application
protection requirements in [Issue #6](https://github.com/bradlnz/kiwidefender/issues/6)
and Kubernetes work in [Issue #4](https://github.com/bradlnz/kiwidefender/issues/4).

## Portal preview

Explore the running **0.3.0-rc.1 security portal** below.
Follow [Security portal](#security-portal) or the
[portal setup guide](docs/portal.md) to launch your own local workspace from `main`.

> **Real interface, demo evidence.** These are browser screenshots of the running
> portal, not design mockups. The four `DEMO-ADVISORY` entries are synthetic examples,
> not real CVEs or findings from your infrastructure. Runtime panels are intentionally
> empty; providers are disabled and no real API keys or provider requests were used.

![KiwiDefender overview with synthetic scanner findings, workspace health, and empty runtime activity](assets/screenshots/portal-overview.png)

<p align="center"><sub>Overview — scanner findings and workspace visibility, without an invented all-clear.</sub></p>

<details>
<summary><strong>Explore findings, AI settings, and the mobile layout</strong></summary>

### Findings review

Inspect reported severity, affected packages, installed/fixed versions, scan coverage,
and manual triage. The example advisories below are deliberately labelled `DEMO`.

![Findings table showing four synthetic DEMO advisories, severity filters, package versions, and triage](assets/screenshots/portal-findings.png)

### AI settings

Configure provider keys and model IDs. Saved key fields remain empty; providers stay
disabled in this demonstration. Saving settings does not send a provider request.

![AI settings showing a disabled demonstration provider with a saved key and an empty replacement-key field](assets/screenshots/portal-ai-settings.png)

### Mobile console

The same portal and demo evidence at a 390-pixel viewport. Tables and navigation
retain their normal in-panel scrolling; the document itself does not overflow.

<p align="center">
  <img src="assets/screenshots/portal-mobile.png" alt="KiwiDefender responsive mobile overview with synthetic demo findings" width="390">
</p>

</details>

[Capture provenance and reproduction instructions](assets/screenshots/README.md) ·
[Source revision, browser, dimensions, and image checksums](assets/screenshots/capture.json)

## Quick start

On Linux, install a supported, patched Go toolchain, Git, Make, Python 3, and OpenSSL.
Release packaging requires the exact compiler in [`.go-version`](.go-version).
The Go 1.23 source-language baseline does not make that old compiler a release choice.

```sh
git clone --branch main git@github.com:bradlnz/kiwidefender.git
cd kiwidefender
make check

umask 077
mkdir -p secrets
test -e secrets/token || openssl rand -hex 32 > secrets/token

# Host monitoring first; no Docker daemon is required for this command.
./bin/kiwidefender \
  --token-file=secrets/token \
  --data-dir=./data \
  --docker-socket=
```

Events are written to `data/events.jsonl`. The default collector API is
`127.0.0.1:4319`. Keep this process running for runtime observations in the portal.

## Security portal

The **separate** `kiwidefender-portal` executable serves a responsive web console on
`127.0.0.1:4320`. It reads recent collector JSONL; it does not need Docker socket
access and does not execute scanners or remediation. Optional local AI uses the
current user's Codex, Claude or Gemini CLI login, with model tools disabled.

| View                       | What you can do                                                                                                          |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| **Overview**               | See unresolved scanner findings, recently observed processes/containers, and telemetry freshness                         |
| **Findings**               | Search native appliance scans by appliance, tag, package, artifact, advisory, severity and status; persist manual triage |
| **Fleet index**            | Search Linux package inventory and runtime records with exact tags, pagination and appliance freshness                   |
| **OS patches**             | Track known host security fixes and observed package version changes between scans                                      |
| **Processes / Containers** | Browse a bounded recent view of the collector's actual observations                                                      |
| **Agent calls**            | Review instrumented operations, latency, status, and self-reported process correlation                                   |
| **AI settings**            | Configure OpenAI/Anthropic keys and model IDs; enable, test access, replace, or delete local credentials                 |
| **Activity log**           | Review the latest administrative changes and outbound AI request intents                                                 |

In another terminal, from the repository directory:

```sh
make portal
umask 077
mkdir -p portal-secrets
chmod 700 portal-secrets
# First-time provisioning only; these commands refuse to replace existing files.
(set -C; openssl rand -hex 32 > portal-secrets/admin.token)
(set -C; openssl rand -hex 32 > portal-secrets/master.key)

./bin/kiwidefender-portal \
  --events-dir=./data \
  --state-dir=./portal-data \
  --admin-token-file=./portal-secrets/admin.token \
  --master-key-file=./portal-secrets/master.key
```

Open `http://127.0.0.1:4320` and enter the portal admin token. The admin token,
encryption master key, collector token, and provider API keys are separate secrets.
Do not share them in issues or commit them. Back up the master key separately from
portal state; overwriting or losing it prevents decryption of stored provider keys.

Local AI prefers detected Codex, Claude or Gemini CLI logins before API-key
providers. See [AI setup](docs/portal.md#configure-ai-providers) for account detection
and `--local-ai=false` to disable it.

### Connect KiwiDefender scanner appliances

Install both appliance services with [`scripts/install_appliance.sh`](scripts/install_appliance.sh).
See [the installer command and prerequisites](docs/fleet.md#deploy-each-appliance).

The native scanner detects Linux package managers independently of distro names,
inventories optional Docker filesystems and Go modules, then pushes tagged reports
to our central index. Advisory matching uses OSV and Arch where supported; inventory
coverage is broader. There is no scan-file import or Trivy path. See the exact
[support matrix and fleet deployment guide](docs/fleet.md).

Provision a unique appliance token in the portal's private JSON token map and enable
its separate ingestion listener. Non-loopback ingestion requires TLS. Then run:

```sh
make scanner
./bin/kiwidefender-scan \
  --index-url=https://index.example:4330 \
  --token-file=/etc/kiwidefender/scanner.token \
  --docker-socket=/var/run/docker.sock \
  --tag environment=production \
  --tag region=brisbane
```

The server derives appliance identity from the credential and indexes the supplied
bounded tags with artifacts, packages and advisories. See [docs/portal.md](docs/portal.md)
for central listener configuration and security limits.

### AI keys stay server-side

Provider keys are encrypted at rest using AES-256-GCM under the separately provisioned
master key. Saved keys are never returned by the settings API or put in browser
storage. Saving a key makes no provider request. Optional model-access tests and
finding explanations require explicit confirmation and an enabled provider.

Before requesting an explanation, the console previews the selected advisory ID,
package name, installed/fixed versions, severity and severity source. Only those
finding fields are sent; raw reports, artifact paths, event logs and other keys are
excluded. AI output is unverified plain-text advice: it does not modify evidence or
execute actions. Provider charges and retention policies can apply.

Read the [portal setup and security contract](docs/portal.md) for session/CSRF/origin
controls, local TLS, SSH forwarding, limits, key custody, and validation requirements.
Do not expose this single-admin console through a public proxy.

## Agent instrumentation

In a separate terminal, send the runnable agent/tool example to the collector:

```sh
export KIWIDEFENDER_TOKEN="$(cat secrets/token)"
go run ./examples/instrumented
```

Use [`pkg/agentcall`](pkg/agentcall) around real application operations. `Begin`
propagates trace/parent context, `Finish` records completion, and `Send` submits calls.
Report token counts from provider usage metadata, not estimates.

| Operation      | Intended use                               |
| -------------- | ------------------------------------------ |
| `invoke_agent` | An agent run or delegated agent invocation |
| `chat`         | A model request                            |
| `execute_tool` | A tool invocation                          |
| `mcp.request`  | An MCP request                             |

Other languages can POST authenticated JSON to `/v1/agent-calls` with a
`{"calls":[...]}` body. Required fields are `trace_id` (32 hex characters), `span_id`
(16 hex characters), `operation`, `started_at`, `ended_at` (RFC3339), and `status`
(`ok`, `error`, `cancelled`). See [event types](internal/model/model.go).
Requests are limited to 64 calls and 256 KiB. Unknown fields are rejected, including
prompts and tool arguments. Keep secrets out of caller-supplied labels.

Instrumentation is explicit. OS observations do not reveal encrypted model request
semantics. This is a custom JSON API, not OTLP or automatic framework instrumentation.
KiwiCode integration is not pre-wired. Correlation uses self-reported boot ID, PID
namespace, PID, and start time; it is not authenticated caller identity.

## Docker and deployment

Enable Docker monitoring by starting the collector with an accessible Unix socket:

```sh
./bin/kiwidefender --token-file=secrets/token --data-dir=./data \
  --docker-socket=/var/run/docker.sock
```

Docker is enabled by default unless `--docker-socket=` is supplied. A rootless daemon
can use its own absolute socket path. The client negotiates API 1.41–1.45; daemons
requiring a newer minimum fail explicitly. Procfs permissions and cgroup visibility
limit which fields/processes can be observed and correlated.

For instrumented containers, share a narrowly permissioned ingestion Unix socket:

```sh
install -d -m 0750 runtime
./bin/kiwidefender --token-file=secrets/token --data-dir=./data --listen= \
  --ingest-socket="$(pwd)/runtime/ingest.sock"
```

The socket is 0660. Grant trusted workloads appropriate directory/socket group access
and provision their token separately. Set `KIWIDEFENDER_SOCKET` to the mounted path
when running the example. Non-loopback collector and portal TCP binds are rejected.

See the [collector deployment guide](docs/deployment.md),
[collector systemd unit](deploy/kiwidefender.service),
[collector Compose example](deploy/compose.yaml), and
[portal systemd template](deploy/kiwidefender-portal.service). The portal template
shares the collector UID to read 0600 logs; this is not strong process isolation.
Review host permissions, namespace behaviour, and service hardening before use.

> Access to the Docker socket can confer host control. A `:ro` socket mount does
> **not** make the Docker API read-only. GET-only client code is not a security
> boundary after compromise. Do not grant the portal unnecessary Docker permissions.

## Storage and observability

Collector JSONL uses private directories (0700), private files (0600), exclusive
writers, incomplete-tail recovery, and size-based rotation. Retention is not measured
in days. Portal findings/triage and encrypted keys live in a separate state directory.

| Collector setting | Default                                    |
| ----------------- | ------------------------------------------ |
| Process sampling  | Every 2 seconds                            |
| Docker statistics | Every 10 seconds; four workers             |
| Event queue       | 4,096 events                               |
| Retention         | Five files of up to 32 MiB each            |
| Ingestion         | Loopback HTTP or Unix socket; bearer token |

CPU 100% means one fully used core. Tune from measured CPU/RSS, scan duration, disk
rate and retention on representative workloads. `make bench` is a parser benchmark,
not whole-agent performance evidence. Portal views are bounded recent windows, not
a complete history; missing/stale telemetry and truncation are surfaced explicitly.

| Collector endpoint | Access          | Meaning                                                     |
| ------------------ | --------------- | ----------------------------------------------------------- |
| `GET /healthz`     | Local; no token | Storage pipeline has not failed                             |
| `GET /readyz`      | Bearer token    | Queue and enabled collector readiness                       |
| `GET /metrics`     | Bearer token    | Queue, written/synced/dropped records and collector metrics |

A ready collector may still have partial metadata/read failures. Inspect counters.
Best-effort process/Docker samples can be dropped under overload or lost on a crash.

### Call acknowledgements

HTTP `202` confirms the entire call batch passed successful local-file synchronisation.
Admission `503` and rate-limit `429` admit no calls. A post-admission `504`, lost
response or interrupted connection has an unknown persistence outcome. Reconcile
`call_key = trace_id:span_id` before retrying; persistent deduplication is not provided.

Physical writes are not transactional, local fsync is not replication, and retained
records eventually expire. Earlier initial builds acknowledged memory only. Reduced
file-count retention deletes older numeric archives; reducing byte limits below an
existing retained file size fails startup rather than truncating the file.

## Development and releases

```text
kiwidefender/
├── assets/                    # Shared kiwi shield branding
├── cmd/kiwidefender/           # Collector
├── cmd/kiwidefender-portal/    # Optional local console
├── cmd/kiwidefender-scan/      # Native Go dependency scanner
├── internal/portal/            # Findings, encrypted settings, API and embedded UI
├── internal/                   # Procfs, Docker, ingestion and local storage
├── pkg/agentcall/              # Explicit Go instrumentation
├── scripts/                    # Live/API/browser integration checks
├── deploy/                     # Linux deployment templates
└── docs/                       # Architecture, portal and release contracts
```

```sh
make check          # Race tests, vet, collector and portal smoke/recovery
make scanner        # Build the native KiwiDefender dependency scanner
make portal-test    # Portal authentication, appliance ingestion, triage, vault and restart
make portal-browser # Playwright browser checks; install tools as documented
make docker-test    # Real Docker workload and call correlation
make fuzz           # Bounded parser and policy fuzzing
make node-test      # Node SDK tests, including shared policy and HTTP regressions
make release        # Pinned-compiler collector + portal AMD64/ARM64 archives
make bench          # Procfs parser microbenchmark
```

CI gates include both Go toolchains, live recovery, real Docker integration,
`govulncheck`, desktop/mobile portal checks, and deterministic release packaging.
Consult [Actions](https://github.com/bradlnz/kiwidefender/actions) for actual run results.
No live AI-provider credentials are used by tests. Release packaging requires a clean,
committed tree and the pinned compiler. The runtime image remains collector-only;
the portal is supplied as a separate native binary.

Artifacts remain private and unsigned. Target-host canary/soak tests, full systemd
validation, live provider-account verification, signing and native ARM64 execution
remain rollout gates. See the [release contract](docs/production.md).

## Scope and security

The collector does not read process command lines, environments, memory or packet
payloads. Arbitrary Docker fields and command suffixes are not persisted. Metadata
labels can still contain sensitive content; this is not universal secret detection.
The portal only sends approved finding fields to a provider on explicit request.

Process polling misses workloads that live entirely between scans. Docker replay is
best effort; hidden cgroups or short-lived processes may leave calls unmatched. The
appliance reports are authenticated but not independently attested; a credential holder
can submit false contents or tags.

Native macOS/Windows collection, eBPF lifecycle capture, network flow monitoring,
OTLP adapters, automatic remediation, SSO/RBAC, index replication, and a persistent
process/call graph are not implemented.
Docker Desktop does not make this a native macOS/Windows host monitor.

Operate only on authorised workloads. Read [architecture](docs/architecture.md),
[portal security](docs/portal.md), and [SECURITY.md](SECURITY.md). Report concerns
privately to the repository owner; do not post keys or raw telemetry in public issues.

---

<p align="center">
  Part of the Kiwi developer-tool family ·
  <a href="https://github.com/bradlnz/kiwicode">KiwiCode</a><br>
  Developed in a private repository. No open-source licence has been granted.
</p>
