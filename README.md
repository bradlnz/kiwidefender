<p align="center">
  <img src="assets/kiwidefender-logo.webp" alt="KiwiDefender kiwi and shield" width="192" height="192">
</p>
<h1 align="center">KiwiDefender</h1>
<p align="center">
  <strong>Protect critical systems from AI-driven cyber threats.</strong><br>
  Find weaknesses. Observe suspicious activity. Enforce controls at protected systems.<br>
  A SOC workspace fed by OpenTelemetry, instrumentation, SDKs and collectors.
</p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-a3e635?style=flat-square" alt="License: Apache-2.0"></a>
  <a href=".go-version"><img src="https://img.shields.io/badge/Go-1.26.11-22d3ee?style=flat-square&amp;logo=go&amp;logoColor=white" alt="Build toolchain: Go 1.26.11"></a>
  <img src="https://img.shields.io/badge/status-preview-a78bfa?style=flat-square" alt="Status: preview">
</p>
<p align="center">
  <a href="docs/setup.md">Linux · Mac · Windows setup</a> ·
  <a href="#install-an-appliance">Install an appliance</a> ·
  <a href="#portal-preview">Screenshots</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LICENSE">Apache-2.0</a>
</p>

> **Open-source preview · Apache-2.0.** Build from source and run on your own
> infrastructure. Published binary releases and registry packages are not yet
> available. Deployment validation is ongoing; see the [release gates](docs/production.md).

## Start here

KiwiDefender's mission is to protect critical systems from AI-driven cyber events,
including AI-assisted attacks and harmful actions by authorized automation. The
product direction is a security operations center (SOC) platform for cybersecurity
professionals, receiving telemetry from deployed systems through OpenTelemetry,
instrumentation, SDKs and collectors. The shared portal supports investigations;
the CLI supports setup and automation. Current capabilities include code/dependency
scans, runtime observations, selected intrusion
indicators and opt-in application authorization guards. See
[critical-system protection: capabilities and direction](docs/ai-security.md) for
implemented controls, protection boundaries and upcoming work.

Connect deployed services through the authenticated [OTLP/HTTP ingestion endpoints](docs/opentelemetry.md)
or SDK/collector event delivery. Applications and their request traffic do not need
to run on the SOC host. The local ingress command is a development test fixture.

In **Threat activity**, incoming indicators update every five seconds while the
feed is active. Open **Investigate** for the **Overview**, **Headers**, **Body** and
**Evidence** tabs. Selected, redacted request capture is opt-in at the exporter;
missing capture and retention limits are shown explicitly. JSON uses a read-only
Monaco viewer. See the [request capture contract](docs/opentelemetry.md#request-investigation-tabs)
for supported fields and limits.

The portal has horizontal navigation, light/dark themes and keyboard-accessible
request tabs. App-scoped RBAC, approval workflows, case management and hosted
GitHub/GitLab/Bitbucket connections remain planned; current access roles apply at
workspace level. See the [platform security requirements](docs/platform-security.md).

Build the CLI with the Go toolchain in [`.go-version`](.go-version), then scan a folder:

```sh
go build -o bin/kiwidefender ./cmd/kiwidefender
./bin/kiwidefender                       # Help and examples
./bin/kiwidefender scan .                # Readable findings and coverage
./bin/kiwidefender scan ./app --code-only # Local source checks, no advisory lookups
./bin/kiwidefender scan ./app --json > report.json
```

Local scans need no portal, database, account or token. They read the folder without
running project scripts or changing source files. Dependency checks send package
names, ecosystems and versions to OSV; source contents are not uploaded. Source
checks use [locally installed analyzers](docs/code-scanning.md#install-local-analyzers).
Missing analyzers and coverage gaps are shown explicitly. Exit 0 means a report
was produced, including findings or partial coverage; exit 1 means failure or a
missing required source analyzer, and exit 2 means invalid usage.

Use `kiwidefender help scan` for scan options or `kiwidefender help collect` for
Linux telemetry. Existing collector flags and `kiwidefender-scan` worker commands
remain supported. Running `kiwidefender` without arguments now prints help.

| I want to… | Guide |
| --- | --- |
| Protect critical systems from AI-driven activity | [Protection direction](docs/ai-security.md) |
| Find weaknesses in application code | [Code scanning](docs/code-scanning.md) |
| Restrict access to protected application operations | [SDK guards and policy](docs/inline-protection.md) |
| Inspect authentication and ingress indicators | [Runtime security](docs/runtime-security.md) |
| Inspect instrumented agent activity | [Agent telemetry](docs/agent-telemetry.md) |
| Run the portal and connect my first machine | [Setup](docs/setup.md) |
| Instrument an application or agent | [SDKs](sdks/README.md) · [OpenTelemetry](docs/opentelemetry.md) |
| Connect an AI client | [OAuth MCP](docs/mcp.md) · [Plugins and skills](docs/ai-integrations.md) |
| Review deployment requirements | [Security](SECURITY.md) · [Validation](docs/production.md) |

## Protection centered on critical systems

The assets to protect are your services, infrastructure, sensitive data and
privileged operations. KiwiDefender combines explicit application authorization
with code scans and runtime evidence from Linux servers, VMs and containers.
Security decisions must be based on observed behavior and policy violations;
current telemetry does not establish whether an attacker used AI. Run scans locally
and operate the optional collection, indexing, storage and browser console on your
own infrastructure. No mandatory cloud account or AI subscription is required.

- **Application authorization:** opt-in SDK guards apply explicit allow/deny rules, effective scopes, local revocations and rate limits before covered requests and tool calls. Protected applications must supply validated identity and integrate guards before effects begin.
- **Intrusion indicators:** bounded SSH/sudo and ingress-log watchers report selected authentication, privilege and probing indicators. These are evidence-based rules, not AI attribution or comprehensive attack detection.
- **Local code scans:** inspect dependency CVEs and local Semgrep source-security findings for Go, Python, JavaScript/TypeScript and Ruby without running repository scripts.
- **Linux and container visibility:** process identity, resource use, Docker inventory and lifecycle events, with inspectable metadata, resource charts and memory gauges.
- **Package and patch evidence:** searchable installed inventory, package detail panels, available repository updates, observed version changes and OSV CVSS 2/3/4 severity.
- **Optional agent telemetry:** explicitly instrumented tool/model calls provide additional context for automation you operate; external attackers need not emit telemetry. No prompt or tool-result storage.
- **Multiple appliances:** unique node credentials, HTTPS delivery, searchable tags, heartbeats and durable retry queues.
- **Go + WebAssembly UI:** Vugu components render the console in your browser, with bundled Monaco query, request-evidence and snippet editors.
- **Your access controls:** first-launch administrator setup, Admin / Operator / Viewer accounts, and token-free local development after setup.
- **OAuth MCP:** an optional read-only HTTP endpoint for external clients, with token introspection and explicit mappings to existing users. The AI settings page has been removed.

The Go executables embed the Vugu WebAssembly UI and use pinned CVSS and Go manifest parsers. CouchDB persists the
central workspace. Advisory queries use external OSV/Arch sources where supported;
unsupported or unavailable coverage is shown explicitly. An empty finding list is
not an assurance that a workload is safe.

```mermaid
flowchart LR
  A[Linux appliances] -->|Inventory and scan reports| P[KiwiDefender portal]
  S[Applications and agents] -->|Instrumented telemetry| O[OpenTelemetry collector]
  O -->|OTLP traces and exceptions| P
  P --> D[(CouchDB)]
  U[Operator browser] -->|Authenticated console| P
  C[AI clients] -->|Read-only OAuth MCP| P
```

**Observability → Open trace → Inspect span** shows exported database query shapes,
selected database/HTTP metadata, duration and parent span IDs. Applications must
redact SQL values before export; CtrlSignal uses PostgreSQL obfuscation. Browser
exceptions include bounded stacks linked to their page trace. See
[OpenTelemetry ingestion](docs/opentelemetry.md) for field and retention limits.

Code scanning analyzes source available to agents or container scan workers. It
does not require Ghidra or binary decompilation. The Kubernetes view shows cluster resource reports and their coverage.


The collector and scanner observe and report; they do not install patches or kill
processes. Separate opt-in [application guards](docs/inline-protection.md)
can reject covered operations at instrumented call sites. See the [Go, Node, Python, Ruby, .NET/NuGet and Rust/Cargo SDKs](sdks) for
their actual coverage. Native macOS/Windows host collection is not implemented.

## Install an appliance

An appliance is a **Linux collector and scanner installed on the host you want to
observe**. It connects to your central portal's HTTPS ingestion listener. Install
one on each Linux host or VM; monitoring a guest does not monitor its hypervisor.

1. [Set up the central portal and CouchDB](docs/setup.md#central-portal-and-couchdb).
2. [Provision a unique token and trusted index certificate](docs/setup.md#connect-a-linux-appliance) for this node.
3. On a Linux systemd host, use a verified build for its architecture, or
   run `make build` from your source checkout. Then:

```sh
chmod 600 ./edge-01.token
bash scripts/install_appliance.sh \
  --index-url=https://index.example:4330 \
  --token-file=./edge-01.token \
  --environment=production \
  --region=brisbane \
  --ca-file=./index-ca.crt \
  --dry-run
```

Replace the example hostname and paths with your deployment values. Remove
`--dry-run` to install and start both services. Omit `--ca-file` when the index
certificate is already trusted by the host. The installer does not download
binaries or provision the central server, certificates or firewall. No `sudo` is
needed: binaries live in `~/.local/bin`, private configuration in `~/.config`,
and state in `~/.local/share`. Services run as your user via `systemctl --user`.
Host visibility follows your existing permissions; continued operation after logout
depends on the host’s user-manager policy.

```sh
systemctl --user is-active kiwidefender kiwidefender-appliance
journalctl --user -u kiwidefender -u kiwidefender-appliance -n 50 --no-pager
```

Confirm this node is **CONNECTED** in **Fleet index**, with package inventory and
fresh runtime records. Repeat with a different identity/token on the second node.
Docker monitoring is an explicit additional configuration step; it is disabled by
the installer. [Complete installation, Docker access, upgrades and troubleshooting →](docs/setup.md)

| Your computer | Setup path | What is monitored |
| --- | --- | --- |
| Linux | Native appliance on a Linux systemd host | That host and explicitly configured Docker workloads |
| macOS | Browser/SSH to a Linux server, or a Linux VM for development | The Linux host/guest; not macOS processes or patches |
| Windows | Browser/SSH to a Linux server, or Ubuntu under WSL2 for development | The Linux host/WSL guest; not Windows processes or updates |

[Mac setup](docs/setup.md#macos) · [Windows setup](docs/setup.md#windows) ·
[Linux setup](docs/setup.md#linux-prerequisites)

## Security portal

Clone the source, then build the binaries and start development CouchDB on Linux:
Use the pinned Go toolchain in [`.go-version`](.go-version) and the prerequisites
in [setup](docs/setup.md).

```sh
git clone https://github.com/bradlnz/kiwidefender.git
cd kiwidefender
make build portal
python3 scripts/setup_couchdb.py
umask 077
mkdir -p portal-secrets data
chmod 700 portal-secrets data
# First launch only: preserve any existing encryption key.
test -e portal-secrets/master.key || openssl rand -hex 32 > portal-secrets/master.key

./bin/kiwidefender-portal \
  --local-ai=false \
  --events-dir=./data --state-dir=./portal-data \
  --master-key-file=./portal-secrets/master.key \
  --couchdb-url=http://127.0.0.1:5984/kiwidefender \
  --couchdb-credentials-file=./portal-secrets/couchdb.json
```

Open `http://127.0.0.1:4320`. **First launch asks you to create an administrator**;
there is no default username, password or browser login token. Create additional
accounts on **Users**. Add `--auth-mode=local` for token-free local development
after initial setup; local access then has administrator permissions. Default
`users` mode requires account login. Appliance and collector ingestion tokens remain
separate and required.

This command starts the portal; it does not start collectors. A new workspace shows
missing telemetry until appliances deliver records. For a same-host system service,
use the collector's actual events directory and service-account permissions.
Read [setup](docs/setup.md), [roles and migration](docs/auth-and-couchdb.md), and
[the portal contract](docs/portal.md). Existing file-backed state requires the explicit
one-time `--couchdb-migrate` option; preserve the master key and back up state first.

## Folder code analysis

Under **Code scans**, choose a folder and select **Analyze folder**. Enable browsing
with `--repositories-root=/path/containing/projects` on the portal. Administrators
and operators can analyze folders; viewers can inspect completed reports. Results
show source files, physical line counts, analyzer coverage and security, reliability
and maintainability issues with file/line locations. No Git repository is required.

The future job engine can invoke the one-shot worker and capture its JSON report:

```sh
./bin/kiwidefender-scan --code-report /absolute/path/to/folder > code-analysis.json
```

The worker reads source files without building the project or querying dependency
advisories. It uses locally installed Semgrep, Revive, Ruff, ESLint and RuboCop for
Go, Python, JavaScript/TypeScript and Ruby. Missing analyzers are reported explicitly.
Scheduling, retries and delivery belong to the calling job engine; the portal's
manual action currently invokes the same analyzer directly.

Existing `--repository-report` and appliance `--repo-dir` scans also include
supported dependency inventory and OSV lookups. See [code analysis setup, worker
contract and coverage](docs/code-scanning.md).

## MCP and authentication

The optional `/mcp` endpoint uses **OAuth**, independently of browser login mode.
External clients discover the authorization provider through protected-resource
metadata, obtain an audience-bound access token, and receive only read-only
`fleet_status` and `search_fleet` tools. Every request checks token validity, expiry,
audience, issuer, scope and the mapped local user's current role/disabled state.

Configure an OAuth provider supporting authorization code with PKCE and token
introspection, then start the portal with `--mcp-config=/private/path/mcp.json`.
[Configuration and client setup →](docs/mcp.md). MCP stays disabled until a provider
and explicit subject mappings are configured. Local development remains token-free
after first-user setup; it does not bypass OAuth on MCP.

The AI settings navigation and form are removed. Existing encrypted credentials
and authenticated explanation APIs remain compatible for existing installations.

## AI plugins and skills

The [KiwiDefender plugin](integrations/kiwidefender) includes fleet
investigation and code-audit skills for **Codex and Claude Code**. Install both
clients' standalone skills from this checkout:

```sh
python3 scripts/setup_ai.py --client both --user          # Preview
python3 scripts/setup_ai.py --client both --user --apply  # Install without overwriting
```

Then configure and authenticate the client's OAuth MCP connection. Claude Code
can also load the bundle with `claude --plugin-dir /absolute/path/to/integrations/kiwidefender`.
Use the standalone skills or the plugin to avoid duplicate entries. No hooks or
background commands are installed. [Codex, Claude Code, other clients, Windows and
project-scoped setup →](docs/ai-integrations.md)

## Current validation status

This is an active preview. Automated checks cover the portal, role enforcement,
CouchDB persistence, isolated Docker nodes, repository parsing/static checks and
OAuth rejection paths. OAuth tests use a local test issuer; deployment against a
selected real provider and MCP client still needs validation. Proxmox guest, native
ARM64 and Mac/Windows guest setup remain release gates for packaged releases.

## Portal preview

These are unmodified browser captures of the portal; capture dates and provenance
are recorded below. The two demo
appliances, package updates and four `DEMO-ADVISORY` records are **synthetic documentation
fixtures**, not assessments of deployed infrastructure. The process/container/call charts also
use labelled demo metadata. Docker validation uses a separate disposable lab.

![Self-hosted security overview with labelled demo findings](assets/screenshots/portal-overview.png)

<details>
<summary><strong>First launch, multiple nodes, patch evidence, findings and mobile</strong></summary>

### Create the first administrator

![First-launch administrator setup with username and password confirmation](assets/screenshots/portal-setup.png)

### Search multiple appliances

![Fleet index with two connected synthetic demo appliances](assets/screenshots/portal-fleet.png)

### Review available OS updates

![OS patch view with synthetic repository updates for two appliances](assets/screenshots/portal-patches.png)

![OS package details with architecture, installed and available versions](assets/screenshots/portal-package-details.png)

### Inspect linked repositories

![Code scans with a labelled synthetic linked repository](assets/screenshots/portal-code.png)

### Investigate findings

![Four labelled demo advisories with severity and triage controls](assets/screenshots/portal-findings.png)

### Inspect processes and resource usage

![Process CPU and memory charts with inspectable records](assets/screenshots/portal-processes.png)

### Review containers

![Container resource charts and inventory; Inspect opens limits and usage gauges](assets/screenshots/portal-containers.png)

![Container details with full identity, reported memory limit and usage gauge](assets/screenshots/portal-container-details.png)

### Understand agent calls

![Agent-call latency and outcome charts with trace details available through Inspect](assets/screenshots/portal-calls.png)

### Mobile console

<img src="assets/screenshots/portal-mobile.png" alt="Mobile security overview" width="390">

</details>

[Capture provenance and reproduction](assets/screenshots/README.md) ·
[Browser, source and image checksums](assets/screenshots/capture.json)

## Agent instrumentation

Agent calls require instrumentation or a supported exporter; discovering a process
alone cannot reveal its tool calls. Use [the Go agent-call SDK](pkg/agentcall) or
[the collector API contract](docs/architecture.md). [Agent telemetry setup](docs/agent-telemetry.md)
includes the supported Codex OTLP HTTP/JSON exporter and its restart requirement.
The adapter accepts selected metadata, not arbitrary OTLP/protobuf traffic.

Use **Inspect** or select a chart bar to open process, container or agent-call details.
Resource charts compare recent observations; container gauges use reported memory
limits and process CPU treats 100% as one core. Skeleton loaders cover initial
connection and initial data requests. Existing results remain visible during refresh
and repeated searches. Runtime overview reads avoid the full-text index, and
CouchDB writes no longer hold the read lock during network I/O.

[Cooperative protection](docs/inline-protection.md) and
[payload inspection](docs/payload-inspection.md) are separate opt-in SDK capabilities.
They are not kernel enforcement, automatic remediation or complete application coverage.

## Validate before deployment

From a Linux checkout with the toolchain in [`.go-version`](.go-version), Docker,
Make, Python 3 and OpenSSL:

```sh
make check             # Race tests, vet, smoke, recovery, fleet and installer checks
make docker-fleet-test # Isolated portal + CouchDB + two concurrently reporting nodes
make docker-test       # Real Docker lifecycle, resource samples and call correlation
make portal-browser    # First-launch, roles, desktop/mobile; requires Playwright
make node-test ruby-test
```

The Docker fleet test creates its own internal network, private credentials,
database volume and four containers. No ports, host PID namespace or Docker socket
are exposed to these containers. It checks first-admin setup, viewer restrictions,
TLS trust, node-specific package/call records, outage retry, separate package-change
histories, and persistence across portal/database restarts; it cleans up its resources.
Offline package fixtures validate plumbing, not live advisory or repository coverage.

See [the release gates](docs/production.md) for native ARM64, Mac/Windows setup,
Proxmox guest validation, sustained load and OAuth provider/client checks. One portal
writer per CouchDB database is supported; multiple appliances do not imply multiple
portal writers or tenant isolation. Recent views and queues are bounded; rotation
and capacity limits can omit older records.

## Contributing and license

KiwiDefender is licensed under [Apache-2.0](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md)
for development checks. Packaged releases and registry publication remain on hold
while functionality is validated. Report security issues
privately as described in [SECURITY.md](SECURITY.md); do not include raw telemetry or secrets.

### Portal UI development (Go + Vugu WebAssembly)

The portal UI is implemented in `.vugu` components and Go under `ui/`.
`make portal` generates the components, compiles the Go browser application to
WebAssembly and embeds its assets in the portal binary. A modern browser with
JavaScript and WebAssembly enabled is required. The query and snippet editors use
Monaco, also bundled by `make portal` using Node/npm from `ui/query`; no CDN is required.
The first build downloads the pinned Go dependencies.

`make portal-ui` rebuilds only the browser assets. After changing components, use
`make portal-browser` to run desktop/mobile, setup/RBAC and runtime regression
checks (requires Python Playwright and Chromium). See [UI implementation](docs/portal-ui.md).

### Kubernetes appliance

The cluster appliance scans supported images and accessible workload and
RBAC configuration across namespaces, retaining cluster/resource identity.
Open **Kubernetes** to inspect resource reports. Scheduling starts suspended; validate your
lab before enabling it. Node filesystem and runtime evidence require a Linux node
appliance. [Build, install and validate the cluster appliance](docs/kubernetes.md).

Development ingress fixture: `kiwidefender ingress --upstream http://127.0.0.1:8780`. Production telemetry is fed in through [OpenTelemetry](docs/opentelemetry.md), SDKs and collectors. See [fixture coverage and the PlaceContext Cloud smoke test](docs/ingress.md).
