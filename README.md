<p align="center">
  <img src="assets/kiwidefender-logo.webp" alt="KiwiDefender — a green kiwi guarding a shield with process nodes" width="192" height="192">
</p>

<h1 align="center">KiwiDefender</h1>

<p align="center">
  <strong>Know what runs. Understand what your agents do.</strong><br>
  A Linux-first monitoring agent for host processes, Docker containers, and instrumented AI-agent calls.<br>
  Built in Go. Local-first telemetry. Metadata, not prompts.
</p>

<p align="center">
  <img alt="Built in Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8?logo=go&amp;logoColor=white">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-162b30">
  <img alt="Docker monitoring" src="https://img.shields.io/badge/containers-Docker-2496ED">
  <img alt="Metadata-only collection" src="https://img.shields.io/badge/collection-metadata%20only-65d46e">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#agent-instrumentation">Agent instrumentation</a> ·
  <a href="#docker-and-deployment">Deployment</a> ·
  <a href="#production-candidate">Production candidate</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

## Why KiwiDefender?

An agent run is more than a model request. It can invoke tools, create child processes,
and run work inside containers. KiwiDefender brings those observations into a common
local event stream so you can investigate resource use, call latency, and execution
relationships without collecting application payloads.

- **Host visibility:** observe processes and parent IDs, CPU, memory, threads, and readable I/O counters.
- **Container context:** collect Docker inventory, resource counters, and lifecycle/exec event types; associate processes with Docker cgroups where visible.
- **Agent traces:** instrument agent, model, tool, and MCP calls with trace/span relationships, timing, status, and optional usage metadata.

The daemon and Go client use the standard library only. Bounded queues and a fixed-size
Docker worker pool limit buffering and concurrency; they are not a claim of zero overhead.
KiwiDefender observes workloads—it does not block, kill, or remediate them.

> **Project status:** `main` includes the production-hardening candidate,
> **0.2.0-rc.1**, merged through [PR #1](https://github.com/bradlnz/kiwidefender/pull/1).
> It remains a release candidate for Linux canary validation, not a production
> certification. Follow the [production release contract](docs/production.md) before rollout.

## What it monitors

| Layer | Recorded metadata |
| --- | --- |
| **Host processes** | PID/PPID, name, state, readable UID, threads, cumulative CPU ticks, interval CPU percentage, RSS/virtual memory, and readable I/O byte counters |
| **Docker containers** | Container ID/name/image/state; CPU, memory, PID, and network counters; lifecycle/exec event types; best-effort process-to-container association |
| **Agent calls** | Operation, agent/provider/model/tool labels, trace/span/parent IDs, duration, status, error type, optional token counts, and retry attempt |

Process identities include start time to distinguish reused PIDs. Call correlation also
uses boot ID and PID namespace. A match is a lookup of **self-reported identity**, not
proof that a particular process made the request.

## Quick start

On Linux, install a supported, patched Go toolchain, Git, Make, Python 3, and OpenSSL.
The source language baseline is Go 1.23; it is not a recommendation to ship that old
compiler. Release builds require the exact toolchain in [`.go-version`](.go-version).

```sh
git clone --branch main git@github.com:bradlnz/kiwidefender.git
cd kiwidefender
make check

# Create a private token without replacing an existing one.
umask 077
mkdir -p secrets
test -e secrets/token || openssl rand -hex 32 > secrets/token

# Start with host process monitoring; no Docker daemon is required.
./bin/kiwidefender \
  --token-file=secrets/token \
  --data-dir=./data \
  --docker-socket=
```

Leave the collector running. In another terminal, from the repository directory:

```sh
export KIWIDEFENDER_TOKEN="$(cat secrets/token)"
go run ./examples/instrumented
```

The example reports an agent span and a child tool span. Events are stored in
`data/events.jsonl`. The default HTTP endpoint is **`127.0.0.1:4319`**;
non-loopback TCP listeners are rejected. Keep the token out of source control and logs.

## Agent instrumentation

Use [`pkg/agentcall`](pkg/agentcall) around actual agent, model, tool, or MCP invocations.
[`examples/instrumented/main.go`](examples/instrumented/main.go) is a runnable example:
`Begin` creates a span and propagates parent context, `Finish` records completion,
and `Send` submits the batch. Report token usage from provider metadata, not estimates.

| Operation | Intended use |
| --- | --- |
| `invoke_agent` | An agent run or delegated agent invocation |
| `chat` | A model request |
| `execute_tool` | A tool invocation |
| `mcp.request` | An MCP request |

Other languages can send authenticated JSON to **`POST /v1/agent-calls`** with a
`{"calls":[...]}` body. Required fields are `trace_id` (32 hex characters), `span_id`
(16 hex characters), `operation`, `started_at`, `ended_at` (RFC3339), and `status`
(`ok`, `error`, or `cancelled`). See the [event types](internal/model/model.go).

Requests are limited to **64 calls and 256 KiB**. Unknown fields are rejected, including
prompts and tool arguments. Labels are limited to 128 bytes; never put secrets in them.
The Go client is synchronous, context-cancellable, and does not retry automatically.

**Instrumentation is explicit.** OS visibility alone cannot identify encrypted model
requests or tool semantics. This is a project-specific JSON API, not an OTLP receiver
or an automatic framework adapter. Integration with KiwiCode is not pre-wired.

## Docker and deployment

To enable Docker monitoring, restart the collector with an accessible socket:

```sh
./bin/kiwidefender \
  --token-file=secrets/token \
  --data-dir=./data \
  --docker-socket=/var/run/docker.sock
```

Docker is enabled by default unless `--docker-socket=` is supplied. A rootless daemon
can use its own absolute socket path. The client negotiates Docker API **1.41–1.45**;
a daemon requiring a newer minimum fails explicitly. Host permissions and cgroup
visibility determine which processes and metadata can be correlated.

For instrumented containers, share a Unix socket instead of exposing an HTTP port:

```sh
install -d -m 0750 runtime
./bin/kiwidefender \
  --token-file=secrets/token \
  --data-dir=./data \
  --listen= \
  --ingest-socket="$(pwd)/runtime/ingest.sock"
```

Give only trusted workloads the necessary directory/socket group access and provision
the token separately. The socket uses mode `0660`; clients can set
`KIWIDEFENDER_SOCKET` to the mounted socket's absolute path when running the example.

See the [deployment guide](docs/deployment.md), [systemd unit](deploy/kiwidefender.service),
and [Compose configuration](deploy/compose.yaml). Review their permissions and hardening
settings for the host you intend to deploy on.

> **Docker privilege boundary:** access to the daemon socket can confer control of the
> host. A `:ro` socket mount does **not** make the Docker API read-only. KiwiDefender's
> GET-only requests are not a security boundary after compromise. Read [SECURITY.md](SECURITY.md).

## Storage and observability

The collector writes size-rotated JSONL to a private directory (`0700`), with private
files (`0600`). Default retention is **five files of up to 32 MiB each**, including
the active file—not a guaranteed number of days. A single writer owns the directory;
an incomplete final line is repaired on restart.

| Setting | Default |
| --- | --- |
| Process sampling | Every 2 seconds |
| Docker resource sampling | Every 10 seconds, four workers |
| Event queue | 4,096 events |
| Local retention | Five × 32 MiB files |
| API | Loopback HTTP, optional Unix socket; bearer-authenticated ingestion |

CPU `100%` means one fully used core. Measure whole-agent CPU, RSS, scan duration,
disk rate, and retention on representative workloads before tuning these defaults.
`make bench` measures the stat parser, not whole-agent performance.

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `GET /healthz` | None; local-only | Check whether the storage pipeline has failed |
| `GET /readyz` | Bearer token | Check process, queue, and enabled Docker collectors |
| `GET /metrics` | Bearer token | Prometheus-format event, queue, and collector metrics |

Readiness can coexist with partial metadata/read failures; inspect read-error counters.
Queue overload drops best-effort samples and increments the dropped-event count.

### Acknowledgement semantics

| Response | Meaning on `main` (`0.2.0-rc.1`) |
| --- | --- |
| HTTP `202` | Entire call batch passed successful local-file synchronisation |
| Queue-admission `503` or rate-limit `429` | No calls from the request were admitted |
| Post-admission `504`, lost response, or interrupted connection | Persistence outcome is unknown; reconcile before retrying |

The stable `call_key` supports reconciliation, not persistent deduplication or exactly-once
delivery. Batch admission is atomic; physical disk writes are not transactional. Local
fsync is not remote replication, and retained records still expire. Process/Docker
samples remain best effort. This is not a lossless, tamper-evident audit log.

Earlier initial-collector builds acknowledged only admission to memory. Deploy the
updated binary before relying on disk-synchronised acknowledgements.

Reducing file-count retention removes older numeric archives at startup. A byte limit
smaller than an existing retained file is rejected rather than truncating that file.
Review or archive retained logs before reducing storage settings.

## Production candidate

The production-hardening changes are now on `main`: disk-synchronised call
acknowledgements, crash/stale-socket recovery, stricter file checks, a free-space guard,
connection/rate limits, token reloads, freshness-aware readiness, and additional
deployment hardening.

To evaluate the candidate from a clean working tree:

```sh
git fetch origin
git switch main
git pull --ff-only
# Install the exact Go version listed in .go-version before packaging.
make check
make release
```

CI gates cover race tests, vet, live smoke/recovery, parser fuzzing, a real Docker
Engine workload, a vulnerability scan, reproducible AMD64/ARM64 archives, and a non-root
image check. See [Actions](https://github.com/bradlnz/kiwidefender/actions) for actual run
results rather than treating this README as a live build-status badge.

Artifacts remain private. Checksums and build metadata are **unsigned**; signing,
representative canary/soak testing, full systemd validation, and native ARM64 execution
remain rollout gates. Follow the [production release contract](docs/production.md)
before deployment. Merging the candidate does not certify it for production or deploy
it to any host.

## Development

```text
kiwidefender/
├── assets/             # KiwiDefender branding
├── cmd/kiwidefender/    # Daemon entrypoint and lifecycle
├── internal/           # Procfs, Docker, ingestion, event types, and storage
├── pkg/agentcall/       # Explicit Go instrumentation client
├── examples/           # Runnable instrumentation example
├── scripts/            # Live integration checks
├── deploy/             # Linux deployment templates
└── docs/               # Architecture and operational guidance
```

```sh
make test          # Race detector and go vet
make smoke         # Live procfs, Unix HTTP, and persistence checks
make resilience    # SIGKILL recovery and token rotation
make docker-test   # Real Docker workload and call correlation
make release       # Pinned-toolchain AMD64/ARM64 archives and checksums
make bench         # Parser microbenchmark
```

Real-Docker tests require an accessible Docker Engine; release packaging requires
the pinned compiler and a clean, committed source tree.

## Scope and security

KiwiDefender does not read process command lines, environments, process memory,
arbitrary file contents, or packet payloads. Docker command strings, labels, arbitrary
event attributes, and exec-action command suffixes are not persisted. Caller-supplied
labels can still contain sensitive data: schema restrictions are not a universal
secret detector.

Process polling misses workloads that start and finish between scans. Docker replay
is best effort; stream interruptions emit `docker.stream_gap`. Hidden cgroups and
already-exited or not-yet-observed processes can leave calls unmatched.

Native macOS/Windows collectors, eBPF lifecycle capture, network flow monitoring,
OTLP/framework adapters, detection/blocking rules, a dashboard, central export, and a
persistent process/call graph are **not implemented**. Docker Desktop does not make
this a native macOS/Windows host monitor.

Use the collector only on authorised hosts and workloads. See
[architecture](docs/architecture.md), [deployment](docs/deployment.md), and
[security boundaries](SECURITY.md) for the details. Report security concerns privately
to the repository owner; do not post credentials or raw telemetry in public issues.

---

<p align="center">
  Part of the Kiwi developer-tool family ·
  <a href="https://github.com/bradlnz/kiwicode">KiwiCode</a><br>
  Developed in a private repository. No open-source licence has been granted.
</p>
