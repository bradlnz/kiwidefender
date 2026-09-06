# KiwiDefender

Linux-first, Go-based monitoring for host processes, Docker containers and explicitly instrumented AI-agent calls. Standard-library-only daemon and Go client. This is a working initial collector, **not** an endpoint prevention product or complete audit system.

## Implemented

| Layer | Collected metadata |
| --- | --- |
| Host processes | PID/PPID, name, state, UID where readable, threads, cumulative CPU ticks, interval CPU percentage, RSS/virtual memory, read/write byte counters where readable |
| Docker | Container identity/name/image/state; CPU, memory, PID and network counters; lifecycle and exec event types; process-to-container matching via Docker cgroups |
| Agent calls | Agent/model/tool/MCP operation, trace/span/parent IDs, latency, status, error type, optional token counts and retry attempt; best-effort matching to an observed process/container |

The collector reads Linux procfs and a small allowlist of Docker Engine GET endpoints. It never executes a shell or changes/kills a monitored process/container. The API is a **custom JSON API, not OTLP**. Agent calls must be instrumented: OS process visibility alone does not identify model requests, tool semantics or encrypted request content.

## Build and run on Linux

Use a currently supported, patched Go toolchain. CI uses Go 1.26.x; the source language baseline is Go 1.23. There are no third-party Go dependencies, so no `go.sum` is needed.

```bash
make check
umask 077
mkdir -p secrets
openssl rand -hex 32 > secrets/token
./bin/kiwidefender --token-file=secrets/token --data-dir=./data
```

Docker is enabled by default through `/var/run/docker.sock`. On hosts without Docker, add `--docker-socket=`. A rootless daemon can be selected with its absolute Unix socket path. Procfs and Docker socket permissions determine visibility; do not assume an unprivileged account can read every field.

The default API binds **only** `127.0.0.1:4319`. Non-loopback TCP listeners are rejected. For instrumented containers, expose a Unix socket in a shared directory instead of making a public listener:

```bash
install -d -m 0750 runtime
./bin/kiwidefender --token-file=secrets/token --data-dir=./data \
  --ingest-socket="$(pwd)/runtime/ingest.sock"
```

The socket has mode `0660`. Grant only trusted workloads the required directory/socket group access and provision their bearer token separately. A socket mounted into another container retains the host's numeric UID/GID permissions. Do not make it world-writable.

## Instrument an application

```bash
export KIWIDEFENDER_TOKEN="$(cat secrets/token)"
go run ./examples/instrumented
```

For a Unix socket, also set `KIWIDEFENDER_SOCKET` to its absolute path. The example creates an agent span and a child tool span, then sends both. Integrate `pkg/agentcall` around actual model/tool/MCP invocations. Supply token counts from provider usage metadata, not guesses. The SDK's `Send` is synchronous and context-cancellable, with a three-second timeout. Application-side asynchronous queues and automatic framework adapters are not implemented.

`POST /v1/agent-calls` takes `{"calls":[...]}` with bearer authentication. Required call fields: `trace_id` (32 hex characters), `span_id` (16 hex characters), `operation`, `started_at`, `ended_at` (RFC3339), and `status`. Supported operations: `invoke_agent`, `chat`, `execute_tool`, `mcp.request`. Status: `ok`, `error`, `cancelled`. The Go client supplies Linux process identity automatically; non-Go clients can omit it and produce unmatched records. Unknown fields, including prompts and tool arguments, are rejected. Optional labels are limited to 128 bytes and must never contain sensitive content.

Each request is limited to 64 calls and 256 KiB. `202` means the entire batch was accepted into an **in-memory queue**, not durably persisted. `503` means no calls from that request were admitted. A lost HTTP response is ambiguous; blind retries may duplicate spans. Process identity is self-reported and explicitly labelled as such, not authenticated OS identity.

## Storage, health and performance

Events are written to private JSONL files under `--data-dir` (mode `0700`; files `0600`). The default rolling retention is **five files of up to 32 MiB each**, including the active file. Storage is size-based, not a guaranteed number of days. A high process count can shorten retention substantially. Use a dedicated local filesystem; a lock prevents two daemons from writing the same directory. Interrupted final lines are repaired at startup. Lowering retention settings does not delete pre-existing archives beyond the new configured range; review those separately.

The pipeline admits bounded batches without waiting for disk and tracks rejected events. The single writer buffers output and flushes/fsyncs periodically and on clean shutdown. Queued/buffered events may be lost on crashes. This is not a durable export spool, tamper-evident ledger or tamper-resistant log.

Defaults: process scan every 2 seconds, Docker stats every 10 seconds, four Docker stats workers, queue capacity 4,096. CPU `100%` denotes one fully used core. No production overhead target has been established; `make bench` currently benchmarks the stat parser only. Tune intervals and retention from measured workload behaviour.

| Endpoint | Authentication | Meaning |
| --- | --- | --- |
| `GET /healthz` | None, local-only | Storage pipeline has not failed |
| `GET /readyz` | Bearer | Process collection, queue and enabled Docker collection status; degraded collectors return 503 |
| `GET /metrics` | Bearer | Prometheus-format queue depth/capacity, accepted/dropped/written events and proc read errors |

A snapshot can contain partial metadata/read failures even when the collector is ready. Inspect the read-error counter. Written-event metrics count writes to the buffered sink, not individual fsync acknowledgements.

## Deployment and tests

`deploy/kiwidefender.service` provides a systemd template; `deploy/compose.yaml` and `Dockerfile` provide a Linux container deployment example. See `docs/deployment.md` and `SECURITY.md` before granting Docker access. Docker socket access is powerful even when the socket bind mount is marked `:ro`.

```bash
make test       # race detector and go vet
make smoke      # live procfs + Unix HTTP + persistence, no Docker required
make bench      # parser microbenchmark, not whole-agent overhead
```

Docker unit/integration tests use a mock Engine API on a real Unix socket. The smoke test exercises a live short-lived process, explicit call correlation, authentication, unknown-field rejection, exclusive storage and clean shutdown. A real Docker Engine and systemd deployment still need validation on the target host.

## Known limits and next stages

Polling can miss processes that start and finish between snapshots and does not capture every exec or an exit code. Docker event reconnection is best-effort and emits `docker.stream_gap`; it is not a lossless event history. Containers with unrecognised/hidden Docker cgroup paths remain uncorrelated. Calls from already-exited or not-yet-observed processes can remain unmatched. Docker API negotiation currently supports versions 1.41 through 1.45; daemons requiring a newer minimum fail explicitly.

Native macOS/Windows collectors, eBPF lifecycle capture, network flow monitoring, OTLP/framework adapters, detection rules, blocking/remediation, a dashboard, central export and a persistent process/call graph are **not implemented**. Docker Desktop does not make this a native macOS/Windows host monitor.

Architecture and source references are in `docs/architecture.md`. No open-source licence has been granted in this private repository.
