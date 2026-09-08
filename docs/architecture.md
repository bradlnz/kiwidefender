# Architecture

```text
Linux procfs ---- snapshots + PID/namespace/start-time identity --+
Docker API ----- bounded stats workers + reconnecting events ----+--> bounded queue --> rolling JSONL
Instrumented apps -- bearer-authenticated JSON call batches -----+
                              |
                     recent process index
```

The Go executables use the standard library plus pinned CVSS scoring and Go manifest parsing libraries (see THIRD_PARTY_NOTICES.md). Host sampling and Docker collectors are independent goroutines. Four workers bound Docker stats concurrency; eight handlers bound active call ingestion. A shared 128-connection budget and a global token-bucket call quota bound inbound work. HTTP timeouts, request/response size limits, a 4,096-event queue and bounded event deduplication avoid unbounded buffering in those paths. Process-index memory still scales with visible process count.

A process key combines boot ID, collector-visible PID and start ticks. SDK identity additionally uses the innermost PID and PID namespace so host-observed container processes can match container-generated telemetry. Procfs is reread to reject PID reuse during collection. A temporarily unreadable process is not reported dead; CPU baselines reset after missing samples.

The store is a rolling local event sink, not a database or export WAL. IDs are unique per collector run/sequence. Trace/span IDs support application call relationships but no graph index/query API is built yet. Calls carry a stable trace/span-derived call_key for downstream duplicate reconciliation. Agent-call responses wait for grouped local fsync; host/container sampling remains best effort. Call identity is untrusted input even after a successful index match.

Docker API access is version-negotiated in the tested range 1.41..1.45, uses one-shot stats and GET requests only. Stream reconnection replays from a seconds cursor with a fixed 4,096-entry deduplication ring. Replay gaps are reported, not concealed. Metadata is selected into typed structs rather than forwarding arbitrary Docker fields.

## Source references

- Linux procfs fields and permissions: https://docs.kernel.org/filesystems/proc.html
- Docker API and negotiation: https://docs.docker.com/reference/api/engine/
- Docker event types and limited replay: https://docs.docker.com/reference/cli/docker/system/events/
- Docker daemon trust boundary: https://docs.docker.com/engine/security/
- Go release/security maintenance: https://go.dev/doc/devel/release

The current ingestion protocol is project-specific JSON; operation names and trace IDs do not make it an OpenTelemetry/OTLP implementation. Future adapters should track the then-current upstream GenAI conventions rather than claiming conformance from similar field names.
