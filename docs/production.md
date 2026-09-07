# Production release contract

Version 0.3.0-rc.1 is a production-hardening candidate for a **Linux, local-only,
metadata monitoring agent**. It is not an endpoint prevention system, a lossless
process audit, a remote telemetry platform, or a certified deployment.

The optional local web console is covered by [the portal contract](portal.md).
It is a single-admin preview, not an internet-facing or multi-tenant service.

## Release gates

CI runs race tests, vet, live Linux smoke tests, SIGKILL recovery/token-rotation
checks, bounded parser fuzzing, a real Docker Engine integration workload, portal API/browser checks, and a
pinned govulncheck source scan. Only after these jobs pass does it build AMD64 and
ARM64 archives, rebuild them to compare checksums, and smoke-test the non-root
scratch image. Artifacts stay within this private repository's Actions storage;
nothing is automatically published to a registry, deployed, or made public.

Release builds require exactly the toolchain in `.go-version` (Go 1.26.8) and a
clean, committed tree. CI also tests Go 1.27.1. The Go 1.23 source-language baseline
is not permission to ship an unsupported compiler's runtime. `make build` is for
development; `make release` enforces the production compiler pin. Update that pin
and the CI test matrix together after reviewing new security patches.

Archives contain static collector, portal and scanner binaries, version/commit/build metadata, SHA-256 checksums,
a scoped CycloneDX dependency inventory, deployment documentation and the Go
license. Archive order, ownership, timestamps and gzip metadata are deterministic.
The embedded timestamp is the source commit's timestamp, not the wall-clock build
time. BUILDINFO and checksums are **unsigned**, not independently verified
provenance. Obtain artifacts from the intended successful private Actions run,
verify its commit and checksums, and apply your organisation's signing/attestation
policy before broad distribution. No signing credentials were provisioned.

## Persistence and failure semantics

`202` from `/v1/agent-calls` means every call in that batch passed a successful
local-file synchronization. Directory entries are synchronized when creating or
rotating log files. This relies on the local filesystem/storage honouring fsync;
it is not remote replication or protection against disk failure or privileged
log deletion. Accepted records eventually expire under the configured rolling
retention policy.

`400`, `401`, `413`, `415`, `429`, and queue-admission `503` do not accept calls.
A post-admission `504`, lost HTTP response, or connection interruption has an
**unknown** persistence outcome. Batch admission is atomic; physical disk writes
are not transactional. Reconcile using the stable `call_key = trace_id:span_id`;
the server does not implement persistent deduplication or exactly-once ingestion.
The client does not silently retry. Process/Docker samples remain best effort:
the bounded queue drops them under overload and increments a counter.

The daemon refuses shared/writable-by-others state directories, symlinks, FIFOs,
hardlinked state/credential files, and concurrent writers. It repairs an unfinished
last JSONL line on restart. Socket-path locking allows stale socket recovery after
SIGKILL, without stealing live sockets. File-count retention is enforced at
startup even when reduced. An existing retained file larger than a newly reduced
byte limit causes a clear startup error rather than silent truncation. Review
archives before changing retention; lowering file count deletes older segments.

The free-space guard defaults to 64 MiB and is sampled at most once per second.
It is a best-effort reserve, not a storage quota. Disk failures stop the writer,
fail readiness, and exit the daemon so the service manager can alert/restart it.
Graceful shutdown drains admitted work; systemd allows 30 seconds before forcing
termination. A stalled filesystem can still exceed that deadline.

## Operating envelope and rollout

Defaults: 2-second process scans, 10-second Docker statistics, four Docker workers,
4,096 queued events, eight active ingestion handlers, 128 total inbound connections,
1,000 calls/second with a 2,000-call burst, and five 32-MiB rolling files. These are
configuration defaults, **not measured throughput or latency guarantees**. Process
index memory scales with visible process count. Process polling misses processes
that live entirely between scans. Docker replay is best effort. Application calls
must be instrumented; there is no traffic interception or OTLP listener.

Before fleet rollout, run the candidate on a representative canary host, confirm
required procfs/cgroup visibility, then measure CPU, RSS, scan time, disk rate,
retention duration, fsync latency and ingestion drops under peak load. Exercise a
Docker daemon restart, host restart, disk-full condition and rollback. A CI Engine
run is not a substitute for testing rootless/user-remapped Docker, SELinux/AppArmor,
other distributions, or a real ARM64 host. ARM64 is cross-built; native ARM64
execution is a separate rollout gate.

Keep the previous approved binary and service configuration. To roll back, stop
the service, restore the previous binary/configuration atomically, then start and
check readiness and dropped-event counters. The event envelope remains schema 1;
older consumers must ignore new additive fields such as `call_key`.

## Monitoring and credential rotation

Scrape the authenticated local `/metrics` endpoint through your approved local
metrics collector. `deploy/alerts.yaml` supplies example alert expressions.
Watch queue depth/capacity, dropped events, uncertain ingestion batches, proc read
errors, last successful process snapshot, snapshot duration and storage syncs.
`written` counts buffered writes; `synced` counts successful synchronization.
Readiness checks snapshot freshness rather than retaining a permanently healthy
status after a collector stops progressing. Correlation also expires stale indexes.

Generate a new random 32..256-character printable ASCII token, write it to a new
0600 file owned by the service account, then atomically replace the configured
token file and run `systemctl reload kiwidefender`. SIGHUP swaps a valid credential
without restarting collection; an invalid replacement retains the old credential.
Old tokens stop working immediately; coordinate producer changes or tolerate the
authentication transition. There is no overlap window, per-workload credential
mapping, or cryptographic attestation of the caller's process identity.

## Upstream references reviewed

- Go release/security maintenance: https://go.dev/doc/devel/release
- Go vulnerability tooling: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck
- GitHub immutable action pins: https://docs.github.com/en/actions/reference/security/secure-use
- Docker API compatibility: https://docs.docker.com/reference/api/engine/
