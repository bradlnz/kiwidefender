# Security boundaries

Operate KiwiDefender only on hosts and workloads you are authorised to monitor. Collection is visible and read-oriented; it does not hide itself or execute remediation.

## Data minimisation

The daemon does not read `/proc/PID/cmdline`, `/proc/PID/environ`, process memory, arbitrary file contents or packet payloads. Docker inventory responses can contain additional fields, but command strings, labels and arbitrary event attributes are not persisted. Exec action suffixes are removed and unknown action text becomes `unknown`.

The call API rejects unknown fields. Prompts, responses, tool arguments/results, authentication headers and credentials have no fields in the event schema. Names, model identifiers, tool labels and error types remain caller-supplied metadata: do not put secrets in them. This is not a universal secret detector or a content-redaction engine.

## Trust and privileges

A bearer token identifies a trusted telemetry producer, not its kernel process. Process/container correlation uses self-reported boot ID, PID namespace, PID and start ticks against recent observations. It is not cryptographic attestation, and a token holder can forge another process identity. Do not use it as authorisation evidence. Separate hostile tenants instead of sharing a token/socket.

Collector and administrator TCP listeners are literal loopback addresses. The separate appliance index can bind remotely only with TLS and per-appliance authentication. Unix sockets require token authentication too. Metrics and detailed readiness are authenticated. The collector has no public HTTP mode, TLS listener or per-workload token mapping. File-backed collector tokens can be replaced and reloaded with SIGHUP. Ingestion bounds body size, batch size, active handlers, total connections and global call rate. These are not per-tenant quotas or complete denial-of-service protection.

Docker socket access can confer control of the host. A read-only bind mount does NOT turn its API into a read-only API. KiwiDefender's GET-only code is not a security boundary after compromise. For stronger isolation use an independently enforced Docker authorisation policy or a reviewed socket proxy restricted to `/version`, container listing/stats and `/events`; do not expose the unrestricted Docker daemon on TCP.

The deployment examples drop capabilities; this can reduce namespace/I/O metadata visibility across UIDs. Do not reflexively add privileged mode or broad ptrace capabilities. Define the visibility requirement and review privilege changes first.

## Local storage

Use a trusted, private, dedicated directory and local filesystem. Logs are plaintext metadata, size-rotated and not tamper-evident. The storage lock prevents concurrent writers using this implementation, not tampering by a privileged attacker. Only a successful 202 agent-call response confirms local synchronization; unacknowledged samples can be lost after a crash. A post-admission failure has an ambiguous outcome. Local fsync is not replication, transactional batches or permanent retention. Filesystem exhaustion stops the writer and causes readiness failure; do not describe this as a lossless audit log.

Report security concerns privately to the repository owner. Do not publish raw event logs or credentials in public issues.

## Build and release

Actions are pinned to verified upstream commit SHAs. Release packaging enforces the compiler pin and clean source tree. No container registry publication, host deployment or private signing credentials are configured. Checksums, dependency inventory and BUILDINFO are not signatures; verify the intended successful private Actions run and source commit. See docs/production.md for the canary, attestation and native ARM64 rollout gates.

## Optional local portal

The separate `kiwidefender-portal` process adds local browser access, a central native
scan index and encrypted AI-provider settings. Its admin credential is separate from
collector and appliance ingestion. Its optional appliance listener requires a unique
token per configured identity and TLS when non-loopback. Tokens authenticate an
appliance but do not attest its host or make submitted scan contents and tags truthful.
Only explicitly confirmed provider requests send the selected advisory's
limited package/version metadata off-host. Saving keys makes no provider request;
keys are encrypted at rest under an independently provisioned master key and are not
returned to the browser. Read [the portal security and deployment contract](docs/portal.md)
for origin/CSRF/session controls, account roles and their limitations, encryption-key custody,
provider data policies, scan evidence limitations and target-host validation gates.
Do not expose this local console as a public service.

Local AI detection is enabled by default and checks the portal user's Codex,
Claude and Gemini logins. Confirmed explanations may launch these fixed CLIs in
temporary directories with model tools disabled and a restricted environment.
CLI binaries and their authentication mechanisms become part of the trusted
runtime. OAuth credentials are not copied to portal state. Use `--local-ai=false`
to retain API-only operation. Local login detection does not verify subscription
tier or available quota; provider and CLI retention policies still apply.

## Dependency scanner

`kiwidefender-scan` runs on Linux appliances separately from the collector and portal.
It detects Linux package databases independently of distribution branding and uses
read-only native queries for binary databases, allowlisted files from optional Docker
containers, and optional Go module versions. Supported package names and versions go to the fixed
OSV API; Arch advisories are downloaded separately. Native reports and optional
collector metadata go to the configured central index. It does not send source
files, credentials or build contents. Redirects and environment HTTP proxies are
disabled. Treat an empty report as limited coverage, not proof that a host is safe.
See [fleet coverage, buffering and retention](docs/fleet.md): inventory does not imply
advisory coverage, delivery queues are bounded, and rotated-away source logs can be lost.
