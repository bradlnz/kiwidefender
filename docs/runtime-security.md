# Runtime evidence, SDK APIs and scheduled updates

The collector fingerprints the mapped `/proc/PID/exe` executable, caches unchanged
binary identities, and exports SHA256 plus Go module/runtime/build revision when
embedded metadata is available. It reads at most 128 MiB per binary and caches 256
identities. Inaccessible or larger files retain explicit coverage status. It does
not collect environments, command lines, memory, source code or request bodies.
Interpreter identity is not the identity of its loaded scripts; embedded revisions
are publisher claims, not attestation. Processes between polls can be missed.

Use process details in the portal or MCP `running_code` for recent observations.
`running_code` scopes by appliance, limits results to 100, excludes observations
older than two minutes, and removes known disappeared processes. Source code scans
remain the existing explicit repository analysis path; a scanned checkout is not
automatically proven to be the code deployed in a running process.

The three [SDK API examples](../examples/sdk-apis) generate successful calls,
controlled errors and recovered panics with real SDK admission and telemetry.

## Intrusion indicators

`kiwidefender-watch --source=journal` reads bounded recent systemd journal windows
for SSH and sudo. Journal executable metadata must identify the expected system
program; client-supplied message text alone cannot impersonate an SSH source.
The service needs `systemd-journal` supplementary membership, not root execution.
It emits login successes/failures, invalid users and privilege activity. Five
failed-authentication records from one address within five minutes produce a
high-severity burst indicator; success following the burst is also flagged.
`--failure-threshold` changes this value. Invalid-user messages are retained but
not double-counted with the associated failed-password message.

`--source=traefik` reads ingress pod logs using a service account restricted to
pod/log reads in the ingress namespace. Enable JSON access logs with
[the Traefik configuration](../deploy/traefik-access-logs.yaml); it drops headers
and query parameters. Rules identify encoded path traversal, common sensitive
file/admin probes, denied authentication and server errors. Server errors alone
are informational and can be caused by ordinary application faults.

The source address is the ingress-observed peer: proxies or NAT can obscure the
original caller. No forwarded header is blindly promoted into trusted identity.
This is log-based detection, not packet inspection, eBPF, Kubernetes audit logging,
malware detection, payload scanning or a guarantee that an intrusion is detected.

Both watchers poll every ten seconds with overlapping 30-second windows. Input
and fleet limits are bounded; gaps/errors are logged and recorded in
`health.status` in the watcher spool. Monitoring during outages or bursts may be
incomplete. Already admitted indicators use the existing durable retry queue;
source logs that rotate out before admission cannot be recovered by that queue.
Burst counters restart with the watcher. Kubernetes projected appliance-token
rotation requires restarting its deployment to refresh the private copied token.

The portal's **Security events** page and MCP `search_fleet` with
`kind=security.indicator` show timestamped, appliance-scoped evidence. Raw log
messages, query values, headers and sudo command arguments are not exported.
Up to 1,000 sparse security indicators are reserved against eviction by frequent
process samples, within the existing seven-day / 50,000-record retention limits.

## Automatic package updates

Run as root on Debian:

```sh
scripts/configure-scheduled-updates.sh '*-*-* 03:00:00 Australia/Brisbane' security
```

This configures `kiwidefender-updates.timer` to refresh APT indexes and run native
`unattended-upgrade` daily, with up to five minutes of jitter. Missed windows are
not replayed immediately at boot. Automatic reboots and dependency removals are
disabled. Existing APT package holds still apply. Replace `security` with `all` to
also admit standard Debian release/update repositories, not arbitrary third-party
repositories. This does not upgrade Kubernetes, container images or locally
installed KiwiDefender binaries. Running the installer does not install pending
package upgrades immediately.

Inspect operations with:

```sh
systemctl list-timers kiwidefender-updates.timer
journalctl -u kiwidefender-updates.service
cat /var/run/reboot-required  # when the OS/package hooks create this marker
sudo unattended-upgrade --dry-run --debug
```

Disable scheduling with `sudo systemctl disable --now kiwidefender-updates.timer`.
Update eligibility/configuration lives in `/etc/apt/apt.conf.d/99kiwidefender-updates`.
The existing scanner reports available package updates and package changes after
its next scan; a successful timer run must not be inferred from the schedule alone.

The homelab Traefik deployment runs one ingress pod per node (DaemonSet), with
`externalTrafficPolicy: Local` to preserve source IPs. Verify a real client probe
on both ingress nodes after network or load-balancer changes. Do not substitute
untrusted forwarded headers when source preservation is unavailable.
