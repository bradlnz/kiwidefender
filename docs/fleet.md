# Linux appliances and central index

KiwiDefender inventories installed packages on Linux servers, matches supported
advisories using its own scanner, and forwards tagged inventory and runtime records
to the portal's separate authenticated index listener. There is no manual import or
Trivy dependency. OSV and Arch supply advisory intelligence; we do not maintain an
independent vulnerability database.

## Inventory coverage

Detection uses installed package databases, not an Omarchy-only distribution check.
Inventory and vulnerability matching are separate capabilities.

| Package manager | Inventory source                                                   | Advisory matching                                                                    |
| --------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| dpkg            | Installed status records, binary/source versions and architecture  | OSV for identified Debian/Ubuntu releases                                            |
| apk             | Installed database, binary name and source origin                  | OSV for identified Alpine releases                                                   |
| pacman          | Local package descriptions; includes Arch, Omarchy and derivatives | Arch advisory feed with native `vercmp`; partial coverage                            |
| RPM             | Native `rpm -qa` query; includes epoch, release and architecture   | OSV for identified Photon OS releases; other RPM distributions retain inventory only |
| XBPS            | Native `xbps-query -l`                                             | Inventory only                                                                       |
| Portage         | Installed category/package `PF` records                            | Inventory only                                                                       |
| Slackware       | Installed package logs, version/build and architecture             | Inventory only                                                                       |
| opkg            | Installed status records                                           | Inventory only                                                                       |
| pkgsrc          | Installed `+CONTENTS` records                                      | Inventory only                                                                       |
| Nix             | Native `nix-env` query of the default profile                      | Inventory only; not the NixOS closure or every user's profile                        |
| Guix            | Native query of root's profile                                     | Inventory only; not every user's profile                                             |
| Flatpak         | Native system installation query                                   | Inventory only; excludes per-user installations                                      |
| Snap            | Native installed application query                                 | Inventory only                                                                       |
| Go (optional)   | Versioned modules from `go list -m -json all`                      | OSV                                                                                  |

Native query tools must be installed and readable/executable by the appliance UID.
Alternate roots use host tools, never executables from the scanned filesystem.
Docker inventory reads allowlisted package database archives from each container's
filesystem; it does not execute containers. Nix/Guix profiles and Flatpak/Snap are
not collected through Docker archives. Docker access remains a privileged capability.

Unknown/custom/package-manager-free systems report missing coverage explicitly.
Unmanaged binaries, language environments other than the optional Go module, and
user profiles are not a complete software inventory. No fixed list of adapters can
guarantee coverage of every Linux installation. Inventory is capped at 10,000 packages
per artifact. Oversized or unreadable data fails or reports coverage warnings, not a
successful empty assessment.

`coverage=complete` means the selected inventory's configured queries completed;
it is not proof that all vulnerabilities are known. Missing ecosystems, query
failures, AUR/custom packages, derivative release differences, and the Arch feed's
unverified freshness limit vulnerability assessment. Arch reports remain partial.
Inventory is still delivered when advisory services fail.

## Deploy the central service

Build with `make build portal`, or use verified release binaries. Follow
[collector deployment](deployment.md) and [portal setup](portal.md) to create the
`kiwidefender` service user, private directories, distinct collector/admin credentials,
and a portal encryption master key. Never regenerate an existing master key.

On the central server:

1. Install `kiwidefender-portal` and `deploy/kiwidefender-portal.service`.
2. Provision a CA-signed TLS certificate whose SAN matches the index hostname.
   Place its certificate chain at `/etc/kiwidefender-portal/index.crt` and private key
   at `/etc/kiwidefender-portal/index.key`. Files must be readable by the service UID;
   keep credential files mode 0600 and their immediate directory mode 0700, owned
   by that UID. Distribute only the CA certificate to appliances, never its key.
3. Provision one unique appliance token per server, as that service UID:

   ```sh
   python3 scripts/provision_appliance.py \
     --id edge-01 \
     --tokens-file=/etc/kiwidefender-portal/appliances.json \
     --output-token=/etc/kiwidefender-portal/edge-01.token
   ```

   The command prints the destination, not the token. Existing credentials require
   explicit `--rotate`. Transfer only `edge-01.token` to that server over an
   authenticated administrative channel. Never share the token map with appliances.

4. Install `deploy/kiwidefender-index.conf` as
   `/etc/systemd/system/kiwidefender-portal.service.d/index.conf`.
   Review its paths and bind address; restrict TCP 4330 to appliance networks in
   the host/network firewall. Run `systemctl daemon-reload`, then enable/start the
   portal service. Check its journal for successful startup.

The browser remains at `127.0.0.1:4320`, available remotely through an SSH tunnel
using that same local port. Do not publish the administrator console. Remote ingest
requires TLS 1.2 or newer. The listener has 16 active-handler slots, a global
600 requests/minute limit, and an 8 MiB request limit; these are not tenant quotas.

## Deploy each appliance

On a Linux systemd host with Bash, coreutils and OpenSSL, use the installer from a verified release
archive for the target architecture, or run `make build` in a source checkout first.
Provision and securely transfer the appliance token using the central-server steps
above. The central HTTPS ingestion listener must be reachable from this host;
the administrator token and browser port are not used by appliances.

```sh
sudo bash scripts/install_appliance.sh \
  --index-url=https://index.example:4330 \
  --token-file=./edge-01.token \
  --environment=production \
  --region=brisbane \
  --ca-file=./index-ca.crt
```

Omit `--ca-file` for system certificate trust. Add `--dry-run` to validate the
inputs and preview installation without changing files, accounts or services.
The input token must be a private regular file (mode 0600).

The installer creates the service account, installs both binaries and existing
systemd templates, generates a separate collector token only if missing, writes
the appliance configuration and starts both services. Repeat the same command for
an upgrade: it preserves the collector token and existing state, and refuses a
different appliance token (use the rotation procedure below). It rewrites the
appliance environment from the supplied options with Docker disabled; systemd
drop-ins are preserved. It does not download binaries or configure the central
server, certificates or firewall.

Check `sudo journalctl -u kiwidefender -u kiwidefender-appliance -n 50 --no-pager`
and **Fleet index** for heartbeat, inventory, delivery and coverage errors. Service
startup alone does not confirm successful delivery.

### Manual installation

Install the collector using its existing service template. It writes private
`/var/lib/kiwidefender/events.jsonl` metadata. Then:

1. Install `kiwidefender-scan` at `/usr/local/bin/kiwidefender-scan`.
2. Create `/etc/kiwidefender-appliance` mode 0700, owned by `kiwidefender`.
   Install that appliance's token as `token`, mode 0600, with the same owner.
3. Copy `deploy/appliance.environment.example` to that directory as `environment`.
   Set the real HTTPS hostname and nonempty environment/region tags. Set
   `KIWIDEFENDER_INDEX_CA` to a locally installed CA certificate, or leave it empty
   for system trust. Docker is disabled unless explicitly configured and authorised.
4. Install `deploy/kiwidefender-appliance.service`, run `systemctl daemon-reload`,
   and enable/start the service. Confirm its journal has no delivery or coverage
   errors. Check **Fleet index** for its identity, heartbeat, package records and tags.

The template shares the collector UID to read its logs; this is not strong UID
isolation. Its sandbox hides home directories. Review package database permissions,
native tools, resource limits and service hardening on each target distribution.
Do not grant root or Docker-group access merely to silence a warning. Non-systemd
hosts can run the same binaries under their existing supervisor with equivalent
private credentials, writable spool and read-only collector access.

A foreground appliance command is:

```sh
kiwidefender-scan \
  --index-url=https://index.example:4330 \
  --token-file=/etc/kiwidefender-appliance/token \
  --ca-file=/etc/kiwidefender-appliance/index-ca.crt \
  --events-dir=/var/lib/kiwidefender \
  --spool-dir=/var/lib/kiwidefender-appliance \
  --tag environment=production --tag region=brisbane
```

Host scans run hourly by default; `--once` performs one cycle and delivery attempt.
Telemetry forwarding and retries run while scans are in progress. No HTTP proxy or
redirect is followed, and there is no insecure TLS bypass.

## Rotation, retry and retention

Run the provisioning command with `--rotate`, atomically deploy its new token to
the matching appliance, and send SIGHUP to the central portal (`systemctl reload
kiwidefender-portal`). Each retry reloads the appliance token. A mismatch during
rollout temporarily queues data; the server does not keep overlapping old/new keys.
Verify a new heartbeat and rejection of the old key. A failed server reload keeps
the last valid map. Remove a compromised identity from the map and reload to revoke
it. Back up credentials privately; do not print tokens into shell history or logs.

Native `/v1/scans`, `/v1/events` and `/v1/heartbeat` requests use the same
appliance-scoped bearer authentication. Telemetry is a strict allowlisted schema:
process observations/disappearances, container samples/events, collector startup,
and instrumented agent calls. Prompt, command-line and arbitrary payload fields
are rejected. Tags and allowed metadata are still untrusted and may be sensitive.

The appliance persists requests before delivery and deletes them only after a
successful acknowledgement. Retries back off from one second to one minute. Its
private single-writer spool holds at most 4,096 reports / approximately 256 MiB;
full queues stop enqueueing without deleting unacknowledged reports. Invalid
queued data blocks that queue and needs operator investigation, not silent removal.
The collector cursor is persisted after enqueueing; replay is deduplicated centrally.
Logs rotated away before forwarding cannot be recovered, so size collector retention
for outages and monitor both collector and appliance journals. This is not a lossless
or replicated audit system.

Central storage supports CouchDB documents with an in-memory inverted index
rebuilt after restart or changes; the legacy file mode uses an atomic JSON snapshot.
See [CouchDB setup](auth-and-couchdb.md). Bounds: 256 latest appliance/artifact scans,
100,000 package entries, 25,000 findings, 50,000 historical/runtime records,
1,024 appliance identities, and 64 MiB total snapshot. Runtime/history records
expire after seven days or at the record-count bound. Latest scans and unseen
identities expire after seven days; minute-level pruning means expiry is not exact.
Replaced/removed scan summaries are retained, not full historical package inventories.
A five-minute heartbeat gap marks an appliance stale. A completed scan-cycle manifest
removes artifacts no longer seen on that appliance; failed cycles do not remove them.
Delayed older scans are acknowledged as superseded so they do not block replay.

This bounded single-process store serializes writes and rebuilds the search index
lazily. CouchDB writes changed documents; legacy file mode rewrites its snapshot. It is a small-fleet implementation, not a measured
high-throughput service. Move to transactional indexed storage when measured data
volume or ingestion/search latency exceeds these bounds. There is no tenant RBAC:
all permitted readers see the whole configured fleet.

## Search and verification

**OS patches** shows each Linux host's scan age and coverage, available repository
updates, installed package versions affected by known advisories, and fixed versions. A reported
fixed version is advisory evidence, not proof that a repository offers that update.
Findings with no published fix remain counted. Manual triage does not clear a
scanner-reported patch; a later scan must verify the installed software.

Successive host inventories also record `os.package.changed` history for OS package
managers. This includes upgrades and downgrades, with the observation time and the
previous scan time rather than an invented installation timestamp. Version-bearing
database paths are ignored when matching the same package; ambiguous multi-version
packages are skipped. These history records use the existing seven-day retention
and record-count limit and are searchable in **Fleet index**. First scans establish
a baseline. Container and language-module scans are separate from OS patch history.
On Arch hosts, `checkupdates` (from pacman-contrib, with fakeroot installed)
refreshes a temporary repository database and reports available updates. On
Debian/Ubuntu hosts, `apt list --upgradable` reads existing APT lists; their freshness
depends on the host's update schedule. These checks include non-security updates
and never install packages. Unsupported managers, alternate filesystem roots,
missing tools and failed checks explicitly report unavailable update coverage.

**Fleet index** searches inventory, scans, findings and forwarded runtime records.
**Local processes / containers** use recent local observations, with forwarded
telemetry as a fallback. **Agent calls** merges local observations with stored
fleet calls, including after portal restart. Within the 50,000-record ceiling,
1,000 slots each are reserved for recent calls and OS version changes so frequent
process samples do not immediately evict them. Seven-day expiry still applies.
Appliances forward up to 4,096 records per file per pass within a bounded byte
budget; CouchDB writes use up to 1,024 documents per request. The spool advances
its cursor only after persisting a batch and removes it only after acknowledgment.
See [agent telemetry setup](agent-telemetry.md) to connect Codex.
The session-authenticated `GET /api/search` API accepts `q`, `kind`, `appliance`,
repeated `tag=key=value`, `severity`, `status`, RFC3339 `from`/`to`, `offset`, and
`limit` (1–100). Text terms are case-insensitive whole tokens, ANDed; tags and field
filters are exact and case-sensitive. Responses contain totals, matching facets and
stable ordered pages for the current snapshot, not a snapshot cursor across updates.

```sh
make check
make portal-browser  # requires Playwright and a supported Chromium installation
```

`make fleet-test` runs two real appliance processes against an isolated local HTTPS
server with synthetic package roots. It verifies CA trust rejection, durable retry,
identity separation, exact-tag queries, token provisioning/rotation and restart
persistence. This does not validate deployment on two physical servers. Record real
target-host checks before describing a remote fleet as deployed.

Package format references: [RPM tags](https://rpm.org/docs/latest/manual/tags),
[XBPS query](https://man.voidlinux.org/xbps-query.1),
[Nix inventory](https://releases.nixos.org/nix/nix-2.27.0/manual/command-ref/nix-env/query.html),
[Arch advisory feed](https://man.archlinux.org/man/arch-audit.1.en),
[Arch version comparison](https://man.archlinux.org/man/vercmp.8.en), and
[OSV schema/ecosystems](https://ossf.github.io/osv-schema/).

## Advanced SQL view

Choose **Fleet index → Advanced** to run read-only SQLite SQL in Monaco. The
`fleet` table contains the same retained documents as fleet search, including
scan summaries, packages, findings and runtime/history records. Standard-view
filters do not apply. Every query takes a fresh snapshot; it cannot modify the
index or access accounts, credentials, audit records or other database files.

Columns: `id`, `kind`, `appliance_id`, `tags`, `observed_at`, `received_at`, `data`.
All are text; timestamps are UTC ISO 8601, and `tags` and `data` contain JSON.
Use `json_extract` for nested fields, for example:

```sql
SELECT appliance_id, json_extract(data, '$.severity') AS severity, COUNT(*) AS count
FROM fleet
WHERE kind = 'finding'
GROUP BY appliance_id, severity
ORDER BY count DESC;
```

All signed-in roles may call `POST /api/query` with `{"sql":"SELECT ..."}` and
the usual session, same-origin and CSRF protections. Responses contain ordered
`columns`, `rows` and `truncated`; non-null values are returned as strings to
preserve 64-bit integer precision. Queries are limited to one statement, 16 KiB
of SQL, 10 seconds, 128 MiB of SQLite heap and one concurrent execution per
portal. Results stop at 500 rows or 4 MiB; use explicit ordering and
`LIMIT`/`OFFSET` or narrower predicates to inspect more. No queries run automatically.
