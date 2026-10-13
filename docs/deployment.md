# Linux deployment

## Verify the release first

Use the AMD64 or ARM64 archive from a successful private Actions run. Verify the
run's source commit and the archive's SHA-256 digest before extracting it, then
run `sha256sum -c SHA256SUMS` inside the extracted archive. Checksums detect changes;
they are not signatures. Review `docs/production.md` for the remaining canary and
signing gates. No installation is performed automatically by CI.

## Native systemd service (Ubuntu/Debian example)

After extracting and verifying the archive, run these steps as an administrator.
The account/group must be dedicated to this service; adapt paths for your distro.
Do not regenerate the token during an ordinary binary upgrade.

```bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin kiwidefender
sudo install -m 0755 kiwidefender /usr/local/bin/kiwidefender
sudo install -d -m 0750 -o root -g kiwidefender /etc/kiwidefender
sudo sh -c 'umask 077; openssl rand -hex 32 > /etc/kiwidefender/token'
sudo chown kiwidefender:kiwidefender /etc/kiwidefender/token
sudo chmod 0600 /etc/kiwidefender/token
sudo install -m 0644 deploy/kiwidefender.service /etc/systemd/system/kiwidefender.service
sudo systemctl daemon-reload
sudo systemctl enable --now kiwidefender
```

The template runs without capabilities and creates private state/runtime
directories. Its safe default disables Docker. The daemon's direct CLI default
still enables `/var/run/docker.sock`; these are deliberately different defaults.

To enable Docker, explicitly review its root-equivalent trust boundary, confirm
the host has the expected `docker` group, and use `systemctl edit kiwidefender`:

```ini
[Service]
SupplementaryGroups=docker
ExecStart=
ExecStart=/usr/local/bin/kiwidefender --data-dir=/var/lib/kiwidefender --token-file=/etc/kiwidefender/token --ingest-socket=/run/kiwidefender/ingest.sock --docker-socket=/var/run/docker.sock
```

Restart the service after changing its groups/arguments. A rootless daemon needs
its own socket path and permission review. Do not add `privileged` or ptrace
capabilities merely to suppress procfs read errors. Docker GET-only code is not an
isolation boundary after compromise; use an independently enforced authorization
policy/socket proxy for stronger separation.

For readiness, use an authorized local client against `/readyz` or the Unix
socket. Inspect the journal, proc read-error counters, sample freshness and call
correlation. A daemon that is running is not necessarily ready. Credential reload
is supported through `systemctl reload kiwidefender` after atomic token replacement.

## Host security and patch reporting

Use `scripts/install_appliance.sh` with a provisioned appliance token, ingestion
URL, CA, environment and region to install the collector and hourly host scanner.
Install `deploy/kiwidefender-watch.service` and the `kiwidefender-watch` binary,
then enable the watcher to collect journal authentication indicators. The service
uses the unprivileged KiwiDefender account with journal group access.

The scanner reads existing APT metadata; retain the host's scheduled package-list
refresh (such as `apt-daily` or Proxmox's `pve-daily-update`). It reports available
updates and vulnerability matches separately and does not install packages or
reboot. A host with no available updates can still have unresolved advisories.

Check all three services with `systemctl is-active kiwidefender
kiwidefender-appliance kiwidefender-watch`, then verify a recent scan in Fleet.
Running services alone do not establish successful delivery. Failed uploads stay
in `/var/lib/kiwidefender-appliance` and `/var/lib/kiwidefender-watch`; preserve
these queues when upgrading. Watcher health is in `health.status` in its queue.
The scanner prioritizes fresh scans and heartbeats over archived process batches,
and uploads bounded batches so collection continues while a backlog drains.
Telemetry cannot consume the final 16 MiB or 32 queue entries reserved for scans
and heartbeats; the overall queue remains bounded at 256 MiB and 4,096 entries.

For a private ingestion endpoint reached through a Tailscale subnet router,
advertise only its required IP, approve that route in the Tailscale admin console,
and enable route acceptance on the sending host. Keep HTTPS certificate and CA
validation enabled. Verify receipt in Fleet after approving the route.

## Container deployment

The production Dockerfile packages already-built static binaries into `scratch`
and defaults to UID/GID 65532. It does not download a compiler/base image.
Build the binaries first with the pinned compiler:

```bash
make check
make release
docker build -t kiwidefender:local .
```

The Compose example intentionally enables Docker. Before starting it, provision
`data` and `runtime` with mode 0700, and `secrets/token` with mode 0600, owned by
the numeric UID/GID selected for the collector. Ensure `secrets` has trusted,
non-world-accessible host permissions. Set `DOCKER_GID` to the numeric group owner
of the actual Docker socket. Then:

```bash
export KIWIDEFENDER_UID=65532 KIWIDEFENDER_GID=65532
export DOCKER_GID="$(stat -c %g /var/run/docker.sock)"
docker compose -f deploy/compose.yaml up --build -d
```

The example refuses missing bind sources instead of creating root-owned
directories accidentally. It uses host PID/cgroup namespaces, read-only host
procfs, no network connectivity, a read-only root filesystem, no capabilities,
and no-new-privileges. Docker socket access remains powerful even with `:ro`.
Rootless Docker and user namespace remapping require separate validation.

Trusted instrumented applications can share `/run/kiwidefender/ingest.sock` with
explicit directory/socket group access and a separately provisioned bearer token.
Use a shared directory mount, not a bind mount of a single socket inode, so a
collector restart exposes the replacement socket. Cross-tenant trust isolation
and native macOS/Windows monitoring are outside this release's scope.
