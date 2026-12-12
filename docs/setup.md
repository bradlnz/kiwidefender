# Install KiwiDefender on your own infrastructure

KiwiDefender is a security engine for self-hosted infrastructure. Run one central
portal with CouchDB, then install a collector/scanner appliance on each Linux host
or VM you want to observe. A browser on Linux, macOS or Windows can operate the
portal through local access or an SSH tunnel.

The repository is still private while functionality is validated. Use your
authorized checkout or a verified private CI archive; there is no public installer
URL or public registry package. Do not substitute an unverified download.

## Choose the installation

| Component | Where it runs | Prerequisites |
| --- | --- | --- |
| Central portal | Linux AMD64/ARM64 | Portal binary, private state/key, reachable CouchDB |
| CouchDB | Your Linux server or Docker Engine | Persistent storage and private credentials; Compose for the development helper |
| Appliance | Each Linux systemd host/VM | Collector + scanner, Bash, coreutils, OpenSSL, systemd, unique token, trusted HTTPS index |
| Operator console | Linux, Mac or Windows | Browser and SSH access to the central Linux server |
| Mac development | Linux VM | Linux guest matching the Mac's architecture; see below |
| Windows development | Ubuntu under WSL2 or a Linux VM | systemd inside Linux; see below |

Native macOS/Windows host monitoring is not implemented. A Linux guest collects
its own processes/packages; it cannot inventory macOS applications, Windows Update,
the hypervisor host or other guests. Docker Desktop is not a native host appliance.
Native ARM64 and Mac/Windows installation walkthroughs still require target-machine
validation before release; the Docker test is Linux plumbing validation.

## Linux prerequisites

Use a maintained Linux distribution with a running systemd instance. Verify:

```sh
uname -m
ps -p 1 -o comm=
command -v bash openssl python3 make git
```

`x86_64` corresponds to AMD64; `aarch64` corresponds to ARM64. Do not run a binary
built for the other architecture. Install the Go version in [`.go-version`](../.go-version)
using [Go's installation instructions](https://go.dev/doc/install), or obtain a
verified private build for the target architecture. From your checkout:

```sh
make build portal
./bin/kiwidefender --version
./bin/kiwidefender-scan --version
./bin/kiwidefender-portal --version
```

Build/setup prerequisites are Git, Make, Python 3, OpenSSL and a trusted CA bundle.
The appliance installer needs Bash, coreutils, OpenSSL and a running systemd user
manager. With verified binaries it needs neither Go nor Python, and it does not
install system packages or request root access. Native package-query tools must
already be readable/executable by the installing user.
For the central development database, install [Docker Engine and the Compose plugin](https://docs.docker.com/engine/install/)
and verify `docker version` and `docker compose version` as your operator account.
Appliances need Docker access only when container monitoring is deliberately enabled.

## Central portal and CouchDB

Run these from your central Linux checkout as the account that will run the portal:

```sh
python3 scripts/setup_couchdb.py
umask 077
mkdir -p portal-secrets data
chmod 700 portal-secrets data
# Preserve an existing key. Losing it loses access to encrypted provider credentials.
test -e portal-secrets/master.key || openssl rand -hex 32 > portal-secrets/master.key

./bin/kiwidefender-portal \
  --local-ai=false \
  --events-dir=./data --state-dir=./portal-data \
  --master-key-file=./portal-secrets/master.key \
  --couchdb-url=http://127.0.0.1:5984/kiwidefender \
  --couchdb-credentials-file=./portal-secrets/couchdb.json
```

`setup_couchdb.py` provisions private credentials, starts the Compose database on
loopback port 5984 and creates the database. It preserves existing credentials and
uses a persistent Docker volume. It does not configure the portal or appliances.
This is a single-host development setup, not a highly available database cluster.

Open `http://127.0.0.1:4320` and create your first administrator: username, password
(at least 12 bytes) and confirmation. There is no default password or login token.
Use **Users** to create Admin, Operator and Viewer accounts. Default `users` mode
requires account login. Add `--auth-mode=local` only for development: after setup,
loopback access receives administrator permissions without a login credential.

For an existing file-backed workspace, back it up with its encryption key and use
`--couchdb-migrate` once when importing into an empty database. Remove that flag after
success. See [migration and account permissions](auth-and-couchdb.md). Keep provider
access disabled until explicitly configured; it is unnecessary for inventory.

### Open a remote portal from any platform

In Terminal on Linux/macOS or PowerShell with OpenSSH on Windows:

```sh
ssh -N -L 127.0.0.1:4320:127.0.0.1:4320 operator@central-linux-host
```

Replace the host/account, keep the SSH session running and open
`http://127.0.0.1:4320` locally. Use the same port at both ends because the portal
validates the browser Host and Origin. This tunnel is operator access; remote
appliances use HTTPS port 4330.

### Authenticated LAN browser access

Create the first administrator using the loopback listener before enabling LAN
access. Retain the existing state, CouchDB and key flags, and configure a concrete
LAN address with `--listen=10.10.0.30:4320 --auth-mode=users
--tls-cert=/private/portal.crt --tls-key=/private/portal.key`.
Open `https://10.10.0.30:4320`; the certificate must cover that address and be
trusted by the browser. Non-loopback listeners require both TLS and users mode.

If a firewall forwards a different address to this listener, also set the exact
browser origin, for example `--public-origin=https://192.168.1.2:4320`, and include
that address in the certificate. Origins require a literal IP and explicit port.
Restrict the port forward to the intended LAN. Host, Origin, CSRF and account
checks remain enforced; first-user setup and token-free local mode remain local.

## Connect a Linux appliance

### 1. Prepare the central ingestion listener

Choose a hostname reachable by the nodes, such as `index.example` in the examples.
Provision a trusted TLS certificate with that hostname in its SAN. Put its chain
and private key in `portal-secrets/index.crt` and `portal-secrets/index.key`; keep the
key private and readable by the portal account. Keep the CA private key elsewhere.
Allow inbound TCP 4330 only from appliance networks. Do not forward browser port
4320 or CouchDB port 5984 to the network.

As the portal account, provision one unique credential per node:

```sh
python3 scripts/provision_appliance.py \
  --id=edge-01 \
  --tokens-file=./portal-secrets/appliances.json \
  --output-token=./portal-secrets/edge-01.token
```

Stop the foreground portal with Ctrl+C and restart its command above with these
additional flags (retain the CouchDB, state, events and master-key flags):

```text
--ingest-listen=0.0.0.0:4330
--appliance-tokens-file=./portal-secrets/appliances.json
--ingest-tls-cert=./portal-secrets/index.crt
--ingest-tls-key=./portal-secrets/index.key
```

For a persistent central service, follow [the systemd deployment contract](fleet.md#deploy-the-central-service)
and include your CouchDB flags in the final `ExecStart` override. The supplied
index template is a starting point, not a complete CouchDB deployment. Keep its
state and credential ownership aligned with the service account. Preserve an
existing service override rather than blindly replacing its settings.

Transfer only `edge-01.token` and, for a private CA, the public `index-ca.crt` to
that node using SCP or another authenticated administrative channel. Never transfer
the portal master key, database password, CA private key or complete token map.

### 2. Install both appliance services

On the target Linux host, place the token and CA certificate beside your checkout
or extracted private build. The token must be a private regular file:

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

After reviewing the preview, repeat without `--dry-run`. Omit `--ca-file` when the
certificate chains to the system trust store. Run as the intended non-root user;
root is rejected. The script installs binaries in `~/.local/bin`, configuration in
`~/.config/kiwidefender{,-appliance}`, state in `~/.local/share/kiwidefender{,-appliance}`,
and units in `~/.config/systemd/user`. It creates a separate private collector token
if missing and starts both services with `systemctl --user`. It does not create
accounts, change groups, install patches or request elevated permissions.

An available user manager is required. Services start with that manager and may
stop after logout unless the host already permits it to remain running. The
installer does not change that policy. Existing system installations are left
untouched; coordinate their retirement before enabling a second collector.
Visibility is limited to the user's accessible processes, journals and package
databases; review coverage warnings rather than granting additional privileges.

It preserves existing state and credentials on upgrades. A different appliance
token requires the [rotation procedure](fleet.md#rotation-retry-and-retention).
For non-systemd hosts, use the [foreground command and supervisor requirements](fleet.md#manual-installation).

### 3. Enable Docker monitoring when needed

The appliance installer starts with Docker monitoring disabled. On a host whose
Docker socket is `/var/run/docker.sock`, review the [Docker privilege boundary](../SECURITY.md#trust-and-privileges)
first: socket access can control the host even with a read-only filesystem mount.
An independently enforced read-only API proxy is the stronger isolation option.

Use only a socket your user can already access, preferably a rootless Docker
socket or restricted API proxy. The installer does not change group memberships.
For example, configure the collector with `systemctl --user edit kiwidefender`:

```ini
[Service]
ExecStart=
ExecStart="%h/.local/bin/kiwidefender" "--data-dir=%h/.local/share/kiwidefender" "--token-file=%h/.config/kiwidefender/token" "--ingest-socket=%t/kiwidefender/ingest.sock" "--docker-socket=%t/docker.sock"
```

Set `KIWIDEFENDER_DOCKER_SOCKET` in the existing private
`~/.config/kiwidefender-appliance/environment` to the actual absolute socket path
(for example `/run/user/1000/docker.sock`), preserving the URL and tags. Then:

```sh
systemctl --user daemon-reload
systemctl --user restart kiwidefender kiwidefender-appliance
```

The portal does not need the Docker socket or Docker-group membership. Running the
appliance installer again resets its environment file to Docker-disabled defaults;
review this setting after upgrades.

### 4. Verify two independent nodes

```sh
systemctl --user is-active kiwidefender kiwidefender-appliance
journalctl --user -u kiwidefender -u kiwidefender-appliance -n 50 --no-pager
```

In **Fleet index**, confirm `edge-01` is connected. Filter by that appliance and
check `package`, `process.sample` and, when enabled, `docker.sample`. **OS patches**
shows available repository updates where supported, advisory fixes and version
changes between scans. These are different evidence types; no automatic patching
occurs. Host scans run hourly by default; forwarding runs between scans.

Provision `edge-02` with its own token and install it on the second host. Reload
the central token map with `sudo systemctl reload kiwidefender-portal` for the
systemd service, or restart the foreground portal. Verify distinct inventory,
tags and fresh heartbeats for both nodes. Stopping one node must not remove the
other node's inventory. More than five minutes without a heartbeat marks a node stale.

**Agent calls** requires an actual instrumented operation. Follow
[agent telemetry setup](agent-telemetry.md); restart an application after changing
its exporter configuration. A visible process is not proof of call instrumentation.

## macOS

For an existing Linux deployment, use the SSH tunnel above and your Mac browser.
No Mac agent installation is needed for operator access.

For local development, create a Linux VM. UTM's [Ubuntu installation guide](https://docs.getutm.app/guides/ubuntu/)
documents its Linux VM workflow. Choose ARM64 Linux on Apple silicon and AMD64 on
Intel. Allocate storage and memory for the guest and your workload, install a
maintained Linux distribution, create a Linux user and boot the guest.

Inside the Linux guest, follow **Linux prerequisites**, **Central portal and
CouchDB** if hosting locally, and **Connect a Linux appliance**. Keep credentials
and event directories on the guest's Linux filesystem. Enable guest SSH and use a
reachable guest address (or an explicit SSH port forward) to open the portal from
macOS. Bridged/shared-network details depend on the VM configuration.

For multiple-node testing, use separate Linux guests or the Docker validation
below inside Linux. Do not clone an enrolled appliance's token, collector state or
spool into a new identity. This setup monitors guest workloads, not the Mac host.

## Windows

For an existing deployment, use Windows OpenSSH and the SSH tunnel above. The
browser console runs on the Linux central host.

For local development, install Ubuntu under WSL2 from an elevated PowerShell:

```powershell
wsl --install -d Ubuntu
```

Restart Windows if prompted, launch Ubuntu, and create its Linux user. Confirm the
distribution uses WSL2 with `wsl --list --verbose`. See Microsoft's
[WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install).

Inside Ubuntu, check `ps -p 1 -o comm=` reports `systemd`. If needed, merge this
section into `/etc/wsl.conf` without discarding existing configuration:

```ini
[boot]
systemd=true
```

Close Linux work, run `wsl --shutdown` from PowerShell and reopen Ubuntu. This stops
all running WSL distributions, so finish any work first. See Microsoft's
[systemd instructions](https://learn.microsoft.com/en-us/windows/wsl/systemd).

Keep the checkout, private credentials and state under the Linux home directory,
not `/mnt/c`, so Linux ownership and mode checks work. Follow the Linux sections
inside Ubuntu. If the central database also runs there, ensure Docker Engine and
Compose are reachable from that Linux account. Open the portal from within Linux
or use the documented SSH tunnel to a reachable Linux guest/server.

WSL is a development environment; shutdown/sleep stops telemetry. Use an always-on
Linux host/VM for sustained monitoring. This does not collect native Windows
processes, Windows Update status or arbitrary Docker Desktop VM workloads.

## Isolated Docker validation

On Linux with the build prerequisites and Docker access:

```sh
make docker-fleet-test
make docker-test
```

The first command builds a disposable scratch image containing the real binaries,
starts its own CouchDB, portal and two collector containers, and runs scanners on
both nodes. The database and portal share an isolated network namespace so their
browser/database connections remain loopback-only; each node has a separate PID
and network namespace and its own credential. No host ports or Docker sockets are
mounted. Test requests execute inside the portal container.

The lab checks first-user setup, viewer authorization, verified TLS and rejection
of untrusted certificates, concurrent node inventory, real instrumented collector
health calls, outage retry, separate OS package-change histories and persisted
accounts/data after service restarts. Its package databases are offline fixtures;
this does not validate real repository update/advisory coverage. It removes only
its uniquely named test resources on exit. The second command separately validates
real Docker lifecycle/resource collection and process/call correlation using a
host collector and a disposable workload container; it requires host Docker access.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Telemetry unavailable or stale | Collector/scanner journals; actual `--events-dir`; its 0700 directory/0600 files must be readable by the service account. User-service collector data is `~/.local/share/kiwidefender`, not an old checkout's `./data`. A fleet-only portal uses forwarded records. |
| Node missing | Central ingestion enabled, TCP 4330 reachable, matching certificate SAN and CA trust, unique correct appliance token, successful queue delivery. Never disable TLS verification. |
| Packages exist but no OS updates | Update availability is currently native `checkupdates` on pacman and cached `apt list --upgradable` on dpkg. Unsupported managers/alternate roots report unavailable; check scan warnings and repository-cache age. |
| Containers missing | Docker socket path/group, explicit collector socket option and scanner environment setting; verify readable package databases inside the workloads. |
| Agent calls missing | Instrument/export from the application, collector token/endpoint, exporter format, application restart, and successful durable acknowledgement. |
| Database unavailable | `docker compose -p kiwidefender-dev -f deploy/compose.dev.yaml ps`; matching private credentials, free disk/memory, correct loopback URL. Never reset the persistent volume to bypass an error. |
| Browser rejected | Use literal `127.0.0.1:4320`, matching SSH tunnel port, valid session and same-origin requests. |

Do not make event directories world-readable to silence a warning. Queues and recent
views have capacity and retention limits; they are not a complete historical audit
log. See [fleet limits](fleet.md) and [security boundaries](../SECURITY.md).

## Repository and MCP integrations

Link readable local checkouts with the scanner’s repeatable `--repo-dir` flag; see [code scanning](code-scanning.md). For external AI clients, configure the optional [OAuth MCP endpoint](mcp.md). These integrations do not change first-launch user setup or local development login.
