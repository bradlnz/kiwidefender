# Deployment

## Native Linux (preferred first validation)

Build with a supported, patched Go toolchain (`make check`). Create a dedicated `kiwidefender` system account/group. Install the binary to `/usr/local/bin/kiwidefender`. Create `/etc/kiwidefender` as a private directory readable by that account and generate `/etc/kiwidefender/token` with at least 32 random characters (for example, `openssl rand -hex 32`). Set the token owner to `kiwidefender` and mode `0600`.

Review and install `deploy/kiwidefender.service` to `/etc/systemd/system/kiwidefender.service`; then run `systemctl daemon-reload` and `systemctl enable --now kiwidefender`. The template requires an existing `docker` group and gives the service that group's socket access. For hosts without Docker, remove `SupplementaryGroups=docker` and append `--docker-socket=` to `ExecStart`. For rootless Docker, configure the correct absolute socket path and its access permissions instead.

The service manager creates private state/runtime directories. Query local `/readyz` with a bearer token and inspect `/metrics` and the service journal. Missing Docker access is a degraded readiness state, not a reason to disable system security controls blindly. Systemd installation and permission behaviour must be verified on the destination distribution.

## Container example

From the repository root:

```bash
umask 077
mkdir -p data runtime secrets
chmod 700 data runtime secrets
openssl rand -hex 32 > secrets/token
docker compose -f deploy/compose.yaml up --build
```

This example targets Linux Docker Engine. It uses the host PID/cgroup namespaces and a read-only host procfs bind to observe host/container processes, no network namespace connectivity, a read-only root filesystem, dropped capabilities and no-new-privileges. It intentionally runs as container UID 0 so the supplied root-owned bind sources/socket are accessible; this is not a rootless-hardening claim. Rootless Docker and user-namespace remapping need separate permission testing.

The process metadata still depends on host procfs/LSM permissions. No `privileged: true` or ptrace capability is requested. The Docker socket is root-equivalent despite its `:ro` mount. Review SECURITY.md before deploying.

Instrumented applications can use the shared `runtime/ingest.sock` through a narrowly granted group and a separately provisioned token. Change host directory/socket ownership or the container's primary group deliberately to match authorised application UIDs/GIDs; the default root-only example does not grant arbitrary containers access.

The runtime image has no shell. Build-stage image/action tags are not immutable supply-chain pins; pin reviewed digests/commit SHAs in a release-hardening step. No published image or signed release is supplied here. Actual Docker Engine and systemd deployment were not run in the initial development environment.
