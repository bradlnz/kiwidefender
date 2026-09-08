# Local repository scanning

## Browse and scan from the portal

Start the portal with `--repositories-root=/srv/repositories`. Give its service
account read/traverse access to that directory, preferably a read-only bind mount.
The portal does not expose the rest of the filesystem. Administrators and operators
can open **Code scans → Explore local repositories**, navigate folders and select
**Scan repository** (or **Scan this directory**). Viewers can read scan results but
cannot browse the local filesystem or launch scans.

One background scan runs at a time, with a ten-minute deadline. Status appears in
the browser; completed reports are stored under appliance `portal-local` and artifact
`local-repository:<relative path>`. Directory listings are capped at 500 entries.
Symlink escapes and absolute/traversal paths are rejected. Browser scanning is
manual; use appliance scanning below for automatic scheduled scans.

## Scan from an appliance

Link a checkout on the node that can read it. The scanner reads the current working
tree, including uncommitted files; it does not clone, fetch, build, install packages,
execute hooks or modify the repository. Multiple repositories can share a scanner's
existing delivery connection and unique appliance identity.

```sh
./bin/kiwidefender-scan \
  --root='' \
  --repo-dir=/srv/repos/service-a \
  --repo-dir=/srv/repos/service-b \
  --index-url=https://index.example:4330 \
  --token-file=/private/edge-01.token \
  --spool-dir=/private/repository-spool \
  --ca-file=/private/index-ca.crt \
  --once
```

Use an existing provisioned appliance credential, trusted certificate and private
spool. For continuous scanning, omit `--once`; the default cycle is hourly. When
adding repositories to an existing service, append `--repo-dir` to its existing
command and preserve host/container, collector forwarding and delivery flags.
Give the service account read/traverse access to just the linked checkout. Avoid
mounting a whole home directory into a containerized scanner.

For a report without portal ingestion or an appliance credential:

```sh
umask 077
./bin/kiwidefender-scan --repository-report /srv/repos/service-a > repository-scan.json
```

The report includes repository paths, dependency metadata and finding locations.
The portal shows received reports in **Code scans**, packages in **Installed
packages**, and findings in the common findings index and MCP search tool. The
appliance ID plus repository path distinguishes identical checkouts on two nodes.

## Current coverage

| Input/check | What is assessed |
| --- | --- |
| `go.mod` | Required module versions, including versioned replacements, parsed with Go's official manifest parser |
| npm lockfile v2/v3 | Recorded package names and versions, including nested dependencies |
| `requirements.txt` | Exactly pinned `name==version` entries; ranges, includes, markers and unpinned requirements are skipped |
| `KDF-CODE-001` | PEM/OpenSSH private-key header; key contents are withheld |
| `KDF-CODE-002` | An explicit root/UID 0 Dockerfile USER instruction requiring review |
| `KDF-CODE-003` | A Dockerfile FROM reference without a digest requiring review |

CVEs/advisories are matched through OSV using package name, ecosystem and version.
Only that dependency metadata leaves the scanning node for advisory queries; source
contents are not uploaded. CVSS 2, 3.0, 3.1 and 4 base scores produce severity labels,
preferring the newest valid version then the highest score within that version.
Matching package-specific scores are considered. Database severity is the fallback;
unsupported or absent scores stay UNKNOWN. A CVSS score describes severity, not
proof that the affected code is reachable in this repository.

These are bounded static checks, not a full language-aware SAST, license audit,
secret verification, dependency resolution or Git history scan. Local Go
replacements, unsupported manifest formats, ignored directories and large files are
outside coverage. Docker build-stage references can require manual dismissal.
Private-key fixtures can be deliberate; finding a header does not prove exposure.

Repository reads use a confined root and skip symlinks and non-regular files.
Limits: 32 linked repositories, 20,000 files, 4 MiB per file, 64 MiB read per
repository, 10,000 packages and 1,000 static findings (5,000 combined findings per
report). Common dependency/build/state directories such as `.git`, `node_modules`,
`vendor`, `.venv`, `dist`, `bin`, `data` and `portal-secrets` are skipped. Reports
explicitly retain partial/unavailable coverage and warnings; a failed cycle does
not replace the last successful report with a false clean result.

See [OSV severity fields](https://ossf.github.io/osv-schema/#severity-field) and
[third-party notices](../THIRD_PARTY_NOTICES.md).

Unreadable files or directories produce bounded coverage warnings while readable
files are still scanned. The scanner does not change permissions. File, byte and
package capacity limits still fail the scan instead of presenting a partial
inventory as complete.
