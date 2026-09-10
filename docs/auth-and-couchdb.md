# Local development, accounts and CouchDB

First launch asks you to create an administrator account. After setup, local
development opens directly without a login credential. Start CouchDB once:

```sh
python3 scripts/setup_couchdb.py
make portal
./bin/kiwidefender-portal --auth-mode=local \
  --events-dir=./data --state-dir=./portal-data \
  --master-key-file=./portal-secrets/master.key \
  --couchdb-url=http://127.0.0.1:5984/kiwidefender \
  --couchdb-credentials-file=./portal-secrets/couchdb.json \
  --couchdb-migrate
```

Provision the master key as described in [portal setup](portal.md) if it does not
exist. Preserve an existing key. The setup script creates private database
credentials, a persistent Docker volume and an authenticated database reachable
only on loopback. No database credential is entered in the portal browser.

`--couchdb-migrate` imports the existing file-backed workspace into an empty
database. It preserves the original files and never overwrites an initialized
database with an old file snapshot. Remove the flag after successful migration.
Startup refuses to ignore existing local state without this explicit flag.
CouchDB failure never falls back to stale local files.

For the installed system services, the collector events are at
`/var/lib/kiwidefender`; the portal runs as the same service account to read them.
Its master key and CouchDB credentials belong in `/etc/kiwidefender-portal`,
owned by that account, with private files and directories. A checkout's old
`./data` directory is not the system collector's data directory.

## User accounts and roles

Both local and users modes show a first-launch form when the database has no
accounts. Create a username and confirm a password to establish the first admin.
Setup is restricted to a same-origin loopback connection and closes atomically
after that first account is created. The **Users** page manages additional accounts.
Users mode is the CLI default and requires username/password login after setup;
`--auth-mode=local` retains token-free local development. Role checks run on every API request; hiding browser
controls is not the authorization boundary.

| Permission | Viewer | Operator | Admin |
| --- | --- | --- | --- |
| Read fleet, findings and runtime views | Yes | Yes | Yes |
| Triage findings and request AI explanations | No | Yes | Yes |
| Configure/test AI providers | No | No | Yes |
| Create users, reset passwords, change roles, disable accounts | No | No | Yes |
| Read administrative activity | No | No | Yes |

Account changes revoke that user's existing sessions. The last enabled admin
cannot be disabled or demoted. Administrators set/reset passwords; blank password
fields retain an existing password. User responses never contain password hashes.
Passwords use random 16-byte salts and PBKDF2-HMAC-SHA256 with 600,000 iterations,
using [Go's standard implementation](https://pkg.go.dev/crypto/pbkdf2) and the
[OWASP PBKDF2 work factor](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2).
The source baseline is Go 1.26; use the project's supported patched toolchain.

Local mode still uses HttpOnly/SameSite cookies, strict Host/origin checks and CSRF
protection. It accepts only loopback connections and treats local access as admin
access. The browser listener remains loopback in all modes; remote operators use
the documented SSH tunnel. This is role-based authorization, not MFA, SSO or
per-appliance tenant isolation. All permitted readers see the configured fleet.

The former shared administrator token remains available through explicit legacy
`--auth-mode=token`. Collector and
appliance ingestion credentials are independent of browser login mode and remain
required. Provider keys remain encrypted under the separate master key.

## Persistence and operation

CouchDB stores individual scan and runtime documents, workspace metadata, user
accounts and the encrypted provider vault. Unchanged runtime documents are not
rewritten on each update. The collector's rotating JSONL and appliance retry spool
remain local transport buffers. Back up CouchDB and the separate encryption key.

This implementation keeps the existing bounded in-memory search index and supports
one portal writer per database. CouchDB revisions reject stale writes. Bulk writes
are not multi-document transactions: any partial failure stops subsequent changes,
reports failure to the appliance and requires restart/reconciliation. Retention deletions are written before replacement
records. On startup, a bounded overflow left by an interrupted older writer is
trimmed using the normal retention policy and persisted after workspace validation;
reserved call/patch history is preserved. Oversized or invalid databases still fail
closed. Appliances
retain unacknowledged reports for retry. CouchDB compaction is required for sustained
write workloads; this change does not claim multi-writer or high-availability support.
See [CouchDB bulk API semantics](https://docs.couchdb.org/en/stable/api/database/bulk-api.html).

Test against an isolated temporary database in the local CouchDB instance:

```sh
KIWIDEFENDER_TEST_COUCHDB_URL=http://127.0.0.1:5984 \
KIWIDEFENDER_TEST_COUCHDB_CREDENTIALS="$PWD/portal-secrets/couchdb.json" \
  go test -race ./internal/portal -run TestCouchDBMigrationPersistenceAndConflict
CHROMIUM_PATH=/usr/bin/chromium python3 scripts/auth_browser.py bin/kiwidefender-portal
```

The browser check requires Playwright. Existing file-backed tests remain supported
by omitting CouchDB flags; file storage is a compatibility path, not an automatic
fallback from an unavailable database.
