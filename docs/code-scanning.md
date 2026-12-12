# Folder code analysis

## Scan from the terminal

```sh
go build -o bin/kiwidefender ./cmd/kiwidefender
./bin/kiwidefender scan .
./bin/kiwidefender scan ./app --code-only
./bin/kiwidefender scan ./app --json > report.json
./bin/kiwidefender help scan
```

The default scan combines source checks and dependency advisories, prints findings
with file locations and fixed versions where available, and exits after one scan.
Omit the folder to scan the current directory. `--code-only` skips dependency
inventory and network advisory queries. Install the analyzers below for your source
languages. No portal, CouchDB, account or ingestion token is needed.

`--json` writes one native `kiwidefender.scan/v1` report to stdout; progress and
errors go to stderr. Exit 0 means a report was produced, even with findings or
explicit partial/unavailable coverage; exit 1 means a scan error or missing required
source analyzer, and exit 2 means invalid command usage. A diagnostic report may
still be emitted before exit 1. Check coverage and findings as well as the exit
status in automation; exit 0 does not mean the folder is secure.

The existing `kiwidefender-scan` JSON worker and appliance interfaces below remain
available with their original behavior.

## Source files and issues

KiwiDefender analyzes the code in a selected folder, including nested and
uncommitted files. Git, a manifest and a successful build are not required.
The portal presents source files, physical line counts, language inventory,
analyzer coverage and security/reliability/maintainability issues with rule and
file/line location. Dependency inventory is separate from this source view.

This follows the source-issue model used by [SonarQube](https://docs.sonarsource.com/sonarqube-server/user-guide/rules/overview),
using local tools. It is not a SonarQube integration or a claim of equivalent
coverage: there are no quality gates, historical new-code baselines, duplication
metrics, imported test coverage or cross-file taint analysis yet.

## Worker contract for the job engine

```sh
umask 077
./bin/kiwidefender-scan --code-report /absolute/path/to/folder > code-analysis.json
```

Run one process per job. The engine supplies a folder readable by the worker,
captures stdout as one `kiwidefender.scan/v1` JSON document and checks the exit
status. The report has `source: "kiwidefender_code"`, `artifact_type: "repository"`,
the folder artifact, timestamp, `coverage`, `warnings`, `code.files`,
`code.analyzers` and `findings`. Each source finding contains `category`, advisory
rule, severity, diagnostic title and a relative `target` of `file:line`.
`code.files` contains `path`, `language` and physical `lines`; analyzer records
contain `name`, `status` and an optional `warning`.

Exit 0 means analysis completed, possibly with explicit partial coverage. A folder
with no supported source files reports `coverage: "unavailable"`. Missing required
analyzers produce a diagnostic JSON report and exit 1. Engine failure, cancellation,
invalid output and capacity errors exit nonzero and may produce no JSON. A job
runner must never interpret a nonzero exit or unavailable coverage as clean code.
Stderr contains operational errors. The worker handles SIGINT/SIGTERM, kills active
analyzer process groups, and has a ten-minute deadline (two minutes per analyzer).
It does not register, schedule, retry, persist or deliver jobs. Those actions belong
to the future job engine; no external queue integration is implemented here.

The Go entry point is `scanner.AnalyzeCode(ctx, confinedRoot, artifact, version)`.
The manual portal action invokes that same implementation with a deadline. A job
engine can submit successful reports through the existing authenticated scanner
report ingestion endpoint using its provisioned appliance identity.

## Portal folder selection

Start the portal with `--repositories-root=/srv/repositories`, giving its service
account read/traverse access to that directory, preferably a read-only bind mount.
Administrators and operators can open **Code scans**, browse folders and select
**Analyze folder** / **Analyze this folder**. Viewers can inspect results but cannot
browse the filesystem or launch scans. One manual scan runs at a time; results are
stored under appliance `portal-local`, artifact `local-repository:<relative path>`.
A failed scan preserves the previous report. Directory listings stop at 500 entries,
and symlink escapes and absolute/traversal browser paths are rejected.

## Install local analyzers

Provision these tools on the worker's PATH (also on the portal host for manual
scans). Only analyzers matching detected languages are required, plus Semgrep.
The standalone Go binary does not embed these external engines.

| Language | Analyzer | Checks |
| --- | --- | --- |
| Go | [Revive](https://github.com/mgechev/revive) | Static reliability and maintainability rules, no build |
| Python | [Ruff](https://docs.astral.sh/ruff/linter/) | Undefined names, bug risks, security and complexity rules |
| JavaScript / TypeScript | [ESLint](https://eslint.org/docs/latest/use/configure/configuration-files) + typescript-eslint | Recommended syntax/rule checks and complexity limits, no type-aware project build |
| Ruby | [RuboCop](https://docs.rubocop.org/rubocop/latest/usage/cli_reference.html) | Lint, security, style and complexity rules |
| All supported languages | [Semgrep CE](https://semgrep.dev/docs/cli-reference) | Eleven bundled security rules below |

Tested installations (use a writable installation prefix and configure service PATH):

```sh
python3.11 -m venv /opt/kiwidefender-code/python
/opt/kiwidefender-code/python/bin/pip install semgrep==1.176.1 ruff==0.16.6
GOBIN=/opt/kiwidefender-code/bin go install github.com/mgechev/revive@v1.16.0
npm install --prefix /opt/kiwidefender-code/node --ignore-scripts \
  eslint@10.10.0 @eslint/js@10.0.1 typescript-eslint@8.70.0 globals
gem install rubocop -v 1.90.0 --no-document
export PATH="/opt/kiwidefender-code/bin:/opt/kiwidefender-code/python/bin:/opt/kiwidefender-code/node/node_modules/.bin:$PATH"
make code-test
```

Use the actual Ruby toolchain's bin directory on PATH, not an unconfigured version
manager shim. Restart services after changing their executable environment.

Each analyzer receives a private snapshot of supported source files and a trusted
configuration. Source-controlled configuration modules, package scripts, plugins,
builds and fixes are not run. No dependency installation or OSV/network query is
performed by `--code-report`. Semgrep metrics, remote configuration, version checks,
Git ignores and inline `nosemgrep` are disabled. Ruff and ESLint inline suppression
is disabled; Revive and RuboCop source disable comments retain native behavior.

No source files are modified. Reports omit snippets and suggested fixes; linter
diagnostic messages may contain source identifiers. Semgrep descriptions come only
from the bundled rules, withholding captured values. Treat reports as private data.

## Additional repository checks

`--repository-report <folder>` and appliance `--repo-dir=<folder>` retain combined
source analysis and dependency advisory checks. Appliance scans use the existing
delivery/spool configuration and hourly cycle (or `--once`). Only dependency names,
ecosystems and versions go to OSV; source contents are not uploaded.

| Input/check | What is assessed |
| --- | --- |
| `go.mod` | Required module versions, including versioned replacements, parsed with Go's official manifest parser |
| npm lockfile v2/v3 | Recorded package names and versions, including nested dependencies |
| `requirements.txt` | Exactly pinned `name==version` entries; ranges, includes, markers and unpinned requirements are skipped |
| `KDF-CODE-001` | PEM/OpenSSH private-key header; key contents are withheld |
| `KDF-CODE-002` | An explicit root/UID 0 Dockerfile USER instruction requiring review |
| `KDF-CODE-003` | A Dockerfile FROM reference without a digest requiring review |
| `KDF-SAST-001` | Go TLS configurations with certificate verification disabled |
| `KDF-SAST-002` | Go `os/exec` calls that invoke sh/bash with `-c` |
| `KDF-SAST-003` | Python `eval` / `exec` calls |
| `KDF-SAST-004` | Python subprocess calls with `shell=True` |
| `KDF-SAST-005` | Python pickle and explicitly unsafe YAML deserialization |
| `KDF-SAST-006` | Python requests calls with `verify=False` |
| `KDF-SAST-007` | JavaScript/TypeScript `eval` / `new Function` |
| `KDF-SAST-008` | Node.js child_process `exec` / `execSync` |
| `KDF-SAST-009` | JavaScript/TypeScript `rejectUnauthorized: false` configurations |
| `KDF-SAST-010` | Ruby `eval` / `Kernel.eval` |
| `KDF-SAST-011` | Ruby Marshal and explicitly unsafe YAML deserialization |


## Limits and interpretation

Supported source extensions are `.go`, `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`,
`.cjs` and `.rb`. .NET and Rust SDK packages are separate application guards;
C#/Rust source analysis and NuGet/Cargo dependency inventory are not implemented.
Calls flagged by rules require review and do not prove attacker control. Security
severity and linter categories are diagnostic classifications, not CVSS scores or
proof of exploitability. Dependency CVSS handling remains independent.

Reads use a confined root, skip symlinks and non-regular files, and have limits of
20,000 files, 4 MiB per file, 64 MiB per folder, 10,000 dependency records and 1,000
static findings. Capacity errors fail the scan. Unreadable/large files produce
coverage warnings. Common generated/dependency/state directories are excluded:
`.git`, `node_modules`, `vendor`, `.venv`, `venv`, `dist`, `bin`, `obj`, `target`,
`__pycache__`, `test-results`, `data`, `portal-data`, `portal-secrets` and
`appliance-spool`. Coverage describes only this bounded selection and enabled rules.

Analyzer output is capped at 16 MiB. Semgrep runs one worker, with a 512 MiB engine
limit and five seconds per rule/file. Other analyzers use their native memory
behavior; provision worker resource limits in the job engine or container.
Use an immutable checkout/snapshot if the job needs a consistent revision while
other processes edit the folder. There is no build, dependency resolution, full
secret verification, Git-history scan or comprehensive SAST guarantee.

See [third-party notices](../THIRD_PARTY_NOTICES.md).
