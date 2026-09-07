# Appliance scanner and tagged index — implementation plan

Updated: 2026-09-07. Implementation and local integration are complete; deployment
and validation on real remote servers await SSH targets and an index hostname.

## Agreed direction

Install KiwiDefender appliances on multiple servers. Each appliance collects scan
data, attaches searchable tags and sends native reports to a central service. The
portal presents that data for search, organisation and investigation.

Use our own scanner implementation. Remove manual scan import and Trivy report
compatibility. OSV and Arch supply vulnerability intelligence to our scanner;
an independently maintained advisory database has not been implemented.

```text
Server appliances
  KiwiDefender inventory and scanner + configured key=value tags
    → private durable spool, verified HTTPS and retry
      → authenticated scans/events/heartbeat ingestion
        → central durable state and server-side inverted index
          → portal search, filters, evidence, triage and appliance status
```

## Implemented

- [x] Separate native `kiwidefender-scan` executable, included in builds and release packaging.
- [x] Linux package-manager detection independent of distro branding: dpkg, apk,
      pacman (including Arch/Omarchy), RPM, XBPS, Portage, Slackware, opkg and pkgsrc.
- [x] Native Nix/Guix profile, system Flatpak and Snap inventory queries.
- [x] Optional Docker container package inventory through allowlisted archive reads.
- [x] Optional versioned Go module inventory through `--go-dir`.
- [x] OSV package/version queries and native `kiwidefender.scan/v1` reports.
- [x] Scheduled scan cycles, hourly by default, plus `--once`.
- [x] Appliance submission using `--index-url` and a private `--token-file`.
- [x] Separate ingestion listener configured on `kiwidefender-portal`.
- [x] Server-derived appliance identity from a map of unique appliance tokens.
- [x] TLS required for non-loopback ingestion; remote scanner URLs must use HTTPS.
- [x] Up to 32 configured tags per report, validated at ingestion.
- [x] Appliance identity and tags retained with scan summaries and findings.
- [x] Portal text search includes appliance, tags, artifact, package and advisory;
      severity and status filters remain available.
- [x] Latest report replacement scoped to appliance and artifact, older-report
      rejection, duplicate detection and persisted manual triage.
- [x] Removed scan upload controls, import endpoints and Trivy parser.
- [x] Updated documentation and integration fixtures for appliance ingestion.
- [x] Server-side inverted search index/API with exact tags, pagination and facets.
- [x] Fleet package/runtime search, record inspection and appliance freshness UI.
- [x] Strict native telemetry ingestion for process/container observations and calls.
- [x] Durable appliance spool, persisted collector cursors and bounded retry.
- [x] TLS/private-CA verification, provisioning utility and credential rotation.
- [x] Appliance service/environment and central HTTPS service drop-in.
- [x] Seven-day/count retention, stale status and completed-cycle artifact removal.

## Current implementation boundaries

The central store currently lives inside the portal process and uses an atomic,
synchronised JSON snapshot. It is limited to 256 latest appliance/artifact reports,
100,000 packages, 25,000 findings, 50,000 historical/runtime records, 1,024 identities
and 64 MiB. An in-memory inverted index is rebuilt lazily after changes/restart.
Historical scans retain summaries, not full old inventories. Move to transactional
indexed storage when measured fleet throughput or storage exceeds these bounds.

The fleet ingestion path carries scans and runtime records. The dedicated local
process/container/call views still read the portal host's collector JSONL; remote
records are searchable through Fleet index. Spooling is bounded; source logs rotated
away before forwarding cannot be recovered.

Inventory does not imply universal vulnerability coverage. Missing advisory
ecosystems, Arch feed freshness, AUR/custom software and user-profile exclusions are
explicit limits; see the [support matrix](fleet.md).

Tokens identify the submitting appliance. Scan contents, timestamps and configured
tags remain appliance-supplied evidence. The administrator portal remains restricted
to loopback, with its own credential and existing session controls.

## Verification and local deployment

- Go package tests, race tests and vet passed during implementation.
- Collector smoke and resilience checks passed, including the race-enabled runs.
- Portal HTTP smoke checks passed for authenticated tagged ingestion, triage,
  credential encryption, restart persistence and session invalidation.
- Browser regression checks pass for desktop/mobile, removal of import controls,
  exact-tag finding filters, fleet package search/inspection and existing security flows.
- Two real appliance processes with synthetic package roots pass isolated local
  HTTPS checks: CA rejection, queue replay, identity separation, exact tags,
  token provisioning/rotation and restart persistence.
- Package-manager fixtures cover file/native-query formats and root/archive boundaries;
  they do not substitute for deployment on every distribution.
- Full regression command: `make check`; browser command: `make portal-browser`
  with Playwright and Chromium available.
- The local portal was refreshed at `http://127.0.0.1:4320`, with authenticated
  loopback ingestion on port 4330. A continuous `local-edge` appliance is forwarding
  collector records and hourly inventory, tagged `environment=development` and
  `region=brisbane`. Its live scan retained 1,004 pacman packages. One empty
  `qt5-base` database record was flagged, not repaired; advisory coverage is partial.
  These foreground processes are not installed as boot-persistent services.

Local multi-process tests do not establish that a remote fleet is deployed.

## Remaining work

- [ ] Receive real SSH targets and central HTTPS hostname/certificate choice.
- [ ] Install/review services, host permissions, firewall and credentials on those hosts.
- [ ] Validate actual package-manager versions, TLS, rotation, outage recovery and
      sustained resource usage on at least two real servers.

See [fleet deployment and support matrix](fleet.md), [portal configuration](portal.md) and
[security boundaries](../SECURITY.md) for credential and evidence handling.
