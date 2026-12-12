# OpenTelemetry ingestion

The portal's existing HTTPS appliance-ingestion listener accepts OTLP/HTTP:

- `POST /v1/traces`: application spans and their exception events.
- `POST /v1/logs`: exception events and error/fatal logs, including stack traces.

Use `application/x-protobuf` or `application/json`; gzip and uncompressed bodies
are supported. Both endpoints use the existing `Authorization: Bearer TOKEN`
appliance credential. The token selects the appliance identity. Resource
attributes cannot impersonate another appliance. Browser login credentials are
not ingestion credentials. Existing appliance tags are preserved.

Configure an instrumented service or an OpenTelemetry Collector to export to the
portal. For this LAN deployment the endpoint is `https://10.10.0.30:4330`.
Install the KiwiDefender CA on the exporting host. This example can be merged
into an existing Collector configuration:

```yaml
exporters:
  otlphttp/kiwidefender:
    endpoint: https://10.10.0.30:4330
    headers:
      Authorization: "Bearer ${env:KIWIDEFENDER_INGEST_TOKEN}"
    tls:
      ca_file: /etc/otelcol/kiwidefender-ca.crt
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/kiwidefender]
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/kiwidefender]
```

Keep the receiver and batch processor definitions from your Collector config.
For direct SDK export, set the signal-specific endpoints to
`https://10.10.0.30:4330/v1/traces` and `/v1/logs`, select `http/protobuf`,
and configure its authorization header and CA. Set `service.name` and optionally
`service.namespace` on the exporting application.

## What appears in the console

Observability distinguishes **incoming calls** (received SERVER spans) from
**all spans** (including internal/client operations and existing agent/tool/MCP
calls). Sampling and retention affect received volume; these are not estimated
unsampled request totals. Latency and error-rate charts describe all received
spans. Trace IDs, parent relationships and start/end times support drill-down.

Open a trace to see its expandable waterfall, with a shared time axis for browser
requests, backend requests, instrumented functions and database queries. Rows show
service, duration, query text and exception counts. Inspect a span to open its
linked exceptions and stack traces. Up to 2,000 retained spans are shown; a notice
identifies larger traces. Missing parents and invalid parent cycles are labelled.

The reusable [Ruby SDK](../sdks/ruby/README.md#request-traces-functions-queries-and-exceptions) supplies Rails/PG
instrumentation, explicit function wrappers and a same-origin browser asset with
a CSRF-protected Rails receiver. Keep exporter credentials on the server. Each
browser fetch/XHR starts a trace and propagates its parent to Rails; instrument
application service methods to expose the function layer between Rails and SQL.
Browser failures and server exceptions are exported as exception events.

Exception events use `exception.type`, `exception.message` and
`exception.stacktrace`. OTLP error/fatal logs also use a string log body as the
message when `exception.message` is absent. An exception event does not itself
change span status; the error-rate chart uses exported span status. Exceptions
and error logs have their own counts and throughput chart.

The latest 50 exceptions can be filtered by type, message or service. Open an
exception to fetch its stack trace; overview and trace summaries omit stacks.
Related-trace navigation uses retained data, so a trace can contain exceptions
without retained spans. Viewer accounts can inspect diagnostics; account and
appliance authorization still apply.

The **Exception issues** table groups repeated errors by appliance, service
namespace/name, exception type and stack text with the exported message removed.
Without a stack, grouping uses the exact message. Different stack locations or
line numbers form separate issues; this does not perform source-map processing
or cross-release frame normalization. The exception filter also filters the
latest 50 issue groups. Counts and first/last seen in the table reflect the
selected time range. Opening an issue shows its retained-history count and the
latest 50 occurrences, each linking to its stack trace and related trace.

Operators and admins can mark issues **open**, **resolved**, or **ignored**.
A resolved issue reopens and shows a regression when an occurrence has an event
timestamp after resolution; delayed older events and exporter retries do not
reopen it. Ignored issues remain ignored until manually changed. Status changes
are audited and persist across restarts with both local and CouchDB storage.
These are retained-history counts, not lifetime totals. Issues disappear when
their events expire; stale statuses are pruned on the next issue status change.

Selected service, trace, span and exception metadata is retained, along with an
allowlist of database system/name/operation/table/row counts, peer address/port,
and HTTP method/route/status attributes. `db.query.text` (or legacy `db.statement`)
is retained as `otel_attributes.db.query.text`, up to 2 KiB; other selected values
are capped at 128 bytes. Instrumented apps MUST obfuscate SQL values before export;
the portal does not parse SQL. Request bodies and headers are excluded by default;
explicit selected capture is described below. Bind parameters and arbitrary
attributes remain excluded. Query details appear under **Observability →
Open trace → Inspect span**, together with duration and parent IDs. Older retained
spans have no query text if it was previously omitted. Arbitrary
resource/span attributes, links and non-exception span events
are not stored. Diagnostic text is rendered as text. Informational logs are
rejected through OTLP partial-success responses; filter them upstream if the
same Collector receives general logs. Separate exports of the same error may
count as separate events unless their identity, timestamp and diagnostic match.

## SQL call analysis

**Observability → SQL call analysis → Analyze SQL** groups received database spans
by appliance, service namespace/name, system, database, reported operation and exact
retained query text. It shows the 50 groups with the highest summed duration within
the selected time range and appliance filter. Supported systems are PostgreSQL,
MySQL/MariaDB, SQLite, SQL Server, Oracle and `other_sql`, using current or legacy
OpenTelemetry system attributes. Other database types are excluded.

Each group shows calls, P50/P95, reported errors, summed duration and the maximum
reported returned-row count (missing counts remain unknown). Fixed review signals
identify calls lasting at least 1 second, errors, at least 10 identical queries in
one received trace, results of at least 10,000 rows, and reported DROP/TRUNCATE/ALTER
operations. These are investigation hints, not proof of an attack or N+1 behavior.
No SQL is parsed, executed or sent to an AI provider. Reported operations are not
inferred from query text; sampling, retention and exporter omissions limit coverage.

Truncated queries, queries at the capture limit and missing text cannot establish
repeated-query identity. Exporter-side truncation cannot be detected. Totals may
include overlapping spans. **Open latest trace** links each group to the waterfall,
span details and correlated exceptions. Redact SQL literals before export.

## Request investigation tabs

HTTP span details and HTTP threat alerts have **Overview**, **Headers**, **Body**
and **Evidence** tabs. An exported SERVER span with `security.action=blocked` and
`security.matched_rule` produces an indicator reporting the source's decision.
401/403 responses produce access-denied indicators; 5xx responses produce
informational error indicators. These do not by themselves establish a compromise.

Capture is opt-in per exported span. Instrumentation must select and redact data
before sending these KiwiDefender-specific attributes:

| Attribute | OTLP type | Value |
| --- | --- | --- |
| `kiwidefender.request.capture` | Boolean | `true`; absent/false means no request capture |
| `kiwidefender.request.headers` | String | JSON object of header names to arrays of string values |
| `kiwidefender.request.body` | String | A complete, redacted JSON body or selected JSON fields |

Example values, set with your existing OpenTelemetry SDK's span-attribute API:

```json
{
  "kiwidefender.request.capture": true,
  "kiwidefender.request.headers": "{\"Content-Type\":[\"application/json\"]}",
  "kiwidefender.request.body": "{\"query\":\"synthetic test\",\"password\":\"[REDACTED]\"}"
}
```

This is an exporter contract; KiwiDefender does not enable HTTP payload capture in
your SDK automatically. Existing exporters continue sending metadata only.
SDK/collector `/v1/events` batches may instead supply a `request` object on
`agent.call` or `security.indicator` data, with `headers` as the same object and
`body` as a JSON value. Including that object explicitly opts into evidence retention.
Both paths apply the same normalization before persistence.

The portal retains at most 8 KiB each of header evidence and JSON body. Header
values are retained only for Accept, Accept-Encoding, Accept-Language, Content-Type,
Content-Length, User-Agent and Host; other values, including Authorization and
Cookie, become `[REDACTED]`. At most 32 header names, four values per name and
1,024 bytes per value are retained. Invalid/oversized entries show partial capture.
Common credential and personal-data JSON keys are masked recursively; nesting is
limited to 16 levels. Invalid JSON, non-JSON bodies and oversized bodies are omitted
with an explanation, rather than silently presenting a fragment as the full body.

These controls cannot recognize every application-specific secret or personal datum.
Allowlist evidence fields and redact their values at the source; do not export raw
passwords, tokens, customer records, or binary uploads. Evidence follows the existing
workspace access rules and telemetry retention limits; separate app-scoped evidence
permissions remain planned. Request evidence is excluded from automated severity
assessment payloads. Missing capture is shown as **Not captured**, never as an empty
request. JSON is displayed in the read-only Monaco viewer.

## Bounds and retry behavior

- At most 8 MiB before and after decompression per request.
- At most 1,024 spans, with up to three exception events per span, or 4,096 logs.
- Names/types: 128 bytes; messages: 1,024 bytes; stacks: 16 KiB, further bounded
  to keep each serialized diagnostic under 28 KiB. Truncation is shown in the pane.
- Up to seven days / 50,000 total retained events, sharing existing telemetry
  storage. Reserved capacity protects the latest 1,000 call and exception events
  from high-frequency infrastructure samples. Capacity notices identify gaps.
- Invalid spans/logs get a partial-success rejection count. Storage failures return
  retryable 503; stable span/exception IDs deduplicate exporter retries.

OTLP/gRPC, general log storage and `/v1/metrics` are not implemented. Current
request-volume charts derive from spans. A Collector can receive gRPC and export
OTLP/HTTP to this portal.

Protocol references: [OTLP specification](https://opentelemetry.io/docs/specs/otlp/)
and [exception conventions](https://opentelemetry.io/docs/specs/semconv/exceptions/exceptions-spans/).
