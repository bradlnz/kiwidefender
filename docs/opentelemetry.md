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
the portal does not parse SQL. Request bodies, headers, bind parameters and
arbitrary attributes are excluded. Query details appear under **Observability →
Open trace → Inspect span**, together with duration and parent IDs. Older retained
spans have no query text if it was previously omitted. Arbitrary
resource/span attributes, request bodies, links and non-exception span events
are not stored. Diagnostic text is rendered as text. Informational logs are
rejected through OTLP partial-success responses; filter them upstream if the
same Collector receives general logs. Separate exports of the same error may
count as separate events unless their identity, timestamp and diagnostic match.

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
