# CtrlSignal tracing dashboards

Provision these JSON files in Grafana's existing dashboard directory. They use
the existing `ctrlsignal-tempo` and `ctrlsignal-prometheus` datasource UIDs.

- `ctrlsignal-traces`: frontend/backend/database searches, exception searches,
  and frontend rate, failures and p95 calculated directly from Tempo traces.
- `ctrlsignal-jobs`: ActiveJob execution, enqueueing, failures, exceptions,
  database descendants and execution rate/p95 calculated from traces.
- `ctrlsignal-trace`: a complete trace waterfall and node graph, selected by
  the `trace_id` dashboard variable or the search table's trace link.
- `ctrlsignal-production`: existing Prometheus request metrics, linked to the
  tracing dashboards.

Live URLs use `https://grafana.lan/d/<dashboard-uid>`. Production file
provisioning is in LXC 120, `/var/lib/grafana/dashboards/homelab/`; the existing
Homelab provider reloads files every 30 seconds. Preserve that provider and
the datasource configuration. Copies also live in CtrlSignal's
`config/telemetry/` for application deployment.

The trace dashboards search `ctrlsignal.*` services and default to the last
hour. Searches return up to 50 traces; graphs aggregate the selected range
using Tempo TraceQL metrics. Empty failure tables mean no matching exceptions
in the selected range, not a disabled collector. Open a trace to inspect
individual job classes, queue/job IDs, obfuscated SQL, exception events and
stacks. Frontend traces require the shared browser asset and CSRF-protected
receiver; jobs require the SDK initializer in every worker process.

The deployed Tempo retains traces for 48 hours. The dashboards do not change
sampling or retention. Job arguments are not captured. ActiveJob instruments
Solid Queue and other adapters; Ruby scripts or native queue APIs that bypass
ActiveJob require explicit instrumentation.

## Tenant dashboards provisioned by Control

CtrlSignal's `Provisioning::GrafanaService` creates or updates a folder, four
client dashboards (traces, jobs, logs and full trace), and an operations playlist.
It uses deterministic IDs derived from the account's tenant UUID and Grafana's
v1 resource APIs. `ControlProvisionGrafanaJob` retries transient failures without
recreating the client. New Control tenant setup queues it; an operator can also
use **Create or update dashboards** on the tenant detail page for existing clients.

Set `GRAFANA_URL` to the HTTPS Grafana origin and supply
`GRAFANA_SERVICE_ACCOUNT_TOKEN` securely to both Control and the job worker.
The service account needs folder creation/update, dashboard creation/update and
playlist creation/update rights. Keep the token out of templates and browser code.
The versioned templates also live in CtrlSignal's `config/telemetry/`.
Run `bundle exec ruby test/standalone/grafana_provisioning_test.rb` to check
idempotent provisioning and fixed tenant queries without contacting Grafana.

The shared traces, jobs and logs dashboards accept a **Tenant ID** filter
(`.*` means all, including older untagged data). Control's per-client copies fix
the queries to that client's server-resolved tenant UUID. Production Prometheus
request metrics remain explicitly global because those series lack tenant labels.

These are operational dashboards using shared datasources. A filter or a folder
is not a data-access boundary: do not grant clients access to these shared
Grafana datasources. Direct client access requires separately enforced datasource
or organization isolation before enabling client sign-in. Provisioning does not
create Grafana users or grant permissions.

Logs use Loki (`ctrlsignal-loki`) with 48-hour retention and link to Tempo using
trace IDs. Ruby jobs and web logs carry the same tenant attributes as spans.
The global playlists can be applied using
`python3 scripts/provision_grafana_playlists.py --token-file /secure/path/token`.
For the private LAN certificate authority, mount its certificate into each
container and set `GRAFANA_CA_FILE`; Control's existing `CONTROL_OIDC_CA_FILE`
is used as a fallback. HTTPS certificate and hostname verification stay enabled.

## License

Licensed under the [Apache License 2.0](../../LICENSE).
