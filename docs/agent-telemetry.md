# Agent call collection

Process monitoring cannot reconstruct model or tool calls. Applications must emit
them through the Go `pkg/agentcall` SDK, authenticated `POST /v1/agent-calls`, or
the Codex OTLP JSON integration below. Browser local mode does not remove the
collector's ingestion authentication.

## Codex

Run as the owner of the existing Codex configuration, using a private copy of the
collector ingestion credential (not the portal login or appliance token):

```sh
python3 scripts/setup_codex_telemetry.py \
  --token-file=./portal-secrets/collector.token
```

The helper preserves existing settings and creates a private backup. It refuses
to replace an existing, different `[otel]` configuration. Restart Codex afterward;
already-running processes do not reload the exporter. Exporting starts with new
activity; this does not import previous conversations.

It configures `otel.exporter.otlp-http` for JSON at
`http://127.0.0.1:4319/v1/logs`, with authenticated headers,
`log_user_prompt = false` and `tool_result.max_bytes = 0`.
See the [official Codex telemetry configuration](https://developers.openai.com/codex/config-advanced/)
and [configuration schema](https://developers.openai.com/codex/config-schema.json).

The receiver maps `codex.tool_result` and completed model-response events to calls.
It stores tool/model names, outcomes, completion timestamps, supplied durations and
token counts. Unsupported event types are ignored. Prompts, arguments, output,
account details and raw error messages are discarded, even if a producer sends
them. Model response completion events may lack duration. These records are not
attested process identities, and do not automatically correlate to a PID/container.

OTLP requests use the existing collector rate limits and durable write path, with
a 1 MiB/512-log batch ceiling. Only uncompressed OTLP HTTP JSON logs are supported;
protobuf, gRPC, spans and metrics are not accepted at this endpoint. Export retries
produce stable call keys, and the portal merges local and database copies without
duplicating rows. Calls still have bounded retention.

Use **Refresh** in the portal after new calls arrive. A fresh collector with an
empty call list means no retained, supported call has arrived; it does not mean
that the agent application has been connected successfully.
