# Local ingress development fixture

This command tests inspection and alert delivery during development. KiwiDefender's
SOC receives evidence from deployed systems through [OpenTelemetry](opentelemetry.md),
instrumentation, SDKs and collectors. It does not require production request traffic
to pass through this loopback proxy or through the SOC host.

Run requests through KiwiDefender before they reach a local HTTP service:

```sh
kiwidefender ingress --upstream http://127.0.0.1:8780
# Send requests to http://127.0.0.1:8080
```

The listener and fixed upstream must both use literal loopback addresses. This
preview reuses `pkg/inspection`: selected signatures cover request paths, queries,
JSON, URL-encoded forms and text bodies. Original permitted body bytes and signature
headers are forwarded unchanged. Standard forwarding headers supplied by clients
are discarded. The application still authenticates callers and authorizes actions.

Defaults: enforce mode, 256 KiB bodies, eight concurrent inspected requests,
two-second body inspection, 16 KiB headers, bounded reads and upstream timeouts.
`--mode observe` reports signature matches as `would_block` while forwarding them.
Malformed or ambiguous input, compressed bodies, multipart, XML, unsupported
protocol upgrades and unsupported methods are rejected in either mode.

JSON inspection decisions go to stdout. They contain no URL, query value, identity,
credential or body fragment. `allowed` describes admission by the inspector;
it does not prove the upstream action succeeded. The bounded evidence queue can
drop reports under load; its dropped count is reported on exit. Requests rejected
before inspection (such as an invalid Host or unsupported method) return an HTTP
error but do not produce an inspection report. Potential threats and rejected requests also produce `security.indicator` events
with risk category, detector severity, OWASP reference and inspection outcome.
Optional `--portal-url=http://127.0.0.1:4330 --appliance-token-file=/private/token`
delivers these through the existing durable appliance spool (`--spool-dir`).
The portal displays them under Threat activity. Normal traffic generates no risk
alert. There are no decoy endpoints. No model call participates in enforcement.

Risk categories: injection, cross-site scripting, path traversal, malformed input,
resource limits, unsupported content and inspection gaps. `blocked`, `would_block`
and `rejected` remain separate outcomes. Resource limits and inspection gaps are
operational evidence and do not establish an attack. No_match is not a clean bill
of health. Delivery retries queued alerts; a full or unwritable durable queue stops
the ingress. Reports awaiting processing in memory can be lost on abrupt exit.
This preview does not capture client IP or request identifiers in inspection
reports, correlate repeated attacks, or send external email/webhook notifications.

## PlaceContext Cloud test

The smoke test launches the existing native binary from the neighboring Cloud
repository with the synthetic configuration used by its `tests/http.rs`. It uses
temporary loopback ports, does not inherit cloud credentials, and stops both test
processes afterward. It does not modify that checkout or an existing Cloud service.

```sh
go build -o bin/kiwidefender ./cmd/kiwidefender
python3 scripts/ingress_cloud_smoke.py \
  --cloud-source ~/code/placecontext-cloud-infra
```

If the native Cloud binary is absent, build it in that repository first with
`cargo build --locked --bin placecontext-cloud`.

## OWASP scope

Use [OWASP Top 10:2025](https://owasp.org/Top10/2025/) and
[API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
as coverage references, not a certification claim.

| Area | Tested here | Still required |
| --- | --- | --- |
| A05 Injection | Representative SQL/XSS/traversal signatures reject before upstream; safe traffic passes | Maintained CRS integration, broader corpus, application encoding and parameterized queries |
| API4 Resource consumption | Body, concurrency and time limits | Per-identity quotas and limits at expensive business operations |
| A01 / API1 / API3 / API5 Access control | Application's unauthenticated response remains intact | Authenticated tenant, object, property and function authorization tests |
| A08 Data integrity | Unit test preserves permitted signed bytes and signature header | Application signature verification and replay protection |
| A09 Logging | Redacted bounded inspection reports | External notifications, correlation and operational coverage |
| API7 SSRF | Fixed upstream prevents this listener becoming an open proxy | Application outbound destination, DNS and redirect enforcement |

This is selected-signature inspection, not the OWASP Core Rule Set. It does not
inspect responses or prevent authorized bulk exports, credential misuse, stored
XSS, all injection variants, or direct access to the upstream. TLS termination,
network isolation, tenant authorization, export limits and egress controls remain
necessary before this can protect production critical systems.
