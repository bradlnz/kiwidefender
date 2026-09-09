# Inline request and agent-action protection

This branch implements the first **cooperative in-process admission** slice of
[application protection](application-protection.md): a Go policy engine and HTTP
middleware (`pkg/protection`), plus a dependency-free Node core/Express-compatible
SDK (`sdks/node`). These are opt-in libraries, not changes to the running collector
or portal. They are not published packages or a production-certified security boundary.
See the [SDK index](../sdks/README.md) for Python, Ruby/Rack/Rails,
[.NET/NuGet](../sdks/dotnet/README.md) and [Rust/Cargo](../sdks/rust/README.md).
The .NET and Rust previews include the policy core and sync/async tool guards;
ASP.NET Core and Rust web-framework adapters are not included. Portal policy
management and authenticated policy distribution remain separate work.

## The request contract

```text
request -> trusted edge/size limits -> application authentication/authorization
        -> KiwiDefender admission -> payload inspection -> handler/orchestrator
                                              -> KiwiDefender tool check -> tool
                   deny -> generic HTTP response; downstream is NOT invoked
```

Install the request guard after the application's trusted authentication and route
context are available, but before business effects. It does not replace existing
object-level authorization, CSRF protection, safe database access or gateway/DDoS
controls. A protected request cannot proceed while its identity is being resolved.
A deny never calls the next handler; an unavailable mandatory policy fails closed.
There is no asynchronous check-after-forwarding mode masquerading as prevention.

The host supplies a **validated** tenant, subject, optional agent/credential IDs,
credential/context expiry and effective scopes. Scopes must already be the
intersection of the user's permissions and the agent's delegation. The SDK does
not validate JWTs, OAuth, sessions, mTLS, or attest agents. Never turn a client-supplied
X-Agent-ID, User-Agent, tenant header or JSON label into a trusted identity.
Select the resource and target tenant from server-side routing/authorization, not a
client-selected policy ID. Unknown/missing route mappings deny. Cross-tenant requests
are denied in this first profile; approved cross-tenant administration needs a
separate, explicitly designed profile rather than weakening this check.

The protected operation uses a fixed server-owned resource ID (for example,
`reports.read`), not URL regexes, arbitrary scripts or model output. HTTP middleware
takes the actual request method and sets `operation=http.request`. Tool guards set
`operation=tool.call` and `action=invoke`; reusing an HTTP allowance cannot authorize
a tool automatically. The application must bind each tool ID to its actual callback
and validate its arguments. A generic callback guard is not a safe process launcher.

## What blocks now

In enforce mode, tenant-scoped subject/agent/credential revocations, cross-tenant
access, an explicit action deny, missing scopes, absent allow rules, expired
identity and rate-budget exhaustion stop the covered call. Denies win over allows.
Allowed identities can still be malicious; the admission engine does **not** detect
hostile intent, injections, all bots, or compromised code automatically. Optional
Go [payload inspection](payload-inspection.md) adds a separate bounded inspection
stage with limited syntax signals and local binary scanning, not complete detection.
Bad actor means concrete rejected evidence/policy here, not an invented AI score.

| State | Behaviour |
| --- | --- |
| Valid policy + allowed action + available quota | Continue once |
| Revoked/disallowed identity or action | HTTP 403 / DeniedError; do not invoke downstream |
| Missing, invalid or expired identity | HTTP 401 |
| Rate window exhausted | HTTP 429 with Retry-After |
| Missing/expired policy, full active limiter table, clock failure | HTTP 503; no silent fail-open |
| Observe mode | Policy denials become would_block and proceed; this is NOT prevention |

Malformed identity/operation and unavailable policy remain fail-closed even in
observe mode. Decision records distinguish allowed, blocked, would_block and
unavailable. HTTP error bodies intentionally omit identities and rule internals.

## Policy and immediate local revocation

The version-1 JSON policy is scoped to one application. See
[testdata/protection/conformance.json](../testdata/protection/conformance.json) for
shared fixtures; **their timestamps are deliberately fixed for tests, not deployment**.
Required fields are version, application, increasing generation, epoch-second
not_before and expires_at, explicit mode, and rate. Rules and blocklists may
be empty (default deny). IDs use bounded ASCII identifiers and exact comparisons;
no wildcard syntax or regexes are implemented. Each allow rule requires an effective
scope; each explicit deny is unconditional for its operation/action/resource tuple.

Activate / activate takes JSON from trusted application configuration. It
validates and replaces the complete in-memory policy atomically. An invalid update
retains the existing snapshot. Generation must increase within this process. There
is **no signature verification, automatic network delivery, persistence of the
highest generation, or fleet-wide revocation guarantee yet**. Protect policy files
and activation code independently of untrusted input. Do not expose activation as
an unauthenticated API or send it from model output. Both parsers reject duplicate
decoded object keys at every nesting level, including escaped aliases. Policy
numbers must use plain integer JSON tokens; fractional/exponent spellings are
rejected consistently, even when JavaScript would round them to an integer.
Preflight is bounded to 16 nesting levels and 65,536 value/key tokens within the
existing 256-KiB policy limit. An invalid update preserves the active generation,
revocations and rate windows. See the [shared raw-JSON cases](../testdata/protection/policy-json.json).
These checks do not supply signatures or a canonical signing format.

After activation returns, the next decision uses the new generation, without a
model call, portal lookup, filesystem read or network round-trip. A decision already
admitted before activation may finish. Re-check each tool in a multi-step agent
run; an entry check alone does not cover later tool use, streamed messages, queued
jobs or WebSocket messages. For long-lived work, also refresh the validated identity
and delegation context rather than carrying an expired or broadened grant forever.
In-flight cancellation and rollback of completed effects are separate features.

## Bounded execution path

Policies are limited to 256 KiB, 1,024 exact-match rules and 4,096 revoked identities.
Principal scopes are limited to 64. Rules are indexed by operation/action/resource.
The limiter uses tenant + subject, shared across the subject's requests/tools in
this engine; changing agent IDs or credentials does not create new quota buckets.
It has a configurable fixed window (1..3,600 seconds), limit (1..1,000,000), and
maximum subject count (1..10,000). Only expired windows can be evicted at capacity;
otherwise new subjects fail closed. Rule/revocation-only updates preserve budgets.
A deliberate change to limiter parameters resets local buckets.

Fixed windows permit boundary bursts. Quotas are per process/engine, reset on
restart, and multiply across application workers/replicas. This is not a distributed
rate limiter, paid-provider budget, or DDoS defence. Existing upstream connection,
body-size and rate controls are still required. Bounded does not mean constant cost:
reclaiming expired buckets scans the configured table at capacity. The Go engine
serializes its short decision path and activation with a mutex; benchmark realistic
concurrency before rollout.

Decision evidence is an in-memory queue of up to 1,024 metadata-only records. A
full queue drops evidence and increments a counter; it never converts deny to allow.
No requests, prompts, tokens, tenant/subject names or command arguments are recorded
by this queue. There is no collector/portal decision-event integration or durable
audit trail yet. Avoid blocking I/O in authentication/context adapters; SDK decision
logic itself has no disk, cloud, model or external callback on the admission path.

## SDK use and verification

See [Node integration](../sdks/node/README.md) and the Go public comments/tests.
Every sensitive route must actually be guarded. Do not log decisions and then call
next regardless of the verdict. Do not map a denied tool to a fallback that
runs the same action unguarded. These in-process SDKs cannot constrain a compromised
application that removes or bypasses them, native extensions, direct process calls,
or arbitrary work inside an already-running handler. Independent OS enforcement
and reviewed process runners remain required for stronger process guarantees.

```sh
go test -race -count=1 -cover ./pkg/protection ./pkg/inspection
go vet ./pkg/protection ./pkg/inspection
make node-test
```

Both runtimes run the same 17 decision fixtures. Tests additionally exercise actual
local HTTP requests, handler short-circuiting, method binding, expired context,
revocation on the next request/tool, invalid/replayed activation, bounded quotas,
evidence saturation and harmless sentinel callbacks that must not run when denied.
Go also exercises concurrent activation/admission under the race detector;
Node exercises asynchronous identity resolution and aborted requests.
The Node middleware contract is compatible with Express but a full Express/Rails/
ASP.NET deployment test is not claimed by the Node core harness.

Local development checks use the installed toolchains; CI exercises the pinned Go
compiler and Node 22/24. No new performance SLO, fleet deployment, package publication
or independent security review is implied by passing these tests.

## Primary references

- [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [Express middleware](https://expressjs.com/en/5x/guide/using-middleware/)
- [Rails on Rack](https://guides.rubyonrails.org/rails_on_rack.html)
- [ASP.NET Core pipeline order](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/middleware/?view=aspnetcore-10.0)

See [payload inspection and OWASP coverage](payload-inspection.md) for the separate byte-analysis stage and its explicit limits.

HTTP middleware stops admission if the response is already closed, including a
client disconnect during asynchronous authentication. A normally consumed request
body is not treated as a disconnect. This prevents new handler invocation in that
case; it does not cancel an operation that was already admitted.
