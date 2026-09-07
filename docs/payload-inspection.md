# Inline payload and binary inspection — preview

This opt-in Go library (`pkg/inspection`) complements the Go/Node identity and
permission guards. It is a **bounded first implementation**, not a complete WAF,
malware laboratory, OWASP certification or automatic protection of every route.
It is not enabled in the collector/portal and changes no deployed application.
Node currently has admission middleware, not this body/scanner adapter. Rails,
.NET, a shared scanner service, and full cross-framework body adapters remain pending.

## Request chain and release boundary

```text
edge TLS / request limits -> trusted authentication -> permission/rate admission
 -> bounded byte inspection -> permitted: original body -> business handler
                           -> rejected/unavailable: no downstream handler
```

Use `engine.Middleware(resolve, inspector.Middleware(handler))`. Derive identity,
route and target tenant from trusted server context. Install this before middleware
that consumes bodies, deserializes complex objects, runs a tool, or writes to a
publicly served location. Existing authentication, CSRF and object authorization
remain required. Re-check each tool/action in a long-running agent run. Inspect
retrieved documents and tool outputs before the relevant consumer, not just the
original HTTP prompt; no automatic retrieval/stream interception is supplied here.

Middleware buffers the complete bounded body and restores the exact bytes only
after admission. It does not forward while a scan is outstanding, execute a binary,
call an AI model, or store an upload. A scanner timeout/outage/limit/protocol failure
returns an unavailable decision, not a clean result. Signature matches block in
enforce mode. `observe` explicitly proceeds with `would_block`; do not use that mode
when prevention is required. Malformed input and required-scanner failures still
reject in observe mode. A verdict is not rollback of earlier side effects.

For files larger than the inline limit, a future application integration should
spool to private quarantine, scan that immutable object, and only then release the
same object. No durable quarantine service or asynchronous release workflow exists
in this preview. Do not send a pending file to the application and call that blocking.

## Text injection signals

Opt-in, compiled, bounded Go regular expressions cover **selected syntax** for
SQL injection, XSS, shell expansion/command chaining, traversal, NoSQL/prototype
operators, template expressions, XML entity declarations and prompt overrides.
They indicate suspicion, not successful exploitation or a reliable malicious-agent
classification. There are false positives and evasions. A security tutorial containing
attack examples can legitimately trigger these rules. Configure route-specific
profiles and test legitimate traffic before enforce-mode rollout.

JSON is parsed with a 32-level/4,096-token limit; repeated object keys, invalid UTF-8,
NULs and malformed/trailing JSON are rejected. Form/query parsing rejects repeated
parameters and malformed encoding. Form requests also reject decoded parameter
names present in both URL query and body, even in observe mode, because downstream
form APIs combine those sources. Disjoint sources retain their original bytes. JSON strings/keys and form names/values are
examined after parser decoding; at most two additional percent/entity-decoding passes
are used for heuristic matching. The original body is never rewritten. This is not
universal canonicalization: downstream extra decoding, custom parsers, Unicode
confusables and unsupported encodings can create gaps. XML/multipart/HTTP compression
are rejected, not silently skipped. Headers, cookies, arbitrary binary strings,
base64-in-JSON fields, WebSockets and streamed messages are not automatically inspected.

A mature, separately tested **OWASP CRS-compatible integration** is the intended path
for broad WAF rules. This preview does not embed CRS or claim its coverage. SQL/NoSQL
parameter binding, output encoding, structured command arguments and application
schemas remain primary injection controls. A prompt phrase detector is not a trust
boundary: model/tool arguments must still pass deterministic permissions, target and
schema checks even when no phrase matches. No model judges its own authorization.

## Binary analysis

A binary route requires a configured local ClamAV daemon (`clamd`) over a trusted,
absolute Unix socket. The client uses only `INSTREAM` on that connection, submitting
the actual bytes with length framing; it does not send a filename for the daemon to
open. SHA-256 denylist matches and optional known executable/archive header blocks
are evaluated first. An executable or archive policy rejection is **not** labelled
malware. Header recognition is a cheap policy signal, not complete format validation,
polyglot detection or proof a declared MIME type is accurate.

`scanner_no_match` means exactly that the scanner returned no match. It cannot prove
that a file is harmless or that every embedded object was scanned. Provision reviewed
ClamAV configuration and current signature databases separately. Require limits on
file size, expanded size, recursion, member count and scanning time; configure
`AlertExceedsMax` and encrypted-file alerts, and monitor database age/readiness.
The client does not attest those settings or manage updates. A stale or misconfigured
scanner can miss threats even while answering OK. Runtime/admin policy must withhold
uploads when the required scanning service's coverage prerequisites are not met.

Known archive headers may be denied entirely using `BlockArchives`; unknown formats
and embedded content still depend on the scanner. Nested/encrypted archives, macros,
packed executables and zero-days need explicit scanner policies and separate efficacy
tests. No disassembly, dynamic detonation, YARA integration, CDR, file reputation feed,
or zero-day guarantee is provided. Never run suspicious code inside the application
or give the scanning component application secrets or a Docker socket.

Only fixed verdict codes and optional hashes are returned/queued. Raw bytes, query
values, matching fragments, filenames, credentials and scanner response text are not
persisted by this library. Hashes can identify low-entropy sensitive files; govern
retention/access for decision evidence. The scanner necessarily receives the raw
upload locally—data minimization is not a claim that scanning sees metadata alone.

## Example profile

```go
inspect, err := inspection.New(inspection.Profile{
    Mode: "enforce", MaxBytes: 64 * 1024, MaxConcurrent: 4,
    Timeout: 2 * time.Second,
    MediaTypes: []string{"application/json"},
    Signals: []string{"sql_syntax", "xss_syntax", "path_traversal"},
    BlockExecutables: true, BlockArchives: true,
})
if err != nil { return err }
// resolver must read trusted authentication and server-owned route context.
protected := engine.Middleware(resolver, inspect.Middleware(handler))
```

For a separate raw-upload route, set `MediaTypes` to the expected binary media types,
`ScanBinary: true`, and `ClamdSocket` to the provisioned local scanner socket. The
browser's MIME label is not trusted format verification. Do not accept arbitrary
media on JSON-only endpoints; application format/content validation is still required.

Profiles require explicit mode, media types, byte/concurrency/deadline limits. Bodies
are capped at 8 MiB maximum, active inspections at 16 maximum, and inspection time
at 10 seconds maximum. Pick much smaller limits for normal JSON APIs. Query and path
length are capped at 8 KiB each. A slot is retained through the downstream handler
to bound buffered request memory. Capacity exhaustion returns 503. The Go HTTP server
must have header/read limits; ResponseWriter wrappers must expose `Unwrap()` so
`http.ResponseController` can set read deadlines. Unsupported deadline control fails
closed. Deadlines bound I/O; linear local parsing can overrun a wall-clock deadline
before returning unavailable, so these are not hard-real-time guarantees.

Decisions use a bounded 1,024-record queue; overload drops evidence and increments a
counter without changing a deny into allow. Identity admission and body inspection
have separate verdict streams; an identity allow is not final body admission. Neither
stream is wired into the portal/collector yet. SDK bypass, direct launches and effects
inside a permitted handler require separate runtime/OS safeguards.

## OWASP Top 10:2025 coverage map

The Top 10 is an awareness/risk taxonomy, not ten packet signatures. Partial means
this repository offers some relevant controls, not complete protection or verification.
Use OWASP ASVS to turn application-specific requirements into release tests.

| Category | Relevant controls | Missing/required work |
| --- | --- | --- |
| A01 Broken Access Control | Inline scope, tenant, action and identity denials | Object ownership, CSRF, SSRF-aware outbound guards and cross-tenant application tests |
| A02 Security Misconfiguration | Strict profiles, unsupported media rejection, existing hardened templates | Cluster/app configuration assessment and deployment verification |
| A03 Software Supply Chain Failures | Existing appliance scanner evidence, CI vulnerability scanning | Package provenance, dependency/image attestation and continuous scanner coverage |
| A04 Cryptographic Failures | Existing encrypted provider settings; no credentials in decision payloads | Application TLS/key/password protocols and key lifecycle review |
| A05 Injection | Selected opt-in syntax signals; parser limits; explicit tool permissions | CRS integration, sink-level guards, parameterized queries, output encoding and tuned regression corpus |
| A06 Insecure Design | Explicit trust boundaries and per-action default deny | Business-logic threat models and abuse-case tests; not inferable from one request |
| A07 Authentication Failures | Required validated identity with expiry/revocation checks | Actual JWT/session/mTLS verification, MFA and credential-abuse controls supplied by the application |
| A08 Software or Data Integrity Failures | Exact-byte scanning, optional hash denial, local atomic policy activation | Signed policy distribution, persistent anti-replay, artifact verification and safe deserialization |
| A09 Security Logging and Alerting Failures | Metadata-only bounded decision queues and dropped-evidence counters | Durable combined decision events, portal integration and alert delivery |
| A10 Mishandling of Exceptional Conditions | Fail-closed unavailable states, request/parse/time/concurrency limits | Full fault injection and application-specific fallback/availability testing |

For agents, also track the separate OWASP GenAI risks for prompt injection and
excessive agency. Text detection alone cannot provide those guarantees. Model outputs
are untrusted data, not authority to spawn a process, fetch a URL or access a tenant.

## Verification and rollout gates

Run `go test -race -count=1 -cover ./pkg/protection ./pkg/inspection`,
`go vet ./pkg/protection ./pkg/inspection`, and `make node-test`.
Tests cover benign and suspect inputs, decoding, duplicate keys, resource limits,
actual HTTP handler short-circuiting, unchanged allowed bytes, scanner framing,
errors/outage/timeouts, and bounded evidence. No executable malware is used.

The optional `scripts/clamd_smoke.py` starts a real local daemon with a private,
**harmless test signature only**, then tests INSTREAM and HTTP denial before the
handler. This proves interoperability, not effectiveness of current production
signature databases. CI installs the distribution scanner and records its version;
no production malware corpus is downloaded. Review actual CI conclusions before
claiming this integration passed. A skipped local test is not a successful scan.

Before production: independent review; benign/attack false-positive and evasion corpus;
real framework/decoder tests; supported scanner/database/failure profiles; representative
throughput/tail latency and memory tests; signed policies; safe upload release and
portal decision integration. No broad enforcement is activated by merging this code.

## Primary references reviewed

- OWASP Top 10: https://owasp.org/www-project-top-ten/
- 2025 categories: https://owasp.org/Top10/2025/0x00_2025-Introduction/
- ASVS: https://owasp.org/www-project-application-security-verification-standard/
- Input validation: https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
- File upload: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- Prompt injection: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- CRS: https://owasp.org/www-project-modsecurity-core-rule-set/
- ClamAV streaming protocol: https://docs.clamav.net/manual/Usage/ClamdProtocol.html
- ClamAV scanning/configuration: https://docs.clamav.net/manual/Usage/Scanning.html

In observe mode, a query/path warning cannot erase a body scanner detection or its
completed no-match evidence. The recorded report retains the body scan status and
digest; a body detection takes precedence over a query warning. This is still one
summary report per inspection, not a complete inventory of every matched signal.
