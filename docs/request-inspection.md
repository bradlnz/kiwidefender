# Inline request protection, binary inspection and OWASP coverage

**Status: implementation requirements, 6 September 2026. Not implemented by this documentation change.** This extends [application protection and SDKs](application-protection.md) and [Issue #6](https://github.com/bradlnz/kiwidefender/issues/6). The requirement is prevention in the request/action chain, not retrospective alerts. The current collector and portal must not be presented as an active WAF, malware scanner or application-enforcement engine.

Initial SDK targets remain Ruby on Rails, ASP.NET Core/.NET and Node.js/TypeScript. This document adds request-body and binary-upload inspection to the earlier process/tool guard scope. It does not grant permission to enable payload capture on deployed hosts, expose the portal, install scanners or change production traffic.

## 1. Required enforcement chain

```text
Trusted HTTP server / TLS termination
    -> protocol, size, time and concurrency limits
    -> bounded inspection of supported request representations
    -> application authentication and trusted request/job context
    -> route, tenant, object and action authorisation
    -> business handler
         -> guarded database / file / outbound HTTP / process / agent-tool operation

Binary upload
    -> private quarantine
    -> bounded type, structure and malware inspection
    -> policy decision bound to the exact uploaded object/version
    -> approved release OR deny/retain quarantine

Redacted decisions -> bounded event pipeline -> security portal
```

This is a logical chain; each framework adapter must document actual ordering. Unauthenticated traffic still needs early resource limits. Identity-dependent policies run only after identity verification and before protected business actions. Middleware must not trust a client-supplied application, tenant, agent name or User-Agent header as authorisation evidence.

For supported enforced routes, a denied request never reaches its business handler. Inspection must finish before an action consumes untrusted bytes. Do not forward an upload to document conversion, extraction, rendering, execution or public download while its scan is pending. A request allowed at entry still needs resource-level authorisation and operation guards; a benign-looking request can otherwise produce a dangerous action later.

No cloud model request or portal round-trip is required for an inline verdict. Use validated local policy snapshots and a bounded local engine/IPC path. Telemetry acknowledgements from the existing `/v1/agent-calls` endpoint are not execution permits. SDK-only enforcement remains cooperative; [independent OS enforcement](application-protection.md#5-enforcement-and-identity-boundaries) is needed for execution paths that bypass SDK wrappers.

## 2. Request and injection inspection

### Engine choice and integration

Evaluate **OWASP Coraza with the OWASP Core Rule Set (CRS)** as the Go request-inspection engine rather than claiming a few custom regular expressions cover web application attacks. These are candidate dependencies, not integrations already present in KiwiDefender. Pin and review engine/rule versions, licences, configuration and framework connectors before shipping. Keep scanner/native dependencies out of the lean collector and out of each application request worker where possible.

All SDKs should share a versioned inspection contract and conformance cases. Prefer one maintained rule-engine implementation behind bounded local integration over divergent Rails/.NET/Node rule copies. Select embedding versus a local service after measuring transport, body-copy and concurrency costs. A service in another pod requires explicitly authenticated encrypted transport and data-handling review; localhost is not caller attestation.

### Coverage targets

| Threat family | Required controls and limits |
| --- | --- |
| SQL, NoSQL and LDAP injection | Context-aware request rules and schema/type constraints; retain parameterised queries and safe data-access APIs. Do not claim that input signatures prove database safety. |
| OS command and template injection | Request evidence plus guards at protected execution/template APIs; structured arguments and restricted tool profiles. Shell-free process launch alone does not constrain dangerous utility arguments. |
| Cross-site scripting | Request rules for supported inputs, plus framework output encoding and appropriate sanitisation/security headers. Request inspection alone does not cover stored or DOM-based XSS. |
| Path traversal and file inclusion | Route-aware input checks and guarded file operations scoped to approved roots; handle symlinks and actual filesystem resolution. |
| SSRF | Guard outbound HTTP destinations, resolved addresses and redirects at connection time, not just strings in incoming requests; complement with network restrictions. |
| XML and deserialisation abuse | Bounded safe parsers, disabled external entities/unsafe object construction, explicit supported media types. Do not instantiate untrusted objects to inspect them. |
| Parser ambiguity and resource abuse | Size/depth/time budgets, duplicate-field policy, encoding validation and aligned proxy/server/framework behaviour. Reject unsupported or ambiguous inputs under protected-route policy. |

Protocol coverage must be explicit. Begin with selected HTTP routes and reviewed JSON, URL-encoded and multipart representations. XML, GraphQL, gRPC/protobuf, WebSocket messages and streaming responses need their own adapters and tests; do not label them protected because ordinary HTTP middleware is installed.

Inspection sees plaintext only at an authorised termination point or inside the application. It does not inspect opaque encrypted content by assumption. Preserve original bytes where application signatures require them. Inspect controlled derived representations without silently rewriting signed payloads. Bound percent/base64 decoding, decompression and normalisation; never recursively decode arbitrary input without a format contract and budget. A scanner checking one interpretation while the application processes another is incomplete coverage.

Application middleware runs after the HTTP server has parsed the connection. It cannot retroactively repair request smuggling caused by incompatible framing at an upstream proxy. Deployment tests must cover the actual proxy/server chain and trusted forwarding-header configuration.

## 3. Binary and file-upload analysis

The initial binary scope is uploaded or explicitly submitted content, not arbitrary process memory or every encrypted network packet. Binary does not mean malicious: executables, images, archives and documents must be evaluated against the endpoint's allowed uses and available evidence.

### Inspection pipeline

1. **Receive into quarantine.** Enforce account/tenant quotas and wire-byte limits before expensive work. Use generated object IDs and private storage outside web roots. The application must not have an unguarded path to promote or consume pending objects.
2. **Validate type and structure.** Compare the route allowlist, declared MIME type, filename and independently detected structure. Magic bytes are only one signal. Add separately tested parsers for approved formats; executable structures, embedded content, macros/scripts and conflicting/polyglot interpretations need explicit policy. High entropy is not proof of malware.
3. **Apply maintained malware rules.** Evaluate a separately deployed ClamAV scanner and YARA-X rule worker. Record engine, database and rule revisions. Local static scanning is the initial scope; merely recognising PE/ELF or matching a generic byte string is not universal malware detection.
4. **Inspect containers of content safely.** Bound expanded bytes, archive members, nesting, compression ratio, parser time and temporary storage. Never extract attacker-controlled paths, links or device entries into the application's filesystem. Password-protected/encrypted archives, unsupported formats, truncation and exhausted budgets produce incomplete inspection, not an all-clear.
5. **Make and bind the decision.** Combine inspection results with the endpoint's policy. Release only the exact immutable object/version whose digest and inspection context were checked. A changed object, scanner policy or expired result requires reevaluation. Scan caches must include content, scanner/rule versions, relevant configuration, coverage and freshness, with tenant-safe authorisation.
6. **Clean up securely.** Expire rejected/pending content using explicit retention and capacity limits. Restrict any operator sample access separately from ordinary findings access. Protect quarantine at rest and in backups; encryption does not make dangerous content safe to execute.

Workers parse hostile inputs and are a separate trust boundary: non-root identity, no application/provider credentials, no Docker/CRI socket, constrained CPU/memory/processes/disk, and no general outbound network. Signature updates use a separately controlled path. Launch fixed scanner executables with structured arguments, never an uploaded command. Keep the inspector patched and contain parser failures.

Do not execute an uploaded binary inside the middleware, portal, host collector or ordinary application container. Dynamic detonation, if introduced, requires a separately reviewed disposable sandbox with no production mounts/credentials and controlled egress. Content disarm and reconstruction is a format-specific option, not a blanket guarantee; it changes bytes, can invalidate signatures, and requires validation and policy for the resulting artefact.

A no-match result means **no threat detected by the completed checks at the recorded versions**, not proof of benignness. Known malware, policy-forbidden file types and incomplete inspection are different reasons and must be displayed differently. Ordinary antivirus/rule matching cannot promise detection of every unknown or encrypted malicious payload.

## 4. Real-time decisions and failure behaviour

Real-time means a decision gates the protected action. It does not mean deep analysis of an arbitrarily large file completes in a fixed number of milliseconds. Each route declares body/expansion limits, an inspection deadline, concurrency budget, enabled checks and failure policy; performance claims require measurement.

| State | Required behaviour on an enforced protected route |
| --- | --- |
| Completed checks and allow policy | Continue only the operation/object authorised by that decision. |
| Deny | Return a generic denial or SDK error before the protected operation; emit a redacted reason and correlation ID. |
| Quarantine / pending analysis | Do not run the business consumer or expose the content. An explicitly designed upload workflow may return a pending receipt. |
| Scanner unavailable, timeout, partial read, unsupported required format or missing valid policy | Reject or retain quarantine according to the route contract; never silently label the request/file safe. |
| Observe mode | Preserve `would_deny` separately from actual outcome. Do not label an operation blocked when it ran. |
| Telemetry pressure | Keep a deny effective; count missing evidence. Avoid unbounded logging on the request path. |

An asynchronous upload receipt, potentially HTTP 202, means **pending** and must not be confused with a successful inspection or the collector's disk-synchronised telemetry acknowledgement. Browsers, APIs, jobs, download handlers and object-store events all need to respect the pending state. Uploads that bypass the web server through pre-signed storage URLs still require guarded promotion and consumption of the exact scanned version.

Use documented response classes: malformed input/unsupported media/size limits, policy denial, rate limits and service unavailability must not all be reported as confirmed attacks. Where an operator explicitly permits a fail-open exception, scope and expire it and show reduced protection. Do not let an attacker force scanner exhaustion to obtain an implicit allow.

## 5. Bad actors, agents and prompt injection

Block prohibited **actions**, using verified credentials, application/tenant scope, quotas, explicit tool capabilities and policy. No reliable actor classification follows just from an IP address, user-agent string, process name or agent label. Abuse controls should combine appropriate verified identity and bounded rate/state signals without letting one shared IP trigger indiscriminate tenant bans.

Direct user prompts, retrieved documents, uploaded documents and tool responses can contain attempted instructions. Add explicit inspection hooks at these boundaries and preserve their untrusted provenance. Conventional SQL/XSS signatures are not a complete prompt-injection defence.

Reauthorise every model-proposed tool call against the requesting principal, trusted workflow state, tool schema, argument constraints and allowed destinations. Model output must not create new privileges, override policy, select another tenant or count as an approval. Require real user/operator approval where the action policy requires it. Apply the same checks to delegated agents and background jobs; a clean initial prompt is not permission for arbitrary later actions.

Local detection/classification can supply evidence, but deterministic guards remain authoritative. No LLM service is on the mandatory blocking path, and an AI suggestion is not a verified finding or an activated security policy. Keep provider keys in the backend. No automatic submission of prompts, files, raw requests or quarantined samples to AI or public malware services.

## 6. OWASP coverage contract

Baseline taxonomy: **OWASP Top 10:2025**, the current released web application list reviewed on 6 September 2026. This is an awareness taxonomy, not ten payload signatures and not a product certification. SSRF is included under A01 in this edition. Map concrete controls to versioned ASVS requirements and executable acceptance tests as they are implemented.

**Every control below is a target, not a claim of complete implemented coverage.** Existing scanner-report import and portal hardening do not establish protection for a connected application's requests.

| OWASP category | KiwiDefender target | Evidence/dependency beyond a generic request filter |
| --- | --- | --- |
| A01 Broken Access Control | Verified-principal and object/tenant action guards; outbound destination guards for SSRF | Application ownership/authorisation policy, resource checks and network context; cannot infer business permissions from bytes. |
| A02 Security Misconfiguration | Route/media/schema constraints, explicit parser/security configuration, configuration findings | Deployment and framework configuration review; filtering does not correct unsafe infrastructure. |
| A03 Software Supply Chain Failures | Scanner/SBOM/advisory evidence, reviewed package/rule updates, image/build provenance | Build/dependency verification; request scanning cannot establish the integrity of the supply chain. |
| A04 Cryptographic Failures | Validated TLS and credential-handling configuration, data-minimising SDK defaults | Key custody, cryptographic design and at-rest controls outside the request inspector. |
| A05 Injection | CRS-based request inspection plus supported database, process, file, template and tool guards | Safe APIs, parameterisation and output encoding remain required; measure rule coverage and false positives. |
| A06 Insecure Design | Explicit allowed workflows, action limits and approval steps | Threat modelling, abuse-case tests and application design changes. |
| A07 Authentication Failures | Framework identity/session integration, credential validation and abuse/rate controls | Correct authentication/recovery/MFA design; no trusting spoofed identity headers. |
| A08 Software or Data Integrity Failures | Verified policy bundles, guarded deserialisation and digest/version-bound upload release | Trusted issuers, protected artefacts and data/signature semantics. |
| A09 Security Logging and Alerting Failures | Redacted decision evidence, loss/freshness metrics and tested alert routing | Operational alert delivery/response and retention; local logs alone are not sufficient. |
| A10 Mishandling of Exceptional Conditions | Bounded parsing/scanning, explicit deny/quarantine on required-check failure, graceful overload | Fault/timeout/storage-outage tests and review of application side effects. |

Portal coverage must identify category edition, concrete control, integration prerequisite, enforcement mode, scanner/rule/policy versions and last verification. Report unsupported, partial, stale and untested controls distinctly. No percentage-protected badge based merely on enabled rules. Keep attempted attacks, scanner-reported vulnerabilities, malware signals, policy denials and AI advice as separate evidence types.

## 7. Privacy and observability

This feature changes the inspection boundary: preventing payload attacks requires selected content to be inspected locally and transiently. It does **not** mean the existing metadata-only collector should start persisting bodies. Quarantine is a deliberate, separately permissioned storage exception with explicit retention; it is not the portal event log.

New decision events should contain policy/rule identifiers, verified scope references, route templates, decision versus action, inspection coverage, byte counts, versions, durations and opaque upload/trace references. Do not log credentials, cookies, request bodies, full query strings, matched substrings, prompts, file contents, raw scanner output or sensitive filenames by default. Hashes and identifiers can themselves be sensitive and need access controls. Disable/redact upstream WAF audit payload sections and scanner matched-string diagnostics, not only KiwiDefender's final event fields.

Proposed portal pages: Request Protection, Upload Quarantine, Blocked Actions, Agent/Tool Decisions, Rules/Exceptions and Coverage. Use specific reasons and actual outcomes, not invented certainty scores. Export only approved metadata. Any later evidence-sample capture needs separate consent/access/retention controls.

## 8. Acceptance and delivery gates

1. **Inline request slice:** shared policy/result contract, reviewed Coraza/CRS integration, one enforced JSON/form route per SDK, original-body preservation, and tests proving denied requests never invoke their business handlers.
2. **Upload slice:** quarantine lifecycle, real maintained scanner integration with harmless fixtures, digest/version-bound promotion, unsupported/timeout handling, and tests proving pending/denied objects never reach a consumer.
3. **Sensitive-operation and agent slice:** guarded process/tools first; separately tested database/file/outbound HTTP adapters. Verify typed denial, background jobs, trusted context, delegated-agent limits and the independent OS-enforcement boundary.
4. **Operational release:** signed/pinned updates, per-route tuning and expiring exceptions, portal evidence, adversarial/fault tests, runtime compatibility matrix and representative canary/rollback.

Required tests include benign text containing code/SQL examples, encoded inputs and chunk boundaries, malformed/duplicate fields, compression/archive expansion limits, nested and encrypted archives, scanner crashes and stale databases, object replacement after scanning, direct-to-storage uploads, SDK/proxy parser differences, concurrent tenant contexts, forged identity labels, policy expiry/replay, queue/disk exhaustion and telemetry redaction. Fuzz parsers and inspect memory/CPU/disk limits. Use harmless sentinel actions to prove prevention; do not execute live malware in routine CI.

Measure p50/p95/p99 added request latency, throughput and memory under clean and hostile traffic; report upload scan latency by format/size separately from ordinary requests. Publish false-positive/false-negative results only for specified corpora and configurations. Scanning speed is not detection accuracy, and a passing attack fixture set is not universal OWASP coverage.

## Primary references

Sources inform this proposal; they do not establish implemented KiwiDefender capability.

- [OWASP Top 10 project and current edition](https://owasp.org/www-project-top-ten/)
- [OWASP Top 10:2025 categories and changes](https://owasp.org/Top10/2025/0x00_2025-Introduction/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP CRS](https://owasp.org/www-project-modsecurity-core-rule-set/)
- [Coraza CRS integration](https://www.coraza.io/docs/tutorials/coreruleset/)
- [OWASP file upload guidance](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [ClamAV scanning](https://docs.clamav.net/manual/Usage/Scanning.html)
- [YARA-X](https://virustotal.github.io/yara-x/)
- [OWASP injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [OWASP prompt injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- [OWASP AI agent security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)
