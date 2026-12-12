# Protect critical systems from AI-driven cyber events

KiwiDefender's mission is to protect critical systems from AI-assisted attacks,
autonomous malicious activity and harmful actions by authorized automation. The
protected assets are services, infrastructure, sensitive data and privileged
operations. KiwiDefender is being built as a security operations center (SOC)
platform for cybersecurity professionals: analysts, incident responders,
detection engineers and security administrators.

The SOC receives telemetry from deployed services and infrastructure through
OpenTelemetry, application instrumentation, SDKs and collectors. The portal is the
shared investigation workspace; the CLI supports setup, investigation and automation.
The platform does not require workloads or their request traffic to run on the SOC host.

The intended data path is deployed systems → authenticated telemetry ingestion →
retained evidence and detection → analyst triage and investigation → authorized
response integrations. Enforcement takes place at the protected service, gateway or
workload through an explicitly configured control. Receiving a span after a request
finishes does not mean the SOC blocked that request.

The loopback ingress command is a development acceptance fixture. The production
direction is remote evidence ingestion, with source identity, delivery health and
coverage visible to analysts. App-scoped credentials and response approvals remain
requirements in the [platform security plan](platform-security.md).

## SOC workflow

The intended workflow is incoming evidence → triage → investigation → approved
response → review. Build around the protected application, its criticality and the
evidence available to the analyst.

- **Triage:** live incoming alerts, detector severity, separate automated assessments,
  risk categories and explicit enforcement outcomes. Next: ownership, acknowledgement,
  deduplication and escalation queues.
- **Investigate:** retained event details and related asset/runtime evidence. Next:
  evidence-linked cases, timelines, analyst notes and supported cross-source correlation.
- **Respond:** existing supported ingress and application guards. Next: application-scoped
  permissions and independently approved response actions with execution and recovery records.
- **Review:** collection health, detection coverage and investigation outcomes. Next:
  durable audit export, response metrics and operational evidence retention.

The next items are requirements, not implemented SOC capabilities. Automated
assessments support analyst judgement; they do not authorize response actions or
establish that a system is compromised. A SOC workflow also needs assigned human
ownership and operating procedures; the platform does not itself provide staffed
round-the-clock monitoring.

## Threat and protection model

Focus on concrete events: unauthorized access, exploitation, credential abuse,
privilege escalation, lateral movement, data theft and service disruption.
AI involvement is threat context, not a prerequisite for detecting or blocking
these actions. Current telemetry cannot reliably attribute an event to AI; reports
must distinguish observed evidence, inferred relationships and unknowns.

Controls belong at the protected system's trust boundaries: authenticated service
operations, workload permissions, network access and privileged execution. The
design must not depend on an external attacker installing an SDK, identifying as
an agent or cooperating with telemetry collection. SDK guards are useful when
installed inside the service being protected; their coverage ends at the guarded
operations. Instrumented internal agents can supply additional evidence.

## What works today

| Workflow | Current capability | Boundary |
| --- | --- | --- |
| Find application weaknesses | `kiwidefender scan [folder]` reports supported source issues and dependency advisories; `--json` exports results | General code checks, not a live exposure assessment or proof that deployed code matches the checkout |
| Observe systems | Linux process collection, optional Docker inventory and package/patch evidence | Polling can miss activity; visibility does not imply blocking |
| Receive deployed-service telemetry | Authenticated OTLP/HTTP traces and exception logs, plus SDK/collector event batches; HTTP security outcomes feed threat activity | Received evidence only; OTLP/gRPC, metrics and general log storage are not implemented |
| Detect selected intrusion indicators | SSH/sudo and ingress-log watchers report selected authentication, privilege and probing patterns | Bounded log-based rules; no comprehensive detection or AI attribution |
| Inspect request evidence | Overview, Headers, Body and Evidence tabs show optional bounded, redacted request captures from instrumentation | Capture is opt-in; older requests cannot be reconstructed. Local ingress is only a development fixture |
| Restrict application operations | Opt-in SDK guards apply verified identity, effective scopes, exact resource rules, local revocations and per-process rate limits | Protected services must integrate each guard; unguarded operations remain outside coverage |
| Investigate available evidence | The self-hosted portal and authenticated read-only MCP access expose supported security records | CLI incident investigation, durable SDK decision export and containment remain upcoming work |

## Start with the CLI

From the source checkout, build and scan the source of an application you operate:

```sh
go build -o bin/kiwidefender ./cmd/kiwidefender
./bin/kiwidefender scan ./critical-service
./bin/kiwidefender scan ./critical-service --code-only
./bin/kiwidefender scan ./critical-service --json > report.json
./bin/kiwidefender collect --help
```

Local scans require no portal, account or token. Install the
[source analyzers](code-scanning.md#install-local-analyzers) for the folder's
languages. Dependency lookups send package names, ecosystems and versions to OSV;
`--code-only` skips those lookups. Read coverage warnings and findings as well as
the exit status. A successful scan is not proof that a system is protected.

Use the [appliance setup](setup.md) for host collection and
[runtime security guide](runtime-security.md) for the existing log watchers.
For service-side authorization, follow the [SDK guard contract](inline-protection.md):
verify identity, bind resources to trusted server-side operations and enforce a
decision before effects begin. Add the portal when centralized evidence is needed.

## Implementation priorities

These are upcoming milestones, not commands or protections already available.

1. **Critical-asset visibility from the CLI.** Let operators identify the systems,
   services and operations they need to protect, inspect available inventory and
   assess collection health. Connect findings to affected assets and show stale or
   missing evidence. An operator-supplied criticality label is not independently
   verified exposure or business-impact evidence.
2. **Actionable detection and investigation.** Expose existing intrusion indicators
   and supporting events in the CLI, then add tested rules for concrete malicious
   behavior. Include affected assets, timestamps, evidence, rule explanations and
   coverage gaps. Correlate only where identity and timing support the relationship;
   do not label an incident AI-driven based on traffic volume or automation alone.
3. **Controls at protected-system boundaries.** Make existing application policies
   easy to validate and inspect. Add independent workload, network and privileged
   operation controls as separately tested integrations. A denied operation must
   not execute, and the interface must distinguish observation from enforcement.
   Do not make prevention depend on a model verdict or on attacker cooperation.
4. **Controlled response and durable evidence.** Add scoped, authorized response
   actions with previews, expiry where applicable, audit records and recovery
   procedures. Actions must target stable asset/identity references and account for
   availability impact. Preserve evidence and report lost telemetry. Do not enable
   automatic process termination or network isolation on critical systems by default.

The first end-to-end milestone should let an operator identify a protected service,
inspect a synthetic intrusion indicator with supporting evidence, demonstrate a
service-side denial before a harmless callback executes, and inspect the resulting
decision from the CLI. Show any collection or enforcement gaps throughout.

## Protection boundaries

### Preventing data breaches

The next protection workflow should cover a sensitive service's data access and
export path. Ingress admission alone cannot stop an authorized-looking export made
with stolen credentials. Application controls must check tenant, object and field
permissions on every request; database accounts should have only the permissions
their workload needs. These follow the [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
and [database security guidance](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html).

For KiwiDefender, implement and test these additional controls as explicit capabilities:

- Guard sensitive reads and exports before effects begin, using trusted caller and
  data classification context. A generic tool scope does not establish record ownership.
- Bound export rows and bytes per identity and time window. Enforce a complete-export
  decision before releasing bytes where possible; stopping a stream cannot recall
  data already sent. Require separate authorization for exceptional bulk exports.
- Restrict outbound destinations and direct access to data stores at the workload
  and network layers. A gateway must not be the only route with controls.
- Record redacted access/export decisions, volume and destinations, and expose
  missing coverage. Do not copy sensitive records or credentials into telemetry.

Jev can assign advisory severity tags to retained security indicators. Configure
`kiwidefender-portal --jev-key-file=/private/jev.key --jev-model=jev-1.14.0`
with a private TypeSafe API key file. An operator opens an indicator, reviews the
metadata preview, and requests classification explicitly. Only detector metadata
is sent to TypeSafe's System One API; source addresses, accounts, appliance tags,
and raw logs are excluded. Requests are limited locally to one per second and
five per minute, shared with explanation requests for the minute budget.

The original detector severity remains unchanged. The UI shows the KiwiDefender
assessment and its time separately; stored model provenance remains available for
auditing. Assessments persist with the retained event.
Labels are INFO, LOW, MEDIUM, HIGH, CRITICAL or UNKNOWN. These are investigation
priorities, not evidence of AI involvement, confirmed compromise, or prevention.
Jev does not make enforcement decisions. Its confidence is a model output, not a
calibrated probability of compromise.

The first acceptance case should use synthetic sensitive records: an unauthorized
tenant read and an over-limit export are denied before disclosure, an allowed read
works, and the UI shows the evidence, decision and coverage without storing records.

### Current limits

The current collector and scanners observe and report. SDK guards provide
cooperative application authorization at explicitly integrated call sites; they
do not isolate compromised code or control arbitrary file/network operations.
Independent host containment, broad exfiltration prevention, durable SDK decision
export, signed policy distribution and fleet-wide revocation remain work to do.
See the [implemented guard contract](inline-protection.md) and
[broader enforcement design](application-protection.md).

Critical-system protection is the product goal. It is not a claim of validated
industrial-control support, operational safety certification or readiness for every
critical deployment. Supported environments and failure behavior must be demonstrated
before enforcement rollout.

Keep prompts, tool arguments/results, environment values and credentials out of
default telemetry. A running collector, a quiet event stream or a successful scan
must never be presented as proof that a critical system is protected.

### Dashboard charts

The portal uses horizontal navigation and built-in SVG chart panels following
DevContext's dashboard palette and interactions. Observability charts offer line,
area and bar views, keyboard-focusable values, and accessible data tables. Missing
telemetry remains a gap. These panels do not require a Grafana server.
