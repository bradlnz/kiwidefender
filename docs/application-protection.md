# Application protection, SDKs and process prevention

**Status: proposed implementation contract, 6 September 2026.** This document records the product direction: KiwiDefender should protect applications through middleware and runtime SDKs, as well as observe their host/container activity. It does not enable blocking. The current collector, Go telemetry client and portal do not implement the SDKs, policy engine or enforcement backends described below. Existing monitoring must not be relabelled as prevention.

Initial SDK targets are **Ruby on Rails, ASP.NET Core/.NET, and Node.js/TypeScript**. The first protection milestone is policy-controlled child-process execution and explicit agent/tool invocation. Additional file, outbound-network and framework-specific protections require separate adapters and tests. Linux is the first OS-enforcement target; a .NET SDK is not a claim of Windows kernel protection.

## 1. Product contract

KiwiDefender has three complementary responsibilities:

| Component | Proposed responsibility | Boundary |
| --- | --- | --- |
| Application middleware and SDK | Establish trusted request/job context and prevent a disallowed operation at a supported call site before invoking it | Cooperative in-process protection, not isolation from compromised application code |
| Local agent and OS enforcement | Distribute validated policies, correlate runtime evidence and enforce workload-level execution restrictions using a supported OS backend | Separate privilege boundary; requires explicit installation and coverage verification |
| Portal | Manage applications, policy drafts, staged rollout, exceptions and enforcement evidence | No arbitrary shell/exec console, no direct Docker control and no automatic AI-authored policy activation |

An HTTP middleware alone does not intercept every process launch. Middleware establishes context and can reject an incoming request; a **guard at the process/tool call site** decides whether that action may begin. Background jobs, scheduled work and startup tasks need their own context adapters. Monitoring an exec event and killing the process later is containment, not prevention.

Proposed flow: authenticated application context -> guarded operation -> deterministic local decision -> deny without calling the operation, or execute through the guarded runner -> bounded, redacted decision/outcome telemetry -> portal. An independent OS backend constrains executable transitions for the protected workload, including paths that do not call the SDK.

## 2. SDK targets and coverage

| SDK target | Application integration | Execution integration |
| --- | --- | --- |
| Ruby on Rails | Rack middleware, Rails initialisation and Active Job context; separate worker adapters where needed | Explicit guarded runners built around argument-array process APIs; adapters for selected `Process.spawn`, `Kernel.system` and `Open3` call sites |
| ASP.NET Core/.NET | Dependency injection, request middleware and worker-service context | An injected guarded process-runner abstraction using `ProcessStartInfo` with shell execution disabled and structured arguments |
| Node.js/TypeScript | Core API plus Express middleware; Fastify/Nest adapters as separately tested extensions; asynchronous request/job context | Explicit guarded `spawn`/`execFile` equivalents with no implicit shell; separately documented coverage for `fork` and synchronous APIs |

All SDKs must provide consistent policy results, a typed denial error, cancellation, bounded telemetry and explicit agent/tool guards. Each ships a machine-readable capability description and a tested runtime/framework matrix. Supported versions and package names must be verified when shipping; none of these package names or APIs is published by this design document.

Wrappers cover only calls routed through them. Global monkey-patching may be evaluated as an opt-in compatibility aid, but it must not be advertised as bypass-resistant enforcement. Existing references to unwrapped functions, native libraries, reflection/FFI, spawned descendants, and code executing inside the already-running language runtime need separate threat-model coverage. Diagnostic listeners and tracing callbacks are not blocking APIs.

Request/job state must not leak between concurrent tasks. Reinitialise connections and buffers after worker forks where applicable; propagate only deliberately selected context to jobs. Treat missing or untrusted context as the configured restrictive profile, not an opportunity to gain extra permissions. Existing application authentication, authorisation, CSRF protection and safe query construction remain necessary.

## 3. Define unwanted execution per application

Use an explicit workload profile, not a blacklist of process names or an AI suspicion score. Start with these example requirements, not executable configuration:

| Workload | Proposed enforced policy |
| --- | --- |
| API/web worker | No child-program execution unless an administrator has approved a narrow exception |
| Document worker | Permit only the approved renderer, with constrained arguments, input/output access, working directory and environment |
| Build/maintenance worker | Separate identity and policy from the serving application; approve its required toolchain explicitly |
| Agent worker | Permit named tools and approved execution profiles; deny arbitrary command execution outside them |

Do not deny `ruby`, `dotnet` or `node` globally merely because they can execute code; those are also legitimate application runtimes. Scope rules to the protected workload, intended executable and operation. Authorising an interpreter must not imply authorising arbitrary scripts, eval flags, plugins or startup hooks. Authorising a utility does not make all of its arguments, input formats, network access or child processes safe.

A guarded runner must validate the actual execution tuple: trusted workload identity, executable object, structured arguments, working directory, allowed environment and inherited handles, plus relevant caller context. No implicit shell expansion or user-controlled PATH lookup. Prefer approved tool IDs resolving to protected executable locations and argument templates over a free-form command string. Reject unsupported launch modes rather than silently bypassing the guard.

A path allowlist alone cannot protect a writable executable. Canonicalisation and a hash checked before launching do not eliminate replacement races. The OS backend must define how it binds policy to the executed object, interpreter/script chain and descendants, using protected deployment artefacts and appropriate platform mechanisms. Image identity, file identity and process display name are different evidence. Missing identity or an unsupported backend must be visible as incomplete coverage.

A denied guarded launch must not call the underlying spawn API. Preventing an executable transition at an OS hook does not necessarily mean no intermediate task was created; report the backend's actual guarantee. Forked code and code already running in an allowed interpreter remain separate concerns. No automatic termination of pre-existing host processes is part of the first milestone. Any later containment feature needs explicit approval, stable process identity and safeguards against PID reuse and unrelated-workload termination.

## 4. Shared policy semantics and availability

Specify one versioned, declarative policy model with a Go reference evaluator and shared conformance fixtures for every SDK. Avoid arbitrary policy scripts and unbounded regular expressions. Define deterministic rule precedence: applicable deny rules override allows; scoped protected execution defaults to deny when no allow matches. Request rules and job rules are separate from process rules; denying a process must not implicitly deny every HTTP request.

Separate the policy's verdict from the action actually taken:

| Operating state | Behaviour |
| --- | --- |
| Observe mode | Evaluate and record `would_deny`; do not claim the operation was blocked |
| Enforce with a valid policy | A deny prevents the guarded call; an allow permits only that validated operation |
| Portal/control-plane outage | Continue using the last validated, unexpired local policy; no cloud round-trip is required per request |
| No valid policy for an enforced operation | Return an explicit policy-unavailable failure before the operation; do not silently fail open |
| Optional operator-approved availability exception | Bound it to a workload/operation and expiry, audit it, and show reduced protection |
| Telemetry failure/queue overflow | Keep the policy decision independent; count lost evidence and surface degraded audit coverage |

An invalid policy update must not replace a valid active snapshot. Signed policy bundles need trusted issuer verification, bounded size, expiry, generation numbers and atomic activation. A deliberate rollback should be an authorised new generation, not acceptance of an arbitrary stale replay. Bundle-signing keys belong to an independently controlled administrative identity, not the SDK, monitored workload or AI provider. Signature verification does not make a poorly written policy safe.

Enforcement is local and deterministic. Never place a model request or the portal's availability on the blocking path. Use immutable policy snapshots and bounded caches; do not cache an allow by process name while ignoring arguments, policy generation or workload identity. Benchmark decision latency, throughput and memory under concurrency; no latency guarantee is established here.

Initial request-level denials can return a generic 403 with a correlation ID; an unavailable required policy can return a controlled 503. A denied process/tool action should raise the SDK's specific error. Do not expose rule internals or command arguments in public responses. Blocking one action does not roll back database writes or other side effects that already happened earlier in the request.

## 5. Enforcement and identity boundaries

Keep a policy-distribution/decision interface separate from the existing `POST /v1/agent-calls` endpoint. The current endpoint records completed telemetry; its 202 acknowledgement is not an execution permit. Do not overload completed-call statuses or turn a `matched_self_reported_identity` field into authorisation evidence.

Local IPC must authenticate the producer and bind it to a provisioned workload identity. Peer credentials are useful evidence but a UID alone does not distinguish hostile applications sharing that UID. Cgroup, process-start and namespace identity need lifetime-safe handling. Incoming application names, headers, trace IDs and tenant labels must not be sufficient to select a more permissive host policy. Request-specific context can narrow a workload's OS permissions; it must not broaden them on the strength of an untrusted assertion.

A privileged agent must not become a general-purpose root command broker. SDK-requested commands must never inherit the agent's elevated permissions. Any future out-of-process execution broker must preserve the application's restricted identity, namespace/resource boundary and handle policy, and get its own security review.

Evaluate a Linux OS backend using established AppArmor/SELinux profiles and/or BPF-LSM hooks. Ordinary eBPF tracing is observation, not automatic prevention. Kernel support, LSM configuration, privileges, startup ordering and failure behaviour must be tested on the target host. Seccomp is complementary syscall restriction, not by itself a string-based executable-path allowlist. No claim of compatibility with every kernel/distribution, and no universal guarantee after host/root compromise.

Activation must be explicit. If an operator requests OS enforcement and prerequisites are absent, fail that protection activation and report it; never display `protected` based only on a running telemetry collector. SDK-only protection and OS-backed protection must remain visibly distinct.

## 6. Telemetry, privacy and the portal

Add a versioned security-decision event containing a decision ID, operation, policy ID/version, matched rule/reason code, mode, actual enforcement outcome, layer, trusted identity provenance and optional request/job/trace correlation. Distinguish `allowed`, `would_deny`, `denied_before_execution`, `policy_unavailable` and any future post-start containment outcome. Scanner vulnerabilities, policy denials and AI suggestions remain separate record types.

The SDK necessarily sees some execution arguments in application memory to validate a call. That is not permission to collect full command lines, environment values, prompts, HTTP bodies, cookies, credentials, stdout or stderr. Evaluate sensitive values locally and transiently where required, emit allowlisted metadata, and keep exception messages and stack traces from leaking them. Central evaluation of raw application payloads is outside this initial design. Extend the current telemetry schema explicitly rather than pretending the completed-call API already accepts these events.

Proposed portal additions are Applications, Protection Policies, Blocked/Would-block Activity, Exceptions and Coverage. Show each application's SDK version, supported guarded operations, effective policy generation, mode, backend readiness and lost-evidence counters. A self-reported SDK heartbeat is not proof that all execution paths are guarded. Policy changes need preview, validation, audit, staged rollout, rollback and time-limited exceptions. Shared/multi-user administration remains gated on real authentication and authorisation work; this does not turn the existing local single-admin portal into a public service.

AI can explain redacted decisions or draft policy suggestions with explicit consent. Only an authorised administrator may approve activation. No model-generated command execution or autonomous blanket blocklist. Provider keys and the encryption master key remain in the portal/backend or approved secret store, never copied into each SDK/node agent.

## 7. Kubernetes integration

This extends, rather than replaces, [the Kubernetes roadmap in Issue #4](https://github.com/bradlnz/kiwidefender/issues/4). Keep the default cluster-inventory connector read-only. Policy administration and any elevated node enforcer require separate identities and permission profiles; do not silently add privilege to the inventory service account.

SDK guards run inside Rails/.NET/Node workloads. Optional Linux node enforcement scopes restrictions to provisioned workload/container identities under containerd or CRI-O, not a Docker-socket assumption. Handle pod recreation, rescheduling, namespace/cgroup identity reuse and stale mappings. Untrusted workload labels must not let an application opt itself out of enforcement. Start protection before admitting application work where that guarantee is required.

Admission controls can require an approved deployment/security profile, but they are not a check on every runtime child process. Native node enforcement, restrictive security profiles, and multi-node policy transport each need separate integration tests and documented elevated-access requirements. Windows nodes remain a separate roadmap.

## 8. Implementation order and acceptance gates

1. **Policy contract and Go reference evaluator:** versioned schema, bounded parsing, rule precedence, observe/enforce semantics, expiry and shared positive/negative fixtures.
2. **SDK vertical slices:** one running Rails app, one ASP.NET Core app, and one Node app with request and background-job context, guarded process/tool execution, cancellation and typed errors. Execute the same conformance cases in each runtime.
3. **Local policy delivery and portal management:** authenticated identities, signed/atomic updates, redacted decision events, coverage reporting, staged rollout and audited exceptions. Do not activate broad enforcement automatically.
4. **Independent Linux enforcement:** supported backend, bypass tests, identity scoping and fail-state reporting; then the Kubernetes node profile with containerd/CRI-O tests.

Release gates must demonstrate that denied calls do not invoke the underlying operation, allowed calls preserve expected behaviour, and observation mode does not claim prevention. Test policy tampering/expiry/replay, control-plane outages, concurrent updates, invalid input, context isolation, worker forks/restarts, cancellation, output limits, inherited environment/handles, telemetry saturation and privacy. Use harmless sentinel workloads, not destructive commands.

SDK-bypass tests are expected to expose the SDK-only limitation. The OS-backed suite must separately exercise direct launch paths, executable replacement/aliasing, interpreter/script chains, descendants and workload-isolation boundaries on supported systems. Do not silently weaken a policy when a backend cannot enforce a requested condition. Add real framework and supported-platform CI, package provenance/signing and upgrade/rollback checks before publishing any SDK. Target-host canary tests precede enforcement rollout.

## Primary references

These references inform the design; they are not evidence that KiwiDefender implements it.

- [Rails on Rack](https://guides.rubyonrails.org/rails_on_rack.html)
- [Ruby Process.spawn](https://docs.ruby-lang.org/en/master/Process.html#method-c-spawn)
- [ASP.NET Core middleware](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/middleware/?view=aspnetcore-10.0)
- [.NET ProcessStartInfo.ArgumentList](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.processstartinfo.argumentlist?view=net-10.0)
- [Node child-process APIs](https://nodejs.org/api/child_process.html)
- [Node permission-model threat boundary](https://nodejs.org/api/permissions.html)
- [Linux BPF-LSM programs](https://docs.kernel.org/bpf/prog_lsm.html)
- [Linux seccomp filtering](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html)
- [Kubernetes AppArmor integration](https://kubernetes.io/docs/tutorials/security/apparmor/)
