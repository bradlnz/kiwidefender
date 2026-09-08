# KiwiDefender product direction

Proposed direction, 8 September 2026. These are product hypotheses and acceptance
criteria, not claims of delivered capabilities or proven market differentiation.

## Target customer and promise

Focus on teams running their own infrastructure and introducing AI agents into
real operational workflows. Proxmox, Linux and containers provide a concrete
starting environment. The proposed promise is:

**Know what your workloads and agents did, what they could affect, and whether
your remediation actually worked—with the evidence under your control.**

Compete on installation effort, reliable evidence and useful action workflows.
Validate willingness to adopt with these customers before expanding scope.

## Capabilities that could earn an advantage

| Capability | Customer outcome | Smallest useful proof |
| --- | --- | --- |
| Fast self-hosted onboarding | An operator can get from installation to their first protected workload without assembling several tools. | Installer provisions services and CouchDB; browser creates the first admin, enrolls an appliance and verifies each source. Measure time to the first real observation. |
| Workload and agent evidence together | Investigate a tool action in the context of the machine, container and package versions involved. | A call links to a workload only when supported by identity evidence; ambiguous or self-reported correlation stays visibly labelled. |
| Explicit agent capability boundaries | Operators can compare permitted actions with observed actions. | Import a declared tool capability policy, record decisions and show the evidence for denied and executed actions. Enforcement is claimed only for paths actually covered. |
| Verified remediation | Know whether an operational change fixed the reported condition. | Compare before/after scans and package-manager evidence; retain the actor, time, scope and verification result. Operator triage and scanner verification remain separate. |
| Data control by default | Keep operational evidence local and make any outbound data use deliberate. | Document outbound advisory requests; discard prompt/tool payloads; test backup/restore. Add cached advisory operation with explicit freshness before claiming offline support. |
| Visibility into missing evidence | Operators can tell an empty system from a broken integration. | Show collector, forwarding, database, inventory and agent-export status separately, with lag, last success and an actionable failure reason. |

## First release milestone

Deliver a repeatable workflow on two isolated Proxmox guests: create the first
administrator in the browser, enroll the guests, discover a container workload,
observe a real agent tool call, identify a package update and verify that update
with a later scan. Preserve the evidence across service restart and database
restore. Working Proxmox access is still required to run this validation.

Measure enrollment time, inventory agreement with the source, call delivery lag,
loss/duplication during restart, time to explain an incident and time to verify a
fix. Test with representative busy hosts; a green process counter is insufficient
evidence of successful call delivery.

## Product workflow

Organize the experience around **Connect a workload → Establish coverage → Review
an action or issue → Apply a controlled change → Verify the result**. Each detail
page should answer who/what acted, where it ran, which evidence supports the
assessment, what remains unknown and the next available action.

Keep CouchDB as the evidence store. Add explicit workload references when the
source supports them. Enforce account scope in backend operations before claiming
multi-tenant isolation. Broader environment support, autonomous remediation and
additional visualization should follow demonstrated customer needs and measured
limits of the current implementation.
