# Platform security and access-control requirements

Status: implementation plan. Existing workspace roles are implemented; app-scoped
grants, approvals and hosted repository connections described below are not.

## Deployment model

The SOC ingests telemetry from deployed systems over authenticated endpoints.
OpenTelemetry instrumentation, SDKs and collectors are the sources; the SOC host
is not the monitored application host or a mandatory inline traffic proxy.
Application/gateway controls report their own enforcement outcomes. Future remote
response integrations require independent permissions and approval checks.
The existing loopback ingress remains a development fixture only.

## Access boundaries

A protected application/service is the proposed access boundary, pending product
confirmation. Give it an immutable ID, an owner and explicit associations to its
ingress routes, repository and collectors. Collector tags and client-supplied app
names are evidence, never proof of ownership or permission.

Keep application identity separate from human identity. Each collector, ingress
instance and repository connection gets a scoped credential. A service that can
submit evidence must not thereby gain permission to read other applications,
change policy, grant permissions or approve a request.

Authorize every server request against the authenticated principal, action and
application. Deny missing, expired or unknown grants. Scope searches, counts,
graphs, code snippets, SQL queries, exports, evidence details and notifications;
filtering a navigation menu is not an authorization boundary. Validate referenced
object ownership before reads and writes. Revoke sessions and cached grants after
access changes. Negative tests must attempt direct cross-app object access, search,
aggregation, export and alternative API routes.

Proposed permission groups:

| Role | Intended permissions within assigned apps |
| --- | --- |
| Viewer | Read permitted assets, risk summaries and alerts |
| Investigator | Viewer access plus explicitly permitted evidence, triage and assessment requests |
| Application owner | Request policy and access changes for owned applications |
| Approver | Review permitted change types; cannot approve their own requests |
| Auditor | Read authorized audit evidence without modifying policy or grants |
| Platform administrator | Manage platform identity and connectors; sensitive evidence access remains explicit |

Do not migrate existing workspace-wide users into implicit access to every future
application. Inventory existing grants and provide a reviewed migration.

## Approvals

The first workflow's scope is awaiting confirmation: access/permission changes,
protective actions, or both. Each request needs an immutable application ID,
requester, reason, exact before/after change, policy revision and expiry.

The approver must be independently authorized for that app and change type.
Disallow self-approval, expired requests, replay and stale-policy application.
Bind approval to the exact reviewed change; editing it creates a new request.
Recheck authorization at execution and atomically apply the approved revision.
Record pending, approved, denied, expired, applied and failed outcomes distinctly.
Do not activate a policy merely because an approval record was written.

Emergency access needs a separately authorized, time-limited process with explicit
audit and review. Identity compromise must support immediate authorized revocation.
Automated severity assessments cannot approve access or enable enforcement.

## Hosted code sources

Plan first-class GitHub, GitLab and Bitbucket connections, including explicit
self-hosted configurations where required. The local repository scanner remains
the current implementation.

- Request access to selected repositories with the minimum provider permissions.
  Prefer installation/service credentials over a person's broad access token.
- Bind immutable provider repository IDs to approved app IDs. Adding a repository
  or broadening permissions follows the approval policy.
- Encrypt credentials at rest; keep them out of browsers, command arguments,
  evidence, URLs, logs and scan reports. Support revocation and rotation.
- Verify provider-specific webhook authentication and replay/idempotency controls.
  A webhook selects an approved repository and immutable commit, not an arbitrary URL.
- Fetch into isolated storage with approved destinations, time/size limits and
  restricted network access. Do not execute repository hooks, dependency install
  scripts, tests or builds merely to scan untrusted source.
- Report the scanned commit, ref, scanner/rule versions, coverage gaps and findings.
  A PR-status writeback is a separate optional permission from source read access.

## Security assurance and compliance readiness

The proposed assurance targets are SOC 2 and ISO/IEC 27001, pending scope agreement.
There is no certification or compliance claim for the current prototype.

The current portal has authenticated sessions, CSRF checks, server-side workspace
roles, TLS requirements for non-loopback use and encrypted provider credentials.
The local preview deliberately uses loopback development authentication. Its
500-entry local activity journal is not an immutable, independently retained audit
trail. App authorization, approval separation and hosted-source credentials need
their own controls and tests before a managed deployment.

Required evidence includes access reviews, change approvals, vulnerability and
patch management, secure development checks, incident response exercises, tested
backup restoration, monitoring, key management, vendor/data handling reviews and
retention policy. Establish ownership, operating procedures, evidence collection
and independent assessment. MFA/SSO, session revocation, tenant isolation and
external audit retention belong in the deployment acceptance criteria.

References:

- [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): least privilege, deny by default and checks on every request.
- [AICPA SOC 2 system description criteria](https://www.aicpa-cima.com/resources/download/get-description-criteria-for-your-organizations-soc-2-r-report): system scope and examination of service-organization controls.
- [ISO/IEC 27001:2022](https://www.iso.org/standard/27001): information security management and risk management requirements.
