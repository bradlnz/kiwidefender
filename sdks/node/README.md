# @kiwidefender/node

Licensed under [Apache-2.0](LICENSE). Registry publication remains disabled during preview validation.

**Local request and tool authorization for Node.js.** A versioned npm package with
ES module and CommonJS entry points, TypeScript declarations, and no runtime dependencies.

> **Private preview — 0.1.0-preview.1.** This archive is installable with npm, but
> has not been published to a registry. `private: true` prevents accidental publication;
> it does not mean a private npm registry package already exists. The proposed
> `@kiwidefender` registry scope has not been verified or reserved by this change.

Installing or importing the package does not enable enforcement. Explicitly wire
its middleware and tool guards into the application, after verified authentication
and object-level authorization. No requests to the portal, an AI model, or a cloud
service occur on its decision path.

## Install the verified archive

Get the `.tgz` and `SHA256SUMS` from the CI artifact or build them from a
trusted checkout. Compare the checksum using a trusted copy of the checksum file.
Then, from the consuming application:

```sh
npm install --save-exact /absolute/path/kiwidefender-node-0.1.0-preview.1.tgz
```

No registry account, install hook, compiler, native extension or runtime dependency
is needed to install this archive. The application's package lock will record the
local archive path and integrity. For team/CI installs, keep the archive at a stable,
access-controlled location, or provision a private registry separately; a local
path on one developer's laptop is not a team distribution mechanism.

ES modules:

```js
import { Defender, DeniedError } from '@kiwidefender/node';
```

CommonJS:

```js
const { Defender, DeniedError } = require('@kiwidefender/node');
```

Both entry points load the **same classes and implementation**, so `instanceof
DeniedError` works across mixed module consumers. Only the root public entry point
is exported. The package targets Node 22 and 24; use a currently patched runtime.
TypeScript declarations cover NodeNext/Node16 resolution without requiring
`@types/node` in applications that only use the policy engine.

## Request middleware

The following is an integration pattern: `app`, `authenticate`,
`authorizeReportRead`, `readReport`, and the server-owned request properties must
come from your application. The SDK does not implement their authentication or
resource-ownership logic.

```js
import { readFileSync } from 'node:fs';
import { Defender } from '@kiwidefender/node';

const defender = new Defender('my-app');
defender.activate(readFileSync('/etc/my-app/kiwidefender-policy.json', 'utf8'));

app.get('/reports/:id', authenticate, authorizeReportRead,
  defender.middleware(req => ({
    principal: {
      tenant: req.auth.tenant,
      subject: req.auth.subject,
      agent: req.auth.agentID,
      credential: req.auth.credentialID,
      expires_at: req.auth.expiresAtEpochSeconds,
      scopes: req.auth.effectiveScopes
    },
    target_tenant: req.authorizedReport.tenant,
    resource: 'reports.read'
  })),
  readReport
);
```

The SDK uses the actual server request method and supplies `http.request` itself.
A denied or unavailable decision ends the response without calling `readReport`.
Malformed/missing identity and unavailable policies remain fail-closed in observe
mode. Rate limits and revocations are process-local, not fleet-wide controls.

Install before business handlers and before body parsers when authentication can
safely run first. Authentication that needs a body must apply its own bounds. This
package does **not** inspect that body. Cover every protected route explicitly;
unprotected routes are not changed. Express 5 integration tests use the real
framework. Node core servers should handle a rejected middleware promise:

```js
server.on('request', (req, res) => {
  protectedMiddleware(req, res, () => handleAuthorizedRequest(req, res))
    .catch(() => res.destroy());
});
```

`protectedMiddleware` and the business handler above are application-provided.
For TypeScript, pass your real request type (including verified auth properties):
`defender.middleware<MyAuthenticatedRequest>(req => resolveVerifiedContext(req))`.
Do not infer identity, scopes or target tenancy from unverified headers, query
strings, body properties, agent names or model output.

## Tool and worker guards

Bind tool IDs to trusted callbacks and validate arguments/targets before invoking
the guard. Resolve fresh authority for background work; do not reuse an expired
request's credentials or assume an earlier admitted request approves every tool.

```js
import { DeniedError } from '@kiwidefender/node';

try {
  const result = await defender.guard({
    principal: validatedCurrentPrincipal,
    target_tenant: authorizedWorkspace.tenant,
    resource: 'workspace.search'
  }, () => searchAuthorizedWorkspace(validatedArguments));
} catch (error) {
  if (error instanceof DeniedError) {
    // End the action. Never retry through an unguarded fallback.
    recordRedactedDecision(error.decision);
  }
  throw error;
}
```

The callback is not invoked on a denial. Sync and async callback return types are
preserved. There is no await, telemetry callback or network lookup between the
local decision and invocation. Revocations affect subsequent checks, not work
already admitted. The wrapper does not inspect, cancel or sandbox the callback.

## Policy contract

`activate` accepts **raw JSON text**, rejects duplicate decoded keys, and validates
all fields before replacing the current policy. Plain integer tokens are required
for numeric policy values; fractional/exponent spellings are rejected. Invalid
updates preserve the existing generation, revocations and rate budget. Generation
must increase within this process. Reconstruct state explicitly after restarts.

The following shape illustrates a policy; provision actual validity timestamps
through trusted administration. `not_before`, `expires_at` and principal expiry
use **Unix seconds**, not JavaScript milliseconds. The example timestamps below
are placeholders and are not a current deployable policy.

```json
{
  "version": 1,
  "application": "my-app",
  "generation": 1,
  "not_before": 1700000000,
  "expires_at": 1700003600,
  "mode": "enforce",
  "blocked": [],
  "rules": [
    {"id":"reports-read","effect":"allow","operation":"http.request","action":"GET","resource":"reports.read","scope":"reports:read"},
    {"id":"workspace-search","effect":"allow","operation":"tool.call","action":"invoke","resource":"workspace.search","scope":"tools:search"}
  ],
  "rate": {"limit":100,"window_seconds":60,"max_subjects":1000}
}
```

Only trusted administrative code should activate policies. There are no signatures,
remote delivery, persisted replay floors, automatic JWT verification, or portal
policy editor in this package. Policy parsing is not request-payload scanning.

`decide(input)` returns `allowed`, HTTP `status`, `outcome`, `reason`, `generation`,
and optional `rule_id`/`retry_after`. The bounded 1,024-entry `drainEvents()` queue
contains decision metadata, not request bodies, credentials or subject identity.
Monitor `droppedEvents`; queue overflow does not turn a deny into an allow. Draining
is destructive and is not durable export. Integrate your own non-blocking telemetry.

## Build and verify

From a trusted repository checkout, with Node/npm and TypeScript on PATH:

```sh
npm ci --ignore-scripts --offline --prefix sdks/node
npm test --prefix sdks/node
node scripts/npm_package_smoke.mjs
```

The verifier packs twice, compares archive checksums, checks the exact file allowlist,
installs the tarball offline into a temporary project, compares installed bytes,
runs both module systems through shared policy fixtures, and compiles positive and
negative TypeScript consumers. Output goes to `dist/npm/`. Tests and fixtures are
not bundled in the installed SDK. Development scripts in `package.json` are intended
for the repository checkout, not to run inside the installed dependency.

The Node package CI workflow additionally provisions separately pinned test tooling
and runs real Express tests against the **installed archive**, never a source alias.
Resolved test-tool lockfiles and test output accompany the artifact. Express and
the compiler are test dependencies only, not SDK runtime dependencies.

## Scope and distribution boundaries

This package authorizes covered requests and tool call sites. It does **not** include
Node payload/binary inspection, OWASP CRS, a child-process runner, automatic process
interception, OS/Kubernetes enforcement, automatic async identity propagation,
signed policy delivery, durable quarantine or portal policy administration. A direct
runtime call or compromised application can bypass cooperative wrappers.

The source repository is public; registry publication remains disabled. This archive is unsigned; checksums detect
changes but do not establish publisher identity. `npm publish` is deliberately
disabled and no automatic publishing workflow exists. A later reviewed registry
release needs confirmed scope ownership, chosen private feed, credentials/trusted
publisher configuration and explicit visibility approval. Merely setting
`publishConfig.access` does not provision a registry or grant access to it.

Full implementation contract and wider roadmap (repository access required):
[policy semantics](https://github.com/bradlnz/kiwidefender/blob/main/docs/inline-protection.md),
[payload-inspection limits](https://github.com/bradlnz/kiwidefender/blob/main/docs/payload-inspection.md),
[Issue #6](https://github.com/bradlnz/kiwidefender/issues/6).
