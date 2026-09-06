# KiwiDefender inline Node preview

An unpublished, dependency-free in-process policy guard with a Node core /
Express-compatible middleware interface. See [the contract](../../docs/inline-protection.md)
for guarantees, policy format, tests and limits. Nothing is enabled by installing
or importing this module alone. Existing authentication/authorization is required.

## Integration pattern (application-specific auth and handlers required)

```js
import {readFileSync} from 'node:fs';
import {Defender, DeniedError} from './sdks/node/index.mjs';

const defender = new Defender('my-app');
// Provision a current policy through trusted deployment configuration.
defender.activate(readFileSync('/etc/my-app/kiwidefender-policy.json', 'utf8'));

// Express example: authenticate and authorize must be your existing, validated
// middleware. req.auth is server-owned state, NOT copied unverified from headers.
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

The SDK supplies http.request and the actual HTTP method itself. On denial it
ends the response without calling readReport. Guard every sensitive route;
protect background jobs/streams separately. The sample does not implement your
identity validation, Express app, object ownership checks, or report handler.
Do not replace them with an unverified X-Agent-ID or tenant header.

For agent tool dispatch, use a trusted tool registry and validate arguments first:

```js
try {
  const result = await defender.guard({
    principal: validatedCurrentPrincipal,
    target_tenant: authorizedWorkspace.tenant,
    resource: 'workspace.search'
  }, () => searchAuthorizedWorkspace(validatedArguments));
} catch (error) {
  if (error instanceof DeniedError) {
    // End this protected action. Do NOT retry through an unguarded fallback.
    throw error;
  }
  throw error;
}
```

Guard evaluates again immediately before invoking the callback. It does not inspect
or sandbox the callback and is not a child_process wrapper. An initial allowed
request is not permission for every subsequent tool. Installed local revocations
apply to subsequent checks, not already-running callbacks. AI/portal availability
is never queried on this execution path.

Only trusted administrative code may call activate with a higher-generation,
unexpired policy. No public policy-update endpoint, signed distribution protocol,
or portal editor is implemented here. Drain the bounded drainEvents queue in
your own non-blocking telemetry task and monitor droppedEvents; this minimal queue
contains decision/reason/generation metadata, not raw identity or request content.

## Tests

From the repository root:

```sh
node --test sdks/node/test.mjs
```

The harness uses a real local Node HTTP server and synthetic identity fixtures.
It does not contact a provider, terminate processes, or scan another host. The
package is private to prevent accidental npm publication; it is not a released SDK.
Body inspection and the binary scanner adapter are currently Go-only, as described
in [payload inspection](../../docs/payload-inspection.md).
