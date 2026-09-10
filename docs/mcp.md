# OAuth MCP

KiwiDefender exposes optional MCP investigation and scoped finding-update tools over HTTP at `/mcp`, using
protocol version **2025-11-25**, JSON responses and no server-initiated stream.
The endpoint is disabled unless `--mcp-config` is supplied. Browser development
login, collector tokens and appliance tokens cannot authenticate MCP requests.

## Configure the authorization provider

Use a self-hosted OAuth provider with authorization-code grants, PKCE S256,
consent, refresh/revocation and OAuth or OIDC discovery. Register each MCP client
with its exact callback URI and require PKCE. Disable password and implicit grants.
Client registration happens in that provider; KiwiDefender does not accept dynamic
registration or issue tokens itself.

Create a confidential resource-server client permitted to introspect tokens using
HTTP Basic authentication. Configure issued tokens and introspection responses with:

- `active: true`, `sub`, `iss`, future Unix `exp`, and optional `nbf`.
- `aud` containing the exact public resource URL, such as `https://security.example/mcp`.
- `scope` including `kiwidefender:read`.

The endpoint requires these claims even when a provider normally omits optional
introspection fields. Configure the provider's audience/claim mapping accordingly.
Its issuer and introspection endpoint must use trusted HTTPS certificates. For a
private CA, install that CA into the portal service's system trust store.

## Configure KiwiDefender

Create an account under **Users** for each person who should access MCP. Viewer is
sufficient. Map stable issuer subjects to those account names explicitly; never
map an unverified client-supplied username or email to an administrator.

Save this JSON outside the state/events directories, owned by the portal service
user with mode `0600` and a private parent directory:

```json
{
  "resource": "https://security.example/mcp",
  "issuer": "https://identity.example/your-issuer",
  "introspection_endpoint": "https://identity.example/your-introspection-endpoint",
  "client_id": "kiwidefender-resource",
  "client_secret": "replace-with-the-resource-client-secret",
  "subjects": {
    "stable-provider-subject-id": "existing-viewer-username"
  },
  "allowed_origins": []
}
```

Add `--mcp-config=/private/path/mcp.json` to the existing portal command. Restart
after configuration changes. Preserve all existing storage, authentication and
ingestion settings. The public resource path is `/mcp`.

Use a TLS reverse proxy on the portal host to expose only `/mcp` and
`/.well-known/oauth-protected-resource/mcp` (optionally also the root metadata
path) to the local listener. Preserve the public `Host` header and `Authorization`
header. Do not expose the browser portal or appliance ingestion paths through this
proxy. Plain HTTP is accepted only from a literal loopback peer behind that proxy.
Never log Authorization headers, token requests or introspection bodies.

For browser-based MCP clients, add their exact HTTPS origins to `allowed_origins`.
Native/server-side clients normally send no Origin header. Wildcards are rejected.

## Connect a client

Add `https://security.example/mcp` as a remote HTTP MCP server in the client and
provide its pre-registered OAuth client ID if prompted. It discovers the provider
from `WWW-Authenticate` and protected-resource metadata, signs in through the
provider and requests the resource URL and `kiwidefender:read` scope. The provider
owns consent and the PKCE exchange; no provider key is entered into the portal.

| Tool | Data |
| --- | --- |
| `fleet_status` | Storage health, connected/stale appliances and retention caveat |
| `running_code` | Fresh process identity, executable hash and available Go build metadata (appliance and limit filters) |
| `triage_finding` | Operator/admin with `kiwidefender:write`: update a finding status, with actor audit |
| `search_fleet` | Findings, scan summaries, packages, patch changes, process/container events and agent calls |

Search accepts `q`, `kind`, `appliance`, `tag`, `severity`, `status`, `from`, `to`,
`offset` and `limit` (1–100). Example arguments:

```json
{"kind":"finding","appliance":"edge-01","severity":"HIGH","limit":25}
```

Every authenticated request introspects the token, validates issuer/audience/expiry
and scope, and checks the mapped user's current role and disabled state. Provider
outage fails closed. No browser session or token cache bypasses revocation. Up to
eight concurrent requests are admitted; request bodies and query results are bounded.
Write access additionally requires `kiwidefender:write` and an operator/admin account.
Read-only tokens never gain write access from an admin mapping alone. `triage_finding`
accepts an `id` and a status (`open`, `investigating`, `accepted_risk`, `resolved`);
it changes review state, not installed software. The actor is recorded with the
change. Native scheduled OS upgrades are configured separately; MCP does not expose
arbitrary shell execution. Collected text remains untrusted evidence.

Search `kind=security.indicator` for OS/ingress intrusion indicators. See
[runtime security](runtime-security.md) for coverage and scheduled updates.

## Validation

`go test -race ./internal/portal -run TestMCPOAuthAndReadOnlyTools` uses a disposable
TLS introspection server. It checks discovery, tool results, user disablement,
expiry, issuer, audience, scope, origin restrictions, provider outage and read-only
behavior. A real provider and client sign-in remain a private release gate until
their configuration is available and the end-to-end flow has been exercised.

Contracts: [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization),
[HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
