# AI clients, plugins and skills

KiwiDefender's [OAuth MCP endpoint](mcp.md) supplies read-only security data.
The bundled plugin supplies two instruction-only skills: fleet investigation and
local repository audit review. It installs no hooks or background commands.
The repository and plugin remain private; use an authorized checkout.

## Install the skills

Run from the KiwiDefender checkout on the computer running your AI client:

```sh
python3 scripts/setup_ai.py --client both --user
python3 scripts/setup_ai.py --client both --user --apply
```

The first command previews paths; the second installs. Select `--client codex` or
`--client claude` for one client. For project-scoped skills, replace `--user` with
`--project /path/to/your/project`. Windows can use `py -3` instead of `python3`.
Identical installations are left in place; a different existing skill is never
overwritten. Review/remove an old copy explicitly before installing a changed one.

Codex discovers user skills in `~/.agents/skills`; Claude Code uses
`~/.claude/skills`. Start a new client session if the skills do not appear. These
paths belong to the client computer, which may differ from the Linux appliance.
See [Codex skill discovery](https://developers.openai.com/codex/skills/) and
[Claude Code skills](https://code.claude.com/docs/en/skills).

## Codex OAuth MCP

First configure the provider, audience, scope and local-user mappings in
[the MCP guide](mcp.md). Register a public OAuth client for Codex, then substitute
your actual resource URL and registered client ID:

```sh
codex mcp add kiwidefender --url https://security.example/mcp \
  --oauth-client-id YOUR_REGISTERED_CODEX_CLIENT_ID \
  --oauth-resource https://security.example/mcp
codex mcp login kiwidefender --scopes kiwidefender:read
codex mcp list
```

Use the redirect URI shown by your installed client when registering it with the
provider. OAuth tokens belong in the client's credential storage, not a checked-in
configuration, skill or shell command. Invoke `$kiwidefender-investigate` or
`$kiwidefender-code-audit` with a node/repository and your question. CLI flags above
were checked against the installed Codex client; use `codex mcp add --help` when
an older client rejects an option. [Official Codex MCP documentation](https://developers.openai.com/codex/mcp/).

## Claude Code OAuth MCP and plugin

Register a separate public OAuth client with the provider. Choose a free callback
port and register the exact `http://localhost:PORT/callback` URI. Example:

```sh
claude mcp add --transport http --scope user \
  --client-id YOUR_REGISTERED_CLAUDE_CLIENT_ID --callback-port 8765 \
  kiwidefender https://security.example/mcp
```

In Claude Code, run `/mcp` and authenticate KiwiDefender. Request the
`kiwidefender:read` scope and the configured resource audience. Provider/client
claim compatibility must pass the MCP validation checklist before enabling access.
[Official Claude Code MCP instructions](https://code.claude.com/docs/en/mcp).

Instead of copying skills, load the bundled private plugin for a session:

```sh
claude --plugin-dir /absolute/path/to/kiwidefender/integrations/kiwidefender
```

Invoke `/kiwidefender:kiwidefender-investigate` or
`/kiwidefender:kiwidefender-code-audit`. Do not install both the standalone skills
and the plugin unless duplicate skill entries are intentional. The directory
contains both Codex and Claude plugin manifests and one shared skill source; the
MCP connection is configured separately for your deployment URL. No marketplace
publication is required. [Claude plugin loading](https://code.claude.com/docs/en/plugins).

## Other MCP clients

Use a client supporting remote HTTP MCP 2025-11-25, OAuth discovery and
authorization code with PKCE. Configure the public `/mcp` URL and a provider-issued
client ID, authenticate and verify that `fleet_status` and `search_fleet` appear.
Clients limited to stdio or static bearer tokens are not this integration's target.
Do not reuse collector/appliance credentials. Compatibility with clients other
than those checked locally remains unvalidated.

## Verify and troubleshoot

1. Ask for `fleet_status`; confirm expected appliances and storage health.
2. Search one known node with `kind=finding` and a small `limit`.
3. Confirm the skill cites node, artifact and scan time and explains coverage.
4. Disable the mapped user or revoke the OAuth token; the next request must fail.

A 401 indicates missing/invalid audience, issuer, expiry or token. A 403 indicates
scope, user mapping, disabled user or origin restrictions. A 503 means introspection
could not be completed. Fix provider configuration rather than switching MCP to
local-development authentication. AI-client consumption of MCP and agent-call
telemetry export are separate features; see [agent telemetry](agent-telemetry.md).
