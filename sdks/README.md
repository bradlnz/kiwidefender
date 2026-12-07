# KiwiDefender SDKs

Local application authorization packages. These are cooperative guards: the application
must supply verified identity, map trusted resource IDs, and honor each decision.
They do not run static analysis or sandbox untrusted code.

| Language | Package | Source and integration guide |
| --- | --- | --- |
| Go | Go module | [protection](../pkg/protection), [agent calls](../pkg/agentcall) |
| JavaScript / TypeScript | npm | [Node SDK](node) |
| Python | Python package | [Python SDK](python) |
| Ruby | Ruby gem | [Ruby SDK](ruby) |
| .NET / C# | NuGet `KiwiDefender` | [.NET SDK](dotnet) |
| Rust | Cargo `kiwidefender` | [Rust SDK](rust) |

The .NET and Rust packages are local previews, not published registry packages.
They provide policy activation, request/tool decisions, sync/async tool guards,
per-process rate limits and bounded local decision queues. Framework adapters and
telemetry export differ by language; follow each package's actual coverage.

## License

Licensed under the [Apache License 2.0](../LICENSE).
