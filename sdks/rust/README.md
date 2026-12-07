# KiwiDefender Rust SDK (Cargo)

Local preview crate using Serde and serde_json. It has not been published to
crates.io. Add a local dependency in your application's `Cargo.toml`:

```toml
[dependencies]
kiwidefender = { path = "/path/to/kiwidefender/sdks/rust" }
```

```rust,no_run
use kiwidefender::{Defender, Input, Principal};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let defender = Defender::new("my-app")?; // Share one instance per application process.
defender.activate(&std::fs::read("policy.json")?)?;
// Populate identity from verified application authentication.
let principal = Principal {
    tenant: "tenant-a".into(), subject: "alice".into(),
    scopes: vec!["tools:search".into()], expires_at: 2_000_000_000,
    agent: String::new(), credential: String::new(),
};
let input = Input {
    principal, target_tenant: "tenant-a".into(), operation: "tool.call".into(),
    action: "invoke".into(), resource: "workspace.search".into(),
};
let result = defender.guard(&input, || "protected operation result")?;
# let _ = result;
# Ok(())
# }
```

The trusted policy must allow the exact operation/action/resource and scope. See
the repository's `testdata/protection/conformance.json` for the version-1 JSON
shape. Activation validates bounded JSON, duplicate/unknown fields, integer
spelling, application, timestamps and increasing generation. It does not verify
signatures or fetch policies. Invalid updates preserve the last valid policy.

`decide(&Input)` supports HTTP or job admission at explicit application boundaries.
Honor `allowed` before doing work; missing/expired policies return 503, and invalid
or expired identities stay blocked even in observe mode. Observe mode admits policy
denials with `outcome == "would_block"`.

`guard` and runtime-independent `guard_async` force `tool.call` / `invoke`.
Denial returns `DeniedError` before invoking the callback. Async work must be passed
as a factory (`|| async { /* protected work */ }`); admission occurs when polled.
Share the thread-safe `Defender` via `Arc`. Create a fresh instance after fork.
There are no Axum/Actix adapters, automatic authentication, network exporters or
OS sandbox. Bind resource IDs to real operations in trusted application code.

Quotas and generations are process-local. Unchanged rate settings preserve existing
buckets across policy updates; process restart requires an externally trusted
policy floor if rollback protection is needed. `drain_events()` returns the bounded
queue of 1,024 decisions; `dropped_events()` counts overflow. Request bodies and
credentials are not queued.

```sh
cargo test --manifest-path sdks/rust/Cargo.toml
cargo package --manifest-path sdks/rust/Cargo.toml --allow-dirty
```

Tests use the repository's shared policy and decision fixtures plus concurrent
quota and sync/async admission checks. Packaging verifies the distributable crate;
`publish = false` prevents accidental registry publishing.

## License

Licensed under the [Apache License 2.0](LICENSE).
