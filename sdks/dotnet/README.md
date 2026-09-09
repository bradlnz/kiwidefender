# KiwiDefender .NET SDK (NuGet)

Local preview for .NET 8+. No runtime package dependencies. Build and install from
this checkout; the package has not been published to nuget.org:

```sh
dotnet pack sdks/dotnet/KiwiDefender.csproj -c Release -o dist/nuget
# Run in the consuming project, using the absolute path to this checkout's feed:
dotnet add package KiwiDefender --version 0.1.0-preview.1 --source /path/to/kiwidefender/dist/nuget
```

```csharp
using KiwiDefender;

var defender = new Defender("my-app"); // One instance per application process.
defender.Activate(File.ReadAllBytes("policy.json")); // Trusted local policy, application=my-app.

// Populate these values from verified application authentication.
var principal = new Principal("tenant-a", "alice", new[] { "tools:search" },
    DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds());
var input = new Input(principal, "tenant-a", "tool.call", "invoke", "workspace.search");
var result = defender.Guard(input, () => "protected operation result");
```

The policy must allow the exact operation/action/resource and scope. See the
repository's `testdata/protection/conformance.json` for the version-1 JSON shape.
Load policies from a trusted channel; activation validates structure and a strictly
increasing generation, not a cryptographic signature. Invalid updates retain the
last valid policy. No policy or an expired policy returns 503; invalid/expired
identity stays blocked even in observe mode. Observe mode admits policy denials
with `Outcome == "would_block"`.

`Decide(Input)` admits HTTP requests or jobs at an application-defined boundary;
check `Allowed` before executing and map `Status`/`RetryAfter` to the response.
`Guard` and `GuardAsync` force `tool.call` / `invoke`, and throw `DeniedException`
before invoking the callback on denial. Pass an unevaluated callback to
`GuardAsync(input, cancellationToken => OperationAsync(cancellationToken), token)`.
ASP.NET middleware, automatic authentication, telemetry transport and OS sandboxing
are not included. Bind resource IDs to actual operations in trusted application code.

Rate buckets are shared by tenant/subject within this instance, bounded by policy,
and preserved across updates with unchanged rate settings. Generations and quotas
are process-local; applications needing restart rollback prevention or distributed
quotas must enforce those externally. `DrainEvents()` returns at most 1,024 recent
decisions; `DroppedEvents` counts overflow. It never queues request bodies or tokens.

Run the shared conformance and admission checks (.NET 10 SDK/runtime for the test
runner; the package itself targets .NET 8):

```sh
dotnet run --project sdks/dotnet/tests/Conformance.csproj
```
