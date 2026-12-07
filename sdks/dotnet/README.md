# KiwiDefender .NET SDK (NuGet)

Local preview for .NET 8+. No runtime package dependencies. Build and install from
this checkout; the package has not been published to nuget.org:

```sh
dotnet pack sdks/dotnet/KiwiDefender.csproj -c Release -o dist/nuget
# Run in the consuming project, using the absolute path to this checkout's feed:
dotnet add package KiwiDefender --version 0.1.0-preview.3 --source /path/to/kiwidefender/dist/nuget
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

## Automatic C# scans

Installing the package enables compiler/.NET analyzers during normal `dotnet build`
and `dotnet publish`. The build writes `kiwidefender.scan.json`, includes it in
publish output, and generates a startup hook that reports it asynchronously.
No source tree or analysis engine is required in the deployed application.

Configure reporting once, independently of runtime enforcement policy:

- `KIWIDEFENDER_SCAN_ENDPOINT`: HTTPS ingest URL ending in `/v1/scans`.
- `KIWIDEFENDER_SCAN_TOKEN_FILE`: private file containing a dedicated ingest token.
- `KIWIDEFENDER_SCAN_CA_FILE`: optional PEM trust root for private CA deployments.

With credentials available during the build, the report uploads immediately.
With credentials mounted in the application, startup uploads the bundled report
in a background task, retrying twice at 30-second intervals. Failure leaves the
report on disk and does not stop the application. Configure the same identity
across replicas: identical build reports are safe to submit repeatedly.
Never bake the token into the package, image, report, or command line.

The report includes relative C# filenames, line counts and diagnostic rule titles,
excluding source by default and always omitting diagnostic arguments. It describes
configured Roslyn/.NET rules, including project suppressions, as partial coverage;
it does not claim dependency-vulnerability matching or runtime reachability.
Linked source outside the project and generated source are excluded. Incremental
builds retain the compiler report's original time; use `dotnet build -t:Rebuild`
for fresh analysis. Analysis is per project, not every project in a repository.

Use `-p:KiwiDefenderScan=false` to opt out at build time, or omit the reporting
endpoint to retain reports locally. `AnalysisMode` defaults to `All` unless the
project sets it; compiler SARIF output is directed to `obj/.../kiwidefender.sarif`.
The portal must support C# build report ingestion.

Run `bash sdks/dotnet/tests/scan.sh` with .NET 10 to verify automatic scanning,
a known security diagnostic, metadata-only reporting, incremental builds and opt-out.

Set `KIWIDEFENDER_SCAN_SNIPPETS=true` during the build to include up to five source lines per finding (300 characters per line). Lines mentioning common credential names are redacted; this is not a complete secret detector. Enable only for source you intend to share with portal readers. Snippets are loaded on demand in finding details and are excluded from AI explanation payloads.

## License

Licensed under the [Apache License 2.0](LICENSE).
