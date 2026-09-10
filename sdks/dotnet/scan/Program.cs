using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;

try
{
    if (args.Length != 5) throw new InvalidOperationException("Expected project root, source inventory, SARIF, output and project name");
    var root = Path.GetFullPath(args[0]);
    var sources = File.ReadAllLines(args[1]).Distinct().Where(File.Exists)
        .Select(p => new { full = Path.GetFullPath(p), path = Path.GetRelativePath(root, p).Replace('\\', '/') })
        .Where(p => !p.path.StartsWith("../") && !Path.IsPathRooted(p.path) && p.path.EndsWith(".cs") && p.path.Length <= 512)
        .Where(p => !p.path.StartsWith("obj/") && !p.path.StartsWith("bin/"))
        .ToDictionary(p => p.full, p => new { p.path, language = "C#", lines = File.ReadLines(p.full).Count() });
    if (sources.Count > 20000) throw new InvalidOperationException("Source inventory exceeds portal limits");
    var includeSnippets = Environment.GetEnvironmentVariable("KIWIDEFENDER_SCAN_SNIPPETS") == "true";
    var findings = new List<object>();
    var available = File.Exists(args[2]);
    var time = available ? File.GetLastWriteTimeUtc(args[2]) : DateTime.UtcNow;
    if (available)
    {
        if (new FileInfo(args[2]).Length > 32 * 1024 * 1024) throw new InvalidOperationException("SARIF exceeds 32 MiB");
        var sarif = JsonNode.Parse(File.ReadAllText(args[2]))!;
        foreach (var run in sarif["runs"]!.AsArray())
        {
            var rules = (run?["tool"]?["driver"]?["rules"]?.AsArray() ?? new JsonArray())
                .Where(r => r?["id"] is not null).GroupBy(r => r!["id"]!.GetValue<string>()).ToDictionary(g => g.Key, g => g.First()!);
            foreach (var result in run?["results"]?.AsArray() ?? new JsonArray())
            {
                if (result?["suppressions"] is JsonArray suppressed && suppressed.Count > 0) continue;
                var id = result?["ruleId"]?.GetValue<string>() ?? "CS-unknown";
                var location = result?["locations"]?.AsArray().FirstOrDefault()?["physicalLocation"];
                var path = location?["artifactLocation"]?["uri"]?.GetValue<string>();
                if (path is null) continue;
                var full = Uri.TryCreate(path, UriKind.Absolute, out var uri) && uri.IsFile ? uri.LocalPath
                    : Path.GetFullPath(Uri.UnescapeDataString(path), root);
                if (!sources.TryGetValue(full, out var file)) continue;
                rules.TryGetValue(id, out var rule);
                var category = rule?["properties"]?["category"]?.GetValue<string>() ?? "";
                var security = category.Equals("Security", StringComparison.OrdinalIgnoreCase);
                var title = rule?["shortDescription"]?["text"]?.GetValue<string>() ?? "C# diagnostic " + id;
                // Diagnostic arguments can contain secrets; use the rule title instead.
                var line = location?["region"]?["startLine"]?.GetValue<int>() ?? 1;
                object? snippet = null;
                if (includeSnippets && line > 0 && line <= file.lines)
                {
                    var start = Math.Max(1, line - 2);
                    var context = File.ReadLines(full).Skip(start - 1).Take(5).Select(text =>
                        Regex.IsMatch(text, @"password|secret|token|api.?key|private.?key", RegexOptions.IgnoreCase)
                            ? "// [sensitive line redacted]" : text[..Math.Min(text.Length, 300)]);
                    snippet = new { start_line = start, text = string.Join("\n", context).Replace("\0", "").Replace("\u001b", "") };
                }
                findings.Add(new { category = security ? "security" : "maintainability", advisory = id,
                    severity = security ? "MEDIUM" : "LOW", severity_source = "Roslyn configured static analysis",
                    package = args[4], installed = "working-tree", title = title[..Math.Min(title.Length, 512)],
                    target = file.path + ":" + line, snippet });
            }
        }
    }
    if (findings.Count > 5000) throw new InvalidOperationException("Findings exceed portal limits; report not truncated");
    var report = new { format = "kiwidefender.scan/v1", source = "kiwidefender_code", artifact_type = "repository",
        artifact = "dotnet:" + args[4], scanner_version = "dotnet-sdk-0.1.0-preview.3", scanned_at = time,
        packages = 0, inventory = Array.Empty<object>(), coverage = available && sources.Count > 0 ? "partial" : "unavailable",
        tags = new { sdk = "dotnet", project = args[4] },
        warnings = new[] { "Build-time C# compiler and configured .NET analyzer diagnostics only; project suppressions apply. No dependency vulnerability matching or runtime reachability. Source context is included only when KIWIDEFENDER_SCAN_SNIPPETS=true." },
        findings, code = new { files = sources.Values.ToArray(), analyzers = new[] { new {
            name = "Roslyn / .NET analyzers", status = available ? "complete" : "unavailable",
            warning = available ? "Coverage follows this project's analyzer configuration and suppressions." : "Compiler SARIF unavailable; rebuild the project." } } } };
    var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
    if (bytes.Length > 8 * 1024 * 1024) throw new InvalidOperationException("Report exceeds 8 MiB");
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(args[3]))!);
    File.WriteAllBytes(args[3] + ".tmp", bytes); File.Move(args[3] + ".tmp", args[3], true);
    Console.WriteLine($"KiwiDefender: {sources.Count} source files, {findings.Count} diagnostics; report: {args[3]}");
    if (await KiwiDefender.ScanReporter.PublishAsync(bytes)) Console.WriteLine("KiwiDefender: scan accepted by portal");
    else Console.WriteLine("KiwiDefender: local scan ready; automatic upload starts when reporting credentials are configured at build time or application startup");
    return available ? 0 : 1;
}
catch (Exception error)
{
    // Avoid URLs, file contents and HTTP response bodies in build errors.
    Console.Error.WriteLine("KiwiDefender: scan/report failed (" + error.GetType().Name + "). Local report retained when generated.");
    return 1;
}
