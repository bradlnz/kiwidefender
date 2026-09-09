using System.Text.Json;
using System.Text.Json.Serialization;

namespace KiwiDefender;

public sealed record Principal
{
    public string Tenant { get; }
    public string Subject { get; }
    public IReadOnlyList<string> Scopes { get; }
    public long ExpiresAt { get; }
    public string Agent { get; }
    public string Credential { get; }

    // Identity must come from verified application authentication, never request/model claims.
    [JsonConstructor]
    public Principal(string tenant, string subject, IReadOnlyList<string>? scopes, long expiresAt,
        string agent = "", string credential = "")
    {
        Tenant = tenant; Subject = subject; ExpiresAt = expiresAt; Agent = agent; Credential = credential;
        Scopes = Array.AsReadOnly((scopes ?? Array.Empty<string>()).Take(65).ToArray());
    }
}

public sealed record Input(Principal? Principal, string TargetTenant, string Operation, string Action, string Resource);
public sealed record Decision(bool Allowed = false, int Status = 503, string Outcome = "unavailable",
    string Reason = "policy_unavailable", long Generation = 0, string RuleId = "", long RetryAfter = 0);
public sealed class ConfigurationException : Exception
{
    public ConfigurationException() : base("Invalid KiwiDefender policy or configuration") { }
}
public sealed class DeniedException : Exception
{
    public Decision Decision { get; }
    public DeniedException(Decision decision) : base("KiwiDefender denied protected operation") => Decision = decision;
}

public sealed class Defender
{
    public const int MaxPolicyBytes = 256 * 1024;
    private const long MaxInteger = 9_007_199_254_740_991;
    private readonly object gate = new();
    private readonly string application;
    private readonly Func<long> clock;
    private readonly int processId = Environment.ProcessId;
    private Policy? active;
    private readonly Dictionary<(string Tenant, string Subject), (long Start, int Count)> buckets = new();
    private readonly Queue<Decision> events = new();
    private long dropped;
    private sealed record Rate(int Limit, long Window, int MaxSubjects);
    private sealed record Rule(string Id, string Effect, string Operation, string Action, string Resource, string Scope);
    private sealed record Policy(long Generation, long NotBefore, long ExpiresAt, string Mode, Rate Rate,
        HashSet<(string Tenant, string Kind, string Id)> Blocked, Rule[] Rules);

    public Defender(string application, Func<long>? clock = null)
    {
        if (!Label(application)) throw new ConfigurationException();
        this.application = application;
        this.clock = clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

    private static bool Label(string? value) => value is { Length: > 0 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || "_.:/@-".Contains(c));
    private static bool Operation(string value) => value is "http.request" or "tool.call";
    private static JsonElement Field(JsonElement value, string name) => value.TryGetProperty(name, out var item) ? item : default;
    private static string Text(JsonElement value, string name) => Field(value, name).ValueKind is JsonValueKind.Null or JsonValueKind.Undefined ? "" : Field(value, name).GetString()!;
    private static long Integer(JsonElement value, string name, long maximum = MaxInteger)
    {
        var n = value.GetProperty(name).GetInt64();
        if (n < 1 || n > maximum) throw new ConfigurationException();
        return n;
    }
    private static void Fields(JsonElement value, params string[] allowed)
    {
        foreach (var p in value.EnumerateObject()) if (!allowed.Contains(p.Name, StringComparer.Ordinal)) throw new ConfigurationException();
    }
    private static JsonElement[] Items(JsonElement value, string name, int limit)
    {
        var field = Field(value, name);
        if (field.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return [];
        if (field.GetArrayLength() > limit) throw new ConfigurationException();
        return field.EnumerateArray().ToArray();
    }
    private static void ValidateJson(JsonElement value, int depth, ref int tokens)
    {
        if (depth > 16 || ++tokens > 65536) throw new ConfigurationException();
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in value.EnumerateObject())
            {
                if (++tokens > 65536 || !names.Add(p.Name)) throw new ConfigurationException();
                ValidateJson(p.Value, depth + 1, ref tokens);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray()) ValidateJson(child, depth + 1, ref tokens);
        else if (value.ValueKind == JsonValueKind.Number && value.GetRawText().IndexOfAny(['.', 'e', 'E']) >= 0)
            throw new ConfigurationException();
    }

    public void Activate(ReadOnlyMemory<byte> raw)
    {
        if (Environment.ProcessId != processId || raw.Length > MaxPolicyBytes) throw new ConfigurationException();
        Policy next;
        try
        {
            using var document = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 17 });
            var p = document.RootElement;
            int tokens = 0;
            ValidateJson(p, 0, ref tokens);
            Fields(p, "version", "application", "generation", "not_before", "expires_at", "mode", "blocked", "rules", "rate");
            if (Integer(p, "version", 1) != 1 || Text(p, "application") != application || Text(p, "mode") is not ("enforce" or "observe")) throw new ConfigurationException();
            long generation = Integer(p, "generation"), start = Integer(p, "not_before"), end = Integer(p, "expires_at");
            if (end <= start) throw new ConfigurationException();
            var r = p.GetProperty("rate");
            Fields(r, "limit", "window_seconds", "max_subjects");
            var rate = new Rate((int)Integer(r, "limit", 1_000_000), Integer(r, "window_seconds", 3600), (int)Integer(r, "max_subjects", 10000));
            var blocked = new HashSet<(string, string, string)>();
            foreach (var b in Items(p, "blocked", 4096))
            {
                Fields(b, "tenant", "kind", "id");
                string tenant = Text(b, "tenant"), kind = Text(b, "kind"), id = Text(b, "id");
                if (!Label(tenant) || !Label(id) || kind is not ("subject" or "agent" or "credential") || !blocked.Add((tenant, kind, id))) throw new ConfigurationException();
            }
            var ids = new HashSet<string>();
            var rules = new List<Rule>();
            foreach (var item in Items(p, "rules", 1024))
            {
                Fields(item, "id", "effect", "operation", "action", "resource", "scope");
                var rule = new Rule(Text(item, "id"), Text(item, "effect"), Text(item, "operation"), Text(item, "action"), Text(item, "resource"), Text(item, "scope"));
                if (!Label(rule.Id) || !ids.Add(rule.Id) || !Operation(rule.Operation) || !Label(rule.Action) || !Label(rule.Resource) ||
                    rule.Effect is not ("allow" or "deny") || (rule.Effect == "allow" && !Label(rule.Scope)) || (rule.Effect == "deny" && rule.Scope != "")) throw new ConfigurationException();
                rules.Add(rule);
            }
            next = new Policy(generation, start, end, Text(p, "mode"), rate, blocked, rules.ToArray());
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or OverflowException or ArgumentException)
        { throw new ConfigurationException(); }
        lock (gate)
        {
            long now;
            try { now = clock(); } catch { throw new ConfigurationException(); }
            if (now < next.NotBefore || now >= next.ExpiresAt || (active != null && next.Generation <= active.Generation)) throw new ConfigurationException();
            if (active != null && active.Rate != next.Rate) buckets.Clear();
            active = next;
        }
    }

    public Decision Decide(Input input)
    {
        if (Environment.ProcessId != processId) return new(Reason: "worker_reinitialization_required");
        lock (gate)
        {
            var d = Evaluate(input);
            if (events.Count < 1024) events.Enqueue(d); else if (dropped < long.MaxValue) dropped++;
            return d;
        }
    }
    private Decision Evaluate(Input input)
    {
        var p = active;
        if (p == null) return new();
        var unavailable = new Decision(Generation: p.Generation);
        long now;
        try { now = clock(); } catch { return unavailable; }
        if (now < p.NotBefore || now >= p.ExpiresAt) return unavailable;
        var identity = input?.Principal;
        if (identity == null || !Label(identity.Tenant) || !Label(identity.Subject) || (!string.IsNullOrEmpty(identity.Agent) && !Label(identity.Agent)) ||
            (!string.IsNullOrEmpty(identity.Credential) && !Label(identity.Credential)) || identity.Scopes.Count > 64 || identity.Scopes.Any(s => !Label(s)))
            return new(Status: 401, Outcome: "blocked", Reason: "identity_required", Generation: p.Generation);
        if (identity.ExpiresAt < 1 || identity.ExpiresAt > MaxInteger || now >= identity.ExpiresAt)
            return new(Status: 401, Outcome: "blocked", Reason: "identity_expired", Generation: p.Generation);
        if (!Operation(input!.Operation) || !Label(input.Action) || !Label(input.Resource) || !Label(input.TargetTenant))
            return new(Status: 403, Outcome: "blocked", Reason: "invalid_operation", Generation: p.Generation);
        Decision Deny(string reason, string rule = "", int status = 403, long retry = 0) => p.Mode == "observe"
            ? new(true, 200, "would_block", reason, p.Generation, rule)
            : new(false, status, "blocked", reason, p.Generation, rule, retry);
        if (input.TargetTenant != identity.Tenant) return Deny("tenant_mismatch");
        foreach (var (kind, id) in new[] { ("subject", identity.Subject), ("agent", identity.Agent), ("credential", identity.Credential) })
            if (p.Blocked.Contains((identity.Tenant, kind, id))) return Deny("identity_blocked");
        string allow = "";
        foreach (var rule in p.Rules)
        {
            if (rule.Operation != input.Operation || rule.Action != input.Action || rule.Resource != input.Resource) continue;
            if (rule.Effect == "deny") return Deny("rule_denied", rule.Id);
            if (allow == "" && identity.Scopes.Contains(rule.Scope)) allow = rule.Id;
        }
        if (allow == "") return Deny("no_matching_allow");
        var key = (identity.Tenant, identity.Subject);
        bool exists = buckets.TryGetValue(key, out var bucket);
        if (!exists && buckets.Count >= p.Rate.MaxSubjects)
        {
            foreach (var old in buckets.Where(b => now >= b.Value.Start + p.Rate.Window).Select(b => b.Key).ToArray()) buckets.Remove(old);
            if (buckets.Count >= p.Rate.MaxSubjects) return unavailable with { Reason = "limiter_capacity" };
        }
        if (!exists || now >= bucket.Start + p.Rate.Window) bucket = (now, 0);
        if (now < bucket.Start) return unavailable with { Reason = "clock_regressed" };
        if (bucket.Count >= p.Rate.Limit) return Deny("rate_limited", status: 429, retry: bucket.Start + p.Rate.Window - now);
        buckets[key] = (bucket.Start, bucket.Count + 1);
        return new(true, 200, "allowed", "rule_allowed", p.Generation, allow);
    }
    public T Guard<T>(Input input, Func<T> action)
    {
        ArgumentNullException.ThrowIfNull(action);
        var decision = Decide(input with { Operation = "tool.call", Action = "invoke" });
        if (!decision.Allowed) throw new DeniedException(decision);
        return action();
    }
    public async Task<T> GuardAsync<T>(Input input, Func<CancellationToken, Task<T>> action, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        cancellationToken.ThrowIfCancellationRequested();
        var decision = Decide(input with { Operation = "tool.call", Action = "invoke" });
        if (!decision.Allowed) throw new DeniedException(decision);
        cancellationToken.ThrowIfCancellationRequested();
        return await action(cancellationToken).ConfigureAwait(false);
    }
    public IReadOnlyList<Decision> DrainEvents()
    {
        if (Environment.ProcessId != processId) return Array.Empty<Decision>();
        lock (gate) { var result = events.ToArray(); events.Clear(); return result; }
    }
    public long DroppedEvents { get { if (Environment.ProcessId != processId) return 0; lock (gate) return dropped; } }
}
