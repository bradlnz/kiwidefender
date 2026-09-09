using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using KiwiDefender;

static void Check(bool value, string name) { if (!value) throw new Exception(name); }
static void Rejected(Action action, string name)
{
    try { action(); } catch (ConfigurationException) { return; }
    throw new Exception(name);
}
var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
using var fixture = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures/conformance.json")));
var policy = Encoding.UTF8.GetBytes(fixture.RootElement.GetProperty("policy").GetRawText());
var cases = fixture.RootElement.GetProperty("cases").EnumerateArray().ToArray();
Input InputAt(int i) => cases[i].GetProperty("input").Deserialize<Input>(options)!;
var defender = new Defender("test-app", () => 1700000000);
Check(defender.Decide(InputAt(0)).Status == 503, "fail closed before activation");
defender.Activate(policy);
foreach (var test in cases)
{
    var result = defender.Decide(test.GetProperty("input").Deserialize<Input>(options)!);
    Check(result.Status == test.GetProperty("status").GetInt32() && result.Reason == test.GetProperty("reason").GetString(), test.GetProperty("name").GetString()!);
}
using var raw = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "fixtures/policy-json.json")));
foreach (var test in raw.RootElement.GetProperty("cases").EnumerateArray())
{
    var d = new Defender("test-app", () => 1700000000);
    d.Activate(policy);
    var json = Encoding.UTF8.GetBytes(test.GetProperty("json").GetString()!);
    bool valid = test.GetProperty("valid").GetBoolean();
    if (valid) d.Activate(json); else Rejected(() => d.Activate(json), test.GetProperty("name").GetString()!);
    Check(d.Decide(InputAt(0)).Generation == (valid ? 2 : 1), "invalid update preserves last policy");
}
var observe = JsonNode.Parse(policy)!;
observe["mode"] = "observe";
observe["generation"] = 2;
defender.Activate(Encoding.UTF8.GetBytes(observe.ToJsonString()));
Check(defender.Decide(InputAt(4)) is { Allowed: true, Outcome: "would_block" }, "observe policy denial");
Check(defender.Decide(InputAt(12)).Status == 401 && defender.Decide(InputAt(14)).Status == 403, "observe validates identity and operation");
var quota = JsonNode.Parse(policy)!;
quota["rate"]!["limit"] = 2;
var limited = new Defender("test-app", () => 1700000000);
limited.Activate(Encoding.UTF8.GetBytes(quota.ToJsonString()));
int admitted = 0;
Parallel.For(0, 100, _ => { if (limited.Decide(InputAt(0)).Allowed) Interlocked.Increment(ref admitted); });
Check(admitted == 2, "concurrent quota admission");
quota["generation"] = 2;
limited.Activate(Encoding.UTF8.GetBytes(quota.ToJsonString()));
Check(limited.Decide(InputAt(0)) is { Status: 429, RetryAfter: 60 }, "refresh preserves quota");
bool called = false;
try { limited.Guard(InputAt(9), () => called = true); } catch (DeniedException) { }
Check(!called, "denied callback never runs");
try { await limited.GuardAsync(InputAt(9), _ => { called = true; return Task.FromResult(1); }); } catch (DeniedException) { }
Check(!called, "denied async callback never runs");
var fresh = new Defender("test-app", () => 1700000000);
fresh.Activate(policy);
Check(fresh.Guard(InputAt(9), () => 42) == 42, "admitted callback runs");
Check(await fresh.GuardAsync(InputAt(9), _ => Task.FromResult(43)) == 43, "admitted async callback runs");
for (int i = 0; i < 1100; i++) fresh.Decide(InputAt(0));
Check(fresh.DrainEvents().Count == 1024 && fresh.DroppedEvents == 78 && fresh.DrainEvents().Count == 0, "bounded decision queue");
Console.WriteLine($"PASS: {cases.Length} decisions, {raw.RootElement.GetProperty("cases").GetArrayLength()} policy JSON cases, quota concurrency, guards and bounded events");
