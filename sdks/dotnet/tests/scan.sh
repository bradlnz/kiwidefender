#!/usr/bin/env bash
set -euo pipefail
sdk_dir="$(cd "$(dirname "$0")/.." && pwd)"
fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT
dotnet pack "$sdk_dir/KiwiDefender.csproj" -c Release -o "$fixture_dir/feed" -m:1 -p:UseSharedCompilation=false
cat > "$fixture_dir/Fixture.csproj" <<'PROJECT'
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="KiwiDefender" Version="0.1.0-preview.3" /></ItemGroup></Project>
PROJECT
cat > "$fixture_dir/Example.cs" <<'CS'
using System.Security.Cryptography;
public class Example { public const string Password = "fixture-credential-value";
 public byte[] Weak(byte[] value) => MD5.HashData(value); }
CS
dotnet build "$fixture_dir/Fixture.csproj" --source "$fixture_dir/feed" --packages "$fixture_dir/packages" -m:1 -p:UseSharedCompilation=false
report="$fixture_dir/bin/Debug/net10.0/kiwidefender.scan.json"
test -s "$report"
grep -q '"advisory":"CA5351"' "$report"
grep -q '"category":"security"' "$report"
grep -q '"language":"C#"' "$report"
if grep -q 'MD5.HashData\|/tmp/\|public class' "$report"; then echo 'Source content or absolute build path leaked'; exit 1; fi
# Incremental builds retain the original compiler scan time rather than claiming a fresh analysis.
cp "$report" "$fixture_dir/first.json"
dotnet build "$fixture_dir/Fixture.csproj" --no-restore -m:1 -p:UseSharedCompilation=false
cmp "$report" "$fixture_dir/first.json"
KIWIDEFENDER_SCAN_SNIPPETS=true dotnet build "$fixture_dir/Fixture.csproj" --no-restore -t:Rebuild -m:1 -p:UseSharedCompilation=false
grep -q MD5.HashData "$report"
grep -q start_line "$report"
if grep -q fixture-credential-value "$report"; then echo "Sensitive snippet line leaked"; exit 1; fi
dotnet build "$fixture_dir/Fixture.csproj" --no-restore -t:Rebuild -p:KiwiDefenderScan=false -m:1 -p:UseSharedCompilation=false
printf 'PASS: automatic SDK scan, security diagnostic, source privacy, incremental timestamp and opt-out build\n'
