from pathlib import Path
p=Path('.github/workflows/inline-protection.yml');s=p.read_text().replace('node --version && node --test sdks/node/test.mjs','node --version && make node-test');p.write_text(s)
p=Path('Makefile');s=p.read_text().replace(' portal-browser\n',' portal-browser node-test\n',1);s=s.replace("\t$(GO) test ./internal/portal -run '^$$' -fuzz '^FuzzTrivyImport$$' -fuzztime=5s -parallel=2", "\t$(GO) test ./internal/portal -run '^$$' -fuzz '^FuzzTrivyImport$$' -fuzztime=5s -parallel=2\n\t$(GO) test ./pkg/protection -run '^$$' -fuzz '^FuzzPolicyJSON$$' -fuzztime=5s -parallel=2\n\t$(GO) test ./pkg/inspection -run '^$$' -fuzz '^FuzzInspectionNeverPanics$$' -fuzztime=5s -parallel=2");s += '\nnode-test:\n\tnode --test sdks/node/test.mjs sdks/node/*.test.mjs\n';p.write_text(s)
p=Path('docs/inline-protection.md');s=p.read_text();old='''an unauthenticated API or send it from model output. Both parsers use their standard
JSON semantics for repeated object keys; generate configuration with a trusted
serializer and do not sign ambiguous documents. A future signed-bundle format must
specify and enforce a canonical duplicate-free encoding.''';new='''an unauthenticated API or send it from model output. Both parsers reject duplicate
decoded object keys at every nesting level, including escaped aliases. Policy
numbers must use plain integer JSON tokens; fractional/exponent spellings are
rejected consistently, even when JavaScript would round them to an integer.
Preflight is bounded to 16 nesting levels and 65,536 value/key tokens within the
existing 256-KiB policy limit. An invalid update preserves the active generation,
revocations and rate windows. See the [shared raw-JSON cases](../testdata/protection/policy-json.json).
These checks do not supply signatures or a canonical signing format.''';assert old in s;s=s.replace(old,new).replace('node --test sdks/node/test.mjs','make node-test');s += '\nHTTP middleware stops admission if the response is already closed, including a\nclient disconnect during asynchronous authentication. A normally consumed request\nbody is not treated as a disconnect. This prevents new handler invocation in that\ncase; it does not cancel an operation that was already admitted.\n';p.write_text(s)
p=Path('docs/payload-inspection.md');s=p.read_text().replace('parameters and malformed encoding.','parameters and malformed encoding. Form requests also reject decoded parameter\nnames present in both URL query and body, even in observe mode, because downstream\nform APIs combine those sources. Disjoint sources retain their original bytes.');s=s.replace('`node --test sdks/node/test.mjs`','`make node-test`');s += '\nIn observe mode, a query/path warning cannot erase a body scanner detection or its\ncompleted no-match evidence. The recorded report retains the body scan status and\ndigest; a body detection takes precedence over a query warning. This is still one\nsummary report per inspection, not a complete inventory of every matched signal.\n';p.write_text(s)
p=Path('docs/portal.md');s=p.read_text().replace('Processes/containers expire after two minutes without observations. Rapid log rotation','Processes/containers expire after two minutes without observations, including when\nthe source is missing, inaccessible or rejected as unsafe. Fresh observations remain\nvisible until that expiry; unavailable source status is separate from their age. Rapid log rotation');p.write_text(s)
p=Path('README.md');s=p.read_text().replace('unmeasured claims of zero overhead. KiwiDefender does not block or remediate workloads.','unmeasured claims of zero overhead. The collector and portal do not block or remediate\nworkloads. Separate opt-in protection libraries can reject covered requests/tool calls\nbefore invoking the downstream handler.');needle='## Portal preview\n';assert needle in s;s=s.replace(needle,'''## Inline application protection preview

`main` also includes the opt-in libraries from [PR #7](https://github.com/bradlnz/kiwidefender/pull/7):
Go [`pkg/protection`](pkg/protection) and the private [Node SDK](sdks/node) provide
local request/tool admission; Go [`pkg/inspection`](pkg/inspection) adds bounded
payload inspection and a local ClamAV gate. They are not automatically enabled in
the collector or portal. Follow [integration and policy semantics](docs/inline-protection.md)
and [payload coverage and limits](docs/payload-inspection.md) before using them.

These are cooperative call-site guards, not kernel-level process prevention or
complete OWASP coverage. Rails/.NET SDKs, Node payload inspection, a mature CRS
integration, signed policy distribution, portal decision views and Kubernetes
integration still require implementation and validation. Track the application
protection requirements in [Issue #6](https://github.com/bradlnz/kiwidefender/issues/6)
and Kubernetes work in [Issue #4](https://github.com/bradlnz/kiwidefender/issues/4).

## Portal preview
''',1);s=s.replace('make fuzz           # Bounded parser fuzzing','make fuzz           # Bounded parser and policy fuzzing\nmake node-test      # Node SDK tests, including shared policy and HTTP regressions');p.write_text(s)
