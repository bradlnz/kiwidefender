"""Prepare exact locally tested blobs only; never update a branch or deploy."""
from pathlib import Path
import hashlib
import json
import os
import urllib.request
from fixture_generator import build_fixture

def replace(path, old, new, count=1):
    p=Path(path);s=p.read_text()
    assert s.count(old)==count, ('unexpected source',path)
    p.write_text(s.replace(old,new))

replace('pkg/protection/protection.go','if !policyShape(data) {','if !validPolicyJSON(data) || !policyShape(data) {')
replace('sdks/node/index.mjs','const MAX_BYTES =',"import {parsePolicy} from './policy-json.mjs';\n\nconst MAX_BYTES =")
replace('sdks/node/index.mjs','p = JSON.parse(json)','p = parsePolicy(json)')
replace('sdks/node/index.mjs','req.aborted || res.writableEnded','req.aborted || res.destroyed || res.writableEnded',2)
replace('sdks/node/index.mjs','if (res.writableEnded) return;','if (res.destroyed || res.writableEnded) return;')
replace('internal/portal/events.go','\te.state.UpdatedAt = time.Now().UTC()','\te.state.UpdatedAt = time.Now().UTC()\n\t// Every poll expires recent observations, including failed opens after log\n\t// rotation/removal. Otherwise an unavailable source can retain counts forever.\n\tdefer func() { e.expire(time.Now().Add(-2 * time.Minute)) }()')
replace('internal/portal/events.go','\tcutoff := time.Now().Add(-2 * time.Minute)','}\n\n// expire is called with e.mu held.\nfunc (e *Events) expire(cutoff time.Time) {')
replace('pkg/inspection/inspection.go','\t\tif pending.Outcome != "" {\n\t\t\tresult = pending','\t\t// net/http.ParseForm combines body and query values. Validating each\n\t\t// source independently must not permit conflicting interpretations later.\n\t\tmedia, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))\n\t\tif media == "application/x-www-form-urlencoded" && overlappingParameters(r.URL.RawQuery, body) {\n\t\t\treject(deny(400, "ambiguous_parameters"))\n\t\t\treturn\n\t\t}\n\t\tif pending.Outcome != "" && result.Outcome != "would_block" {\n\t\t\tpending.Scanner, pending.SHA256 = result.Scanner, result.SHA256\n\t\t\tresult = pending')
p=Path('pkg/inspection/inspection.go')
p.write_text(p.read_text()+'''
// Inputs have already passed individual form validation. Compare decoded names,
// not raw spellings: x and %78 refer to the same downstream parameter.
func overlappingParameters(query string, body []byte) bool {
	if query == "" || len(body) == 0 {
		return false
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return true
	}
	for rest := string(body); rest != ""; {
		var part string
		part, rest, _ = strings.Cut(rest, "&")
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			return true
		}
		if _, exists := q[decoded]; exists {
			return true
		}
	}
	return false
}
''')
Path('testdata/protection/policy-json.json').write_text(build_fixture())
expected = {
  '.github/workflows/inline-protection.yml': '258364aa7e6c5b1693431971ce4f2390b3b8bbfa',
  'Makefile': '7a53cfbde81c71038b3f1545df6ba66ac19335ca',
  'README.md': '56005e4df183dd613131d8b8246d7c0e5e5627a6',
  'docs/inline-protection.md': '7b28c6b5241e77591ca0feb48ae031c1d3443fee',
  'docs/payload-inspection.md': '6bc516fa0399060b7e7355359acbef079407317c',
  'docs/portal.md': 'db2c1ae777af8cd5064e3edd4b61f8b26c02d140',
  'internal/portal/events.go': '9d991e66cf2aad61ee5a8be01404617c1e37c057',
  'internal/portal/events_expiry_test.go': '51c82e17c10db2b226121e9051658e43af0ae011',
  'pkg/inspection/inspection.go': '8bdc0f40a59b354b43112805d4df1e7d8e7d058a',
  'pkg/inspection/request_sources_test.go': '1a3bbcb21955f3671115c3e3af152009360cd22f',
  'pkg/protection/policy_json.go': '6155d70ba2d1194b8e8fe306dbf4d776f59fa61f',
  'pkg/protection/policy_json_test.go': 'a43869475bb5dc6a82cdfbdff99098ced9753b87',
  'pkg/protection/protection.go': 'd4684590a2fa604b116b7040e8f615942da51cdf',
  'sdks/node/audit.test.mjs': '8c485e850778521dc9113517fdf988bb79678e87',
  'sdks/node/index.mjs': 'af56b35fb3412091be66277864749ba6edcbf1c8',
  'sdks/node/policy-json.mjs': '1a3a32d554fad8653c63136736231732ff934311',
  'testdata/protection/policy-json.json': '84e148b022ecd23deba742f0b77b5fe87a64e82c'
}
for path, want in expected.items():
    b=Path(path).read_bytes()
    got=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
    assert got==want, ('local evidence mismatch',path,got,want)
print('All 17 files match the locally tested bytes', flush=True)
for path,want in expected.items():
    request=urllib.request.Request('https://api.github.com/repos/bradlnz/kiwidefender/git/blobs',method='POST',data=json.dumps({'content':Path(path).read_text(),'encoding':'utf-8'}).encode(),headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','Content-Type':'application/json','User-Agent':'KiwiDefender-issue-audit'})
    with urllib.request.urlopen(request,timeout=30) as response:
        result=json.load(response)
    assert result['sha']==want, ('GitHub blob mismatch',path)
    print(path, result['sha'], flush=True)
print('PREPARED_AND_VERIFIED_NO_REF_UPDATE',flush=True)
