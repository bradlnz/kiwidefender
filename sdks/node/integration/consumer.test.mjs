import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {createServer, request} from 'node:http';
import {once} from 'node:events';
import {Defender, DeniedError} from '@kiwidefender/node';
const require = createRequire(import.meta.url);
const cjs = require('@kiwidefender/node');
const fixtures = JSON.parse(readFileSync(new URL('./conformance.json', import.meta.url)));
const raw = JSON.parse(readFileSync(new URL('./policy-json.json', import.meta.url)));
const now = 1700000000;
const input = () => structuredClone(fixtures.cases[0].input);
function engine(SDK = Defender, policy = fixtures.policy) {
  const e = new SDK('test-app', {clock: () => now});
  e.activate(JSON.stringify(policy)); return e;
}
test('installed archive shares import/require classes and denial errors', () => {
  assert.equal(cjs.Defender, Defender); assert.equal(cjs.DeniedError, DeniedError);
  assert(new Defender('app') instanceof cjs.Defender);
  assert.throws(() => new cjs.Defender('app').guard({}, () => assert.fail('ran')), DeniedError);
});
for (const [kind, SDK] of [['ESM', Defender], ['CJS', cjs.Defender]]) {
  for (const tc of fixtures.cases) test(`${kind} installed decision: ${tc.name}`, () => {
    const d = engine(SDK).decide(tc.input);
    assert.equal(d.status, tc.status); assert.equal(d.reason, tc.reason);
    assert.equal(d.allowed, tc.status === 200);
  });
  for (const tc of raw.cases) test(`${kind} installed policy: ${tc.name}`, () => {
    const e = engine(SDK);
    if (tc.valid) assert.doesNotThrow(() => e.activate(tc.json));
    else assert.throws(() => e.activate(tc.json));
    assert.equal(e.decide(input()).generation, tc.valid ? 2 : 1);
  });
}
test('installed package blocks tools and preserves sync/async results', async () => {
  const e = engine(), x = input(); x.resource = 'workspace.search';
  assert.equal(e.guard(x, () => 42), 42);
  assert.equal(await e.guard(x, async () => 'ok'), 'ok');
  x.principal.agent = 'revoked-agent';
  assert.throws(() => e.guard(x, () => assert.fail('denied callback ran')), cjs.DeniedError);
});
test('installed middleware uses actual method and fails closed on identity/policy errors', async t => {
  let effects = 0;
  const e = engine();
  const middleware = e.middleware(req => {
    if (req.headers.authorization !== 'Bearer synthetic-test-session') throw Error('private diagnostic');
    const x = input();
    // Fixture identity only. Untrusted X-Agent-ID must not choose authority.
    if (req.url === '/blocked') x.principal.agent = 'revoked-agent';
    return x;
  });
  const server = createServer((req, res) => middleware(req, res, () => {
    effects++; res.statusCode = 204; res.end();
  }).catch(() => res.destroy()));
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  const send = (path, method = 'GET', auth = 'Bearer synthetic-test-session') => new Promise((resolve,reject) => {
    const req = request({host:'127.0.0.1',port:server.address().port,path,method,headers:{Authorization:auth,'X-Agent-ID':'allowed-agent'}}, res => {
      let body=''; res.on('data', b => body+=b); res.on('end', () => resolve({status:res.statusCode,body,headers:res.headers}));
    }); req.on('error',reject); req.end();
  });
  assert.equal((await send('/')).status,204); assert.equal(effects,1);
  for (const [path, method, auth, expected] of [
    ['/blocked','GET','Bearer synthetic-test-session',403],
    ['/','POST','Bearer synthetic-test-session',403],
    ['/','GET','invalid',401]
  ]) {
    const res = await send(path, method, auth);
    assert.equal(res.status,expected); assert.equal(effects,1);
    assert.equal(res.headers['cache-control'],'no-store');
    assert(!res.body.includes('private diagnostic'));
    assert(!res.body.includes('revoked-agent'));
  }
});
test('package internals and development files cannot be imported as public subpaths', async () => {
  for (const suffix of ['policy-json.cjs','index.cjs','package.json','test.mjs']) {
    assert.throws(() => require('@kiwidefender/node/'+suffix), {code:'ERR_PACKAGE_PATH_NOT_EXPORTED'});
    await assert.rejects(import('@kiwidefender/node/'+suffix), {code:'ERR_PACKAGE_PATH_NOT_EXPORTED'});
  }
});
