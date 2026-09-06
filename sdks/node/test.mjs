import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync, mkdtempSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createServer, request} from 'node:http';
import {Defender, DeniedError} from './index.mjs';

const fixtures = JSON.parse(readFileSync(new URL('../../testdata/protection/conformance.json', import.meta.url)));
const now = 1700000000;
const policy = () => structuredClone(fixtures.policy);
const input = () => structuredClone(fixtures.cases[0].input);
const engine = (p = policy(), clock = () => now) => {const e = new Defender('test-app',{clock}); e.activate(JSON.stringify(p));return e;};

for (const tc of fixtures.cases) {
  test(`shared conformance: ${tc.name}`, () => {
    const d = engine().decide(tc.input);
    assert.equal(d.status,tc.status); assert.equal(d.reason,tc.reason);assert.equal(d.allowed,tc.status===200);
  });
}

test('real HTTP chain denies before handler and does not trust agent headers', async t => {
  const e = engine();let calls = 0;
  const mw = e.middleware(req => {
    // Synthetic authentication fixture ONLY. Production resolves real validated
    // sessions/tokens. A made-up X-Agent-ID header must never choose the identity.
    if (req.headers.authorization !== 'Bearer synthetic-valid-session') throw Error('invalid fixture auth');
    const x = input(); x.principal.agent = 'revoked-agent';return x;
  });
  const server = createServer((req,res) => {mw(req,res,()=>{calls++;res.statusCode=204;res.end();}).catch(()=>res.destroy());});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const send = auth => new Promise((resolve,reject)=>{
    const req = request({host:'127.0.0.1',port:server.address().port,path:'/',headers:{Authorization:auth,'X-Agent-ID':'good-agent'}},res=>{
      let body='';res.on('data',b=>body+=b);res.on('end',()=>resolve({status:res.statusCode,body,headers:res.headers}));
    }); req.on('error',reject);req.end();
  });
  const blocked = await send('Bearer synthetic-valid-session');
  assert.equal(blocked.status,403);assert.equal(calls,0);assert.equal(blocked.headers['cache-control'],'no-store');
  assert(!blocked.body.includes('revoked-agent'));
  assert.equal((await send('Bearer untrusted')).status,401);assert.equal(calls,0);
});

test('denied tool never creates sentinel, allowed tool runs', () => {
  const e=engine(),x=input();x.resource='workspace.search';x.principal.agent='revoked-agent';
  const dir=mkdtempSync(join(tmpdir(),'kdf-guard-'));const path=join(dir,'sentinel');
  try {
    assert.throws(()=>e.guard(x,()=>writeFileSync(path,'allowed')),DeniedError);assert(!existsSync(path));
    x.principal.agent='good-agent';e.guard(x,()=>writeFileSync(path,'allowed'));assert(existsSync(path));
  } finally {rmSync(dir,{recursive:true});}
});

test('middleware never calls next after denial and uses actual method', async () => {
  let calls=0;const e=engine(),res={setHeader(){},end(){this.ended=true;}};
  await e.middleware(()=>input())({method:'POST'},res,()=>calls++);
  assert.equal(calls,0);assert.equal(res.statusCode,403);assert(res.ended);
});

test('allowed middleware advances exactly once', async () => {
  let calls=0;await engine().middleware(()=>input())({method:'GET'},{},()=>calls++);assert.equal(calls,1);
});

test('revocation applies to next request and next action in an existing run', async () => {
  const p=policy(),e=engine(p);assert(e.decide(input()).allowed);
  const x=input();x.resource='workspace.search';assert.equal(e.guard(x,()=>42),42);
  p.generation++;p.blocked.push({tenant:'tenant-a',kind:'credential',id:'session-1'});e.activate(JSON.stringify(p));
  assert.equal(e.decide(input()).reason,'identity_blocked');assert.throws(()=>e.guard(x,()=>assert.fail('revoked tool ran')),DeniedError);
  const bad=policy();bad.generation=3;bad.rate.limit=0;assert.throws(()=>e.activate(JSON.stringify(bad)));
  assert.equal(e.decide(input()).generation,2);assert.throws(()=>e.activate(JSON.stringify(policy())));
});

test('fail closed without policy, at expiry, and on invalid identity in observe', () => {
  assert.equal(new Defender('test-app').decide(input()).status,503);
  let clock=now;const p=policy();p.mode='observe';const e=engine(p,()=>clock),x=input();x.principal.agent='revoked-agent';
  assert.equal(e.decide(x).outcome,'would_block');assert(e.decide(x).allowed);
  x.principal.subject='';assert.equal(e.decide(x).status,401);
  clock=p.expires_at;assert.equal(e.decide(input()).status,503);
});

test('bounded limiter cannot be bypassed by identity churn or rule-only updates', () => {
  const p=policy();p.rate={limit:2,window_seconds:60,max_subjects:1};let clock=now;const e=engine(p,()=>clock);
  assert(e.decide(input()).allowed);assert(e.decide(input()).allowed);
  assert.equal(e.decide(input()).status,429);assert.equal(e.decide(input()).retry_after,60);
  p.generation++;p.blocked=[];e.activate(JSON.stringify(p));assert.equal(e.decide(input()).status,429);
  const x=input();x.principal.subject='bob';assert.equal(e.decide(x).reason,'limiter_capacity');
  clock+=60;assert(e.decide(x).allowed);
});

test('audit pressure cannot turn deny into allow; no identity is emitted', () => {
  const e=engine(),x=input();x.principal.agent='revoked-agent';
  for(let i=0;i<1100;i++)assert(!e.decide(x).allowed);
  assert.equal(e.droppedEvents,76);const events=e.drainEvents();assert.equal(events.length,1024);
  assert(!JSON.stringify(events).includes('session-1'));assert.equal(e.drainEvents().length,0);
});

test('strict policy configuration rejects unsafe or unsupported settings', () => {
  for(const mutate of [p=>p.application='other-app',p=>p.mode='typo',p=>p.expires_at=now,p=>p.rules[0].scope='',p=>p.rules.push(p.rules[0]),p=>p.rate.max_subjects=10001,p=>p.rules[0].resource='*',p=>p.extra=true]) {
    const p=policy();mutate(p);assert.throws(()=>engine(p));
  }
  assert.throws(()=>engine().activate('x'.repeat(256*1024+1)));
});

test('aborted request cannot advance after an asynchronous identity resolution', async () => {
  let release;const ready=new Promise(resolve=>release=resolve);const req={method:'GET'},res={};let calls=0;
  const pending=engine().middleware(async()=>{await ready;return input();})(req,res,()=>calls++);
  req.aborted=true;release();await pending;assert.equal(calls,0);
});

test('policy state and recorded decision cannot be mutated through public results', () => {
  const p=policy(),e=engine(p),d=e.decide(input());d.allowed=false;d.reason='caller-modified';
  assert.equal(e.drainEvents()[0].reason,'rule_allowed');p.rules=[];assert(e.decide(input()).allowed);
});
