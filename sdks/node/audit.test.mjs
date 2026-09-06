import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createServer, request} from 'node:http';
import {once} from 'node:events';
import {Defender} from './index.mjs';
import {parsePolicy} from './policy-json.mjs';
const fixtures=JSON.parse(readFileSync(new URL('../../testdata/protection/conformance.json',import.meta.url)));
const jsonCases=JSON.parse(readFileSync(new URL('../../testdata/protection/policy-json.json',import.meta.url)));
const input=()=>structuredClone(fixtures.cases[0].input);
const engine=()=>{
  const e=new Defender('test-app',{clock:()=>1700000000});
  e.activate(JSON.stringify(fixtures.policy));return e;
};
for (const tc of jsonCases.cases) test(`raw policy JSON: ${tc.name}`,()=>{
  const e=engine();
  if(tc.valid) assert.doesNotThrow(()=>e.activate(tc.json));
  else assert.throws(()=>e.activate(tc.json));
  assert.equal(e.decide(input()).generation,tc.valid?2:1);
});
test('strict parser enforces depth/token budgets',()=>{
  assert.throws(()=>parsePolicy('['.repeat(17)+'0'+']'.repeat(17)));
  assert.throws(()=>parsePolicy('['+'0,'.repeat(65536)+'0]'));
});
test('invalid activation retains rate budget and revocation',()=>{
  const p=structuredClone(fixtures.policy);p.rate.limit=1;
  const e=new Defender('test-app',{clock:()=>1700000000});e.activate(JSON.stringify(p));
  assert(e.decide(input()).allowed);p.generation++;
  assert.throws(()=>e.activate(JSON.stringify(p).replace('"mode":"enforce"','"mode":"enforce","mode":"observe"')));
  assert.equal(e.decide(input()).status,429);
  const x=input();x.principal.agent='revoked-agent';assert.equal(e.decide(x).reason,'identity_blocked');
});
test('skip business handler when response is destroyed during authentication',async()=>{
  let release;const wait=new Promise(r=>release=r),req={method:'GET'},res={destroyed:false};let calls=0;
  const e=engine();const pending=e.middleware(async()=>{await wait;return input();})(req,res,()=>calls++);
  res.destroyed=true;release();await pending;assert.equal(calls,0);assert.equal(e.drainEvents().length,0);
});
test('authentication rejection does not write to an already destroyed response',async()=>{
  const res={destroyed:true,setHeader(){assert.fail('wrote to destroyed response');}};
  await engine().middleware(()=>{throw Error('private auth diagnostic');})({method:'GET'},res,()=>assert.fail('handler ran'));
});
test('real disconnect after complete request does not reach handler', {timeout:5000}, async t=>{
  let releaseAuth,authStarted,done,closed;
  const authWait=new Promise(r=>releaseAuth=r),started=new Promise(r=>authStarted=r),completed=new Promise(r=>done=r),closing=new Promise(r=>closed=r);
  let calls=0,seen,problem;
  const e=engine();
  const mw=e.middleware(async()=>{authStarted();await authWait;return input();});
  const server=createServer(async(req,res)=>{
    seen=req;res.once('close',closed);
    req.resume();await once(req,'end');
    mw(req,res,()=>{calls++;res.end();}).catch(e=>{problem=e;}).finally(done);
  });
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  t.after(()=>{releaseAuth();server.closeAllConnections();server.close();});
  const client=request({host:'127.0.0.1',port:server.address().port,method:'GET'});
  client.on('error',()=>{});client.end();
  await started;client.destroy();await closing;
  assert(seen.complete);assert.equal(seen.aborted,false);
  releaseAuth();await completed;
  assert.equal(problem,undefined);assert.equal(calls,0);assert.equal(e.drainEvents().length,0);
});
test('normally consumed request body still reaches the handler', {timeout:5000}, async t=>{
  let calls=0,complete=false;
  const e=engine();
  const mw=e.middleware(async req=>{
    req.resume();await once(req,'end');await new Promise(r=>setImmediate(r));
    complete=req.complete;return input();
  });
  const server=createServer((req,res)=>{mw(req,res,()=>{calls++;res.statusCode=204;res.end();}).catch(()=>res.destroy());});
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  t.after(()=>{server.closeAllConnections();server.close();});
  const status=await new Promise((resolve,reject)=>{
    const client=request({host:'127.0.0.1',port:server.address().port,method:'GET',headers:{'Content-Length':'2'}},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));});
    client.on('error',reject);client.end('{}');
  });
  assert.equal(status,204);assert.equal(calls,1);assert(complete);
});
