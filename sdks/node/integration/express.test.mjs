import {test} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {request} from 'node:http';
import express from 'express';
import {Defender, DeniedError} from '@kiwidefender/node';
const now = 1700000000;
function setup() {
  const e = new Defender('express-app', {clock: () => now});
  const policy = {
    version:1,application:'express-app',generation:1,not_before:now-1,expires_at:now+3600,mode:'enforce',
    blocked:[{tenant:'t',kind:'agent',id:'revoked'}],
    rules:[{id:'get',effect:'allow',operation:'http.request',action:'GET',resource:'report',scope:'read'},
      {id:'post',effect:'allow',operation:'http.request',action:'POST',resource:'report',scope:'write'},
      {id:'tool',effect:'allow',operation:'tool.call',action:'invoke',resource:'search',scope:'search'}],
    rate:{limit:100,window_seconds:60,max_subjects:10}
  };
  e.activate(JSON.stringify(policy)); return {e,policy};
}
function context() { return {principal:{tenant:'t',subject:'s',agent:'good',credential:'session',expires_at:now+60,scopes:['read','write','search']},target_tenant:'t',resource:'report'}; }
async function listen(t, app) {
  const server = app.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(() => {server.closeAllConnections();server.close();});
  return server;
}
async function send(server,path,method='GET',body) {
  return new Promise((resolve,reject) => {
    const headers = {Authorization:'Bearer inert-fixture','X-Agent-ID':'good'};
    if(body !== undefined){headers['Content-Type']='application/json';headers['Content-Length']=Buffer.byteLength(body);}
    const req = request({host:'127.0.0.1',port:server.address().port,path,method,headers},res=>{
      let data='';res.on('data',b=>data+=b);res.on('end',()=>resolve({status:res.statusCode,body:data}));
    });req.on('error',reject);req.end(body);
  });
}
test('real Express: auth before protection, denied requests never reach parser or handler', async t => {
  const {e}=setup();const app=express();let parsed=0,effects=0;
  const mw=e.middleware(async req=>{
    await new Promise(r=>setImmediate(r));const x=context();
    if(req.path==='/auth-error')throw Error('private auth exception');
    if(req.path==='/revoked')x.principal.agent='revoked';
    if(req.path==='/tenant')x.target_tenant='other';
    if(req.path==='/expired')x.principal.expires_at=now;
    return x;
  });
  app.use(mw); app.use((_req,_res,next)=>{parsed++;next();});app.use(express.json({limit:'1kb'}));
  app.use((req,res)=>{effects++;res.status(200).json({body:req.body??null});});
  const server=await listen(t,app);
  for(const [path,status] of [['/revoked',403],['/tenant',403],['/expired',401],['/auth-error',401]]){
    const res=await send(server,path,'POST','{"not":"parsed"}');assert.equal(res.status,status);
    assert(!res.body.includes('private'));assert.equal(parsed,0);assert.equal(effects,0);
  }
  const ok=await send(server,'/allowed','POST','{"value":"unchanged"}');
  assert.equal(ok.status,200);assert.equal(JSON.parse(ok.body).body.value,'unchanged');assert.equal(effects,1);
});
test('real Express: default deny, unavailable policy, rate limit and tool revocation', async t=>{
  const {e,policy}=setup();policy.rate.limit=1;policy.generation++;e.activate(JSON.stringify(policy));
  const app=express();let effects=0;
  app.get('/unavailable',new Defender('missing').middleware(()=>context()),(_req,res)=>{effects++;res.end();});
  app.get('/allowed',e.middleware(()=>context()),(_req,res)=>{effects++;res.status(204).end();});
  const server=await listen(t,app);
  assert.equal((await send(server,'/unavailable')).status,503);assert.equal(effects,0);
  assert.equal((await send(server,'/allowed')).status,204);assert.equal(effects,1);
  assert.equal((await send(server,'/allowed')).status,429);assert.equal(effects,1);
  policy.generation++;policy.blocked.push({tenant:'t',kind:'credential',id:'session'});e.activate(JSON.stringify(policy));
  assert.throws(()=>e.guard({...context(),resource:'search'},()=>assert.fail('revoked tool ran')),DeniedError);
});
test('real Express: disconnection during async auth does not run handler', {timeout:5000}, async t=>{
  const {e}=setup();const app=express();let effects=0,started,release,closed,done;
  const waiting=new Promise(r=>started=r),auth=new Promise(r=>release=r),closing=new Promise(r=>closed=r),finished=new Promise(r=>done=r);
  const mw=e.middleware(async()=>{started();await auth;return context();});
  app.use((req,res,next)=>{res.once('close',closed);mw(req,res,next).finally(done);});
  app.use((_req,res)=>{effects++;res.end();});const server=await listen(t,app);t.after(release);
  const client=request({host:'127.0.0.1',port:server.address().port});client.on('error',()=>{});client.end();
  await waiting;client.destroy();await closing;release();await finished;assert.equal(effects,0);
});
