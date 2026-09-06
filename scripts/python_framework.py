#!/usr/bin/env python3
"""Real loopback FastAPI/Uvicorn adapter check. Harmless server-auth fixtures."""
import http.client
import json
from pathlib import Path
import socket
import threading
import time
from dataclasses import replace
from fastapi import FastAPI, Request
import uvicorn
from kiwidefender import ASGIMiddleware, Defender, Input, Principal

root=Path(__file__).resolve().parents[1]
f=json.loads((root/'testdata/protection/conformance.json').read_text())
x=f['cases'][0]['input'];context=Input(**{**x,'principal':Principal(**x['principal'])})
e=Defender('test-app',clock=lambda:1_700_000_000);e.activate(json.dumps(f['policy']))
app=FastAPI();calls=[]
@app.api_route('/{path}',methods=['GET','POST'])
async def echo(request:Request):
    calls.append(True)
    return {'body':(await request.body()).decode()}
def resolve(scope):
    if scope['path']=='/auth-error':raise ValueError('sensitive-auth-diagnostic')
    return replace(context,target_tenant='other' if scope['path']=='/deny' else context.target_tenant)
wrapped=ASGIMiddleware(app,e,resolve)
sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
server=uvicorn.Server(uvicorn.Config(wrapped,log_level='error',lifespan='on'))
thread=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);thread.start()
try:
    for _ in range(100):
        if server.started:break
        if not thread.is_alive():raise RuntimeError('server stopped')
        time.sleep(.02)
    else:raise TimeoutError('server not ready')
    for method,path,status in [('GET','/ok',200),('GET','/deny',403),('POST','/ok',403),('GET','/auth-error',401)]:
        c=http.client.HTTPConnection('127.0.0.1',port,timeout=3);c.request(method,path,body=b'original')
        r=c.getresponse();body=r.read();c.close();assert r.status==status,(status,r.status,body)
        assert b'sensitive-auth-diagnostic' not in body
        if status==200:assert json.loads(body)['body']=='original'
        else:assert r.getheader('Cache-Control')=='no-store'
    assert len(calls)==1
    p=f['policy'];p['generation']=2;p['rules']=[];e.activate(json.dumps(p))
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=3);c.request('GET','/ok');r=c.getresponse();r.read();c.close()
    assert r.status==403 and len(calls)==1
    print('PASS: actual FastAPI/Uvicorn request authorization, method binding, unchanged body, revocation and private errors')
finally:
    server.should_exit=True;thread.join(5);sock.close()
    assert not thread.is_alive(),'server did not stop'
