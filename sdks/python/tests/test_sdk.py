import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import http.client
import io
import json
import os
from pathlib import Path
import threading
import unittest
from wsgiref.simple_server import make_server
from kiwidefender import ASGIMiddleware, WSGIMiddleware, ConfigurationError, Defender, DeniedError, Input, Principal

FIXTURES = Path(os.environ.get('KIWIDEFENDER_FIXTURES', Path(__file__).resolve().parents[3] / 'testdata/protection'))
DATA = json.loads((FIXTURES / 'conformance.json').read_text())
RAW = json.loads((FIXTURES / 'policy-json.json').read_text())
NOW = 1_700_000_000


def policy():
    return json.loads(json.dumps(DATA['policy']))


def convert(value):
    return Input(**{**value, 'principal': Principal(**value['principal'])})


def request():
    return convert(DATA['cases'][0]['input'])


def engine(p=None, clock=None):
    e = Defender('test-app', clock=clock or (lambda: NOW))
    e.activate(json.dumps(p or policy()))
    return e


class CoreTests(unittest.TestCase):
    def test_shared_decisions(self):
        for case in DATA['cases']:
            with self.subTest(case=case['name']):
                d = engine().decide(convert(case['input']))
                self.assertEqual((d.status, d.reason), (case['status'], case['reason']))
                self.assertEqual(d.allowed, d.status == 200)

    def test_shared_raw_policies(self):
        for case in RAW['cases']:
            with self.subTest(case=case['name']):
                e = engine()
                if case['valid']:
                    e.activate(case['json'])
                else:
                    with self.assertRaises(ConfigurationError):
                        e.activate(case['json'])
                self.assertEqual(e.decide(request()).generation, 2 if case['valid'] else 1)

    def test_observe_does_not_allow_missing_or_expired_identity(self):
        p = policy(); p['mode'] = 'observe'
        e = engine(p)
        x = request()
        self.assertEqual(e.decide(replace(x, target_tenant='other')).outcome, 'would_block')
        self.assertFalse(e.decide(replace(x, principal=replace(x.principal, expires_at=NOW))).allowed)
        self.assertFalse(e.decide(replace(x, principal=replace(x.principal, subject=''))).allowed)
        self.assertFalse(Defender('test-app').decide(x).allowed)

    def test_revocation_and_budget_survive_bad_update(self):
        p = policy(); p['rate']['limit'] = 1
        e = engine(p); self.assertTrue(e.decide(request()).allowed)
        p['generation'] = 2
        raw = json.dumps(p).replace('"mode": "enforce"', '"mode":"enforce","mode":"observe"')
        with self.assertRaises(ConfigurationError): e.activate(raw)
        self.assertEqual(e.decide(request()).status, 429)
        x = request()
        self.assertEqual(e.decide(replace(x, principal=replace(x.principal, agent='revoked-agent'))).reason, 'identity_blocked')
        e.activate(json.dumps(p))
        self.assertEqual(e.decide(request()).status, 429)

    def test_thread_safe_quota_and_expiry(self):
        clock = [NOW]; p = policy(); p['rate']['limit'] = 7
        e = engine(p, lambda: clock[0])
        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(pool.map(lambda _: e.decide(request()), range(100)))
        self.assertEqual(sum(d.allowed for d in decisions), 7)
        clock[0] += 60
        self.assertTrue(e.decide(request()).allowed)
        clock[0] -= 1
        self.assertEqual(e.decide(request()).reason, 'clock_regressed')
        clock[0] = p['expires_at']
        self.assertEqual(e.decide(request()).status, 503)

    def test_limiter_capacity_does_not_evict_active_subjects(self):
        p = policy(); p['rate']['max_subjects'] = 1
        e = engine(p); x = request(); self.assertTrue(e.decide(x).allowed)
        self.assertEqual(e.decide(replace(x, principal=replace(x.principal, subject='bob'))).reason, 'limiter_capacity')

    def test_guard_and_bounded_redacted_evidence(self):
        e = engine(); x = replace(request(), resource='workspace.search')
        called = []
        self.assertEqual(e.guard(x, lambda: called.append(True) or 7), 7)
        with self.assertRaises(DeniedError): e.guard(replace(x, resource='unknown'), lambda: called.append(False))
        self.assertEqual(called, [True])
        for _ in range(2000): e.decide(request())
        events = e.drain_events(); self.assertEqual(len(events), 1024)
        self.assertEqual(e.dropped_events, 978)
        self.assertNotIn('alice', repr(events))
        self.assertEqual(e.drain_events(), [])

    def test_malformed_limits_and_privacy(self):
        for raw in ['{"secret-key":NaN}', '{"secret-key":Infinity}', '[' * 40 + '0' + ']' * 40,
                    '{"x":' + '9' * 2000 + '}', '\ud800', b'\xff', ' ' * (256*1024+1)]:
            with self.subTest(raw_type=type(raw)):
                with self.assertRaises(ConfigurationError) as cm: engine().activate(raw)
                self.assertNotIn('secret-key', str(cm.exception))
        p = policy(); p['version'] = True
        with self.assertRaises(ConfigurationError): engine(p)
        p = policy(); p['generation'] = 2
        e = engine(); e.activate(json.dumps(p).encode())
        with self.assertRaises(ConfigurationError): e.activate(json.dumps(p))

    def test_principal_copies_scopes(self):
        scopes = ['reports:read']
        p = Principal('tenant-a','alice', scopes, NOW+60)
        scopes.clear(); self.assertEqual(p.scopes, ('reports:read',))

    @unittest.skipUnless(hasattr(os, 'fork'), 'POSIX-only fork check')
    def test_fork_fails_closed_before_inherited_lock(self):
        e = engine(); r,w = os.pipe()
        e._lock.acquire()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r)
                d = e.decide(request())
                os.write(w, str(d.status).encode())
                os._exit(0)
            except BaseException:
                os._exit(1)
        e._lock.release(); os.close(w)
        try:
            import select
            self.assertTrue(select.select([r], [], [], 3)[0], 'child deadlocked')
            self.assertEqual(os.read(r, 8), b'503')
        finally:
            os.close(r); os.kill(pid, 9); os.waitpid(pid,0)


class WSGITests(unittest.TestCase):
    def test_denial_does_not_read_body_or_call_app(self):
        called = []
        def app(*args): called.append(True); return []
        def start(status, headers): called.append(status)
        wrapped = WSGIMiddleware(app, engine(), lambda env: replace(request(), target_tenant='other'))
        data = io.BytesIO(b'unchanged')
        self.assertIn(b'request_not_permitted', b''.join(wrapped({'REQUEST_METHOD':'GET','wsgi.input':data},start)))
        self.assertEqual(called, ['403 Forbidden']); self.assertEqual(data.tell(), 0)

    def test_real_http_wsgi_positive_negative_and_method_binding(self):
        calls = []
        def app(env, start):
            calls.append(True)
            b = env['wsgi.input'].read(int(env.get('CONTENT_LENGTH') or '0'))
            start('200 OK', [('Content-Length',str(len(b)))]); return [b]
        def resolve(env):
            if env['PATH_INFO'] == '/auth-error': raise ValueError('credential-secret')
            return replace(request(), target_tenant='other' if env['PATH_INFO']=='/deny' else 'tenant-a')
        server = make_server('127.0.0.1',0, WSGIMiddleware(app, engine(), resolve))
        worker = threading.Thread(target=server.serve_forever,daemon=True); worker.start()
        try:
            for method,path,status in [('GET','/ok',200),('GET','/deny',403),('POST','/ok',403),('GET','/auth-error',401)]:
                c = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                c.request(method,path,body=b'original')
                r = c.getresponse(); body=r.read(); c.close()
                self.assertEqual(r.status,status)
                self.assertNotIn(b'credential-secret',body)
                if status==200: self.assertEqual(body,b'original')
            self.assertEqual(len(calls),1)
        finally:
            server.shutdown(); worker.join(3); server.server_close()

    def test_wsgi_returns_exact_lazy_iterable(self):
        class Lazy:
            def __iter__(self): yield b'original'
            def close(self): self.closed=True
        value=Lazy()
        wrapped=WSGIMiddleware(lambda e,s:value, engine(), lambda e:request())
        self.assertIs(wrapped({'REQUEST_METHOD':'GET'},lambda *a:None),value)


class AsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_guard_checks_at_await_not_coroutine_creation(self):
        e = engine(); x = replace(request(), resource='workspace.search'); called=[]
        async def action(): called.append(True); return 3
        future=e.guard_async(x,action)
        p=policy();p['generation']=2;p['rules']=[];e.activate(json.dumps(p))
        with self.assertRaises(DeniedError): await future
        self.assertEqual(called,[])
        self.assertEqual(await engine().guard_async(x,action),3)

    async def test_asgi_preserves_message_stream_and_blocks_before_receive(self):
        seen=[];sent=[];calls=[]
        async def receive(): seen.append(True);return {'type':'http.request','body':b'original','more_body':False}
        async def send(message): sent.append(message)
        async def app(scope,rec,snd): calls.append(True);await snd({'type':'http.response.start','status':200});await snd({'type':'http.response.body','body':(await rec())['body']})
        blocked=ASGIMiddleware(app,engine(),lambda scope:replace(request(),target_tenant='other'))
        await blocked({'type':'http','method':'GET'},receive,send)
        self.assertEqual(sent[0]['status'],403);self.assertEqual(calls,[]);self.assertEqual(seen,[])
        sent.clear();await ASGIMiddleware(app,engine(),lambda s:request())({'type':'http','method':'GET'},receive,send)
        self.assertEqual(sent[-1]['body'],b'original');self.assertEqual(len(calls),1)

    async def test_asgi_websocket_rejected_lifespan_preserved(self):
        seen=[]
        async def app(*a):seen.append('app')
        async def send(m):seen.append(m['type'])
        mw=ASGIMiddleware(app,engine(),lambda s:request())
        await mw({'type':'websocket'},None,send);self.assertEqual(seen,['websocket.close'])
        await mw({'type':'lifespan'},None,send);self.assertEqual(seen[-1],'app')

    async def test_cancellation_never_calls_tool(self):
        calls=[]
        async def action():calls.append(True)
        async def job():
            asyncio.current_task().cancel()
            await engine().guard_async(replace(request(),resource='workspace.search'),action)
        with self.assertRaises(asyncio.CancelledError): await asyncio.create_task(job())
        self.assertEqual(calls,[])

    async def test_parallel_tenants_keep_explicit_context(self):
        e=engine()
        async def call(i):
            await asyncio.sleep(0)
            x=replace(request(),target_tenant='tenant-a' if i%2 else 'other')
            return e.decide(x).allowed
        self.assertEqual(sum(await asyncio.gather(*(call(i) for i in range(20)))),10)


if __name__=='__main__':unittest.main(verbosity=2)
