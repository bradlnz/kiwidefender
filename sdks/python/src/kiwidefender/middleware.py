"""HTTP admission only. Install after authentication, before application effects.

Resolvers are synchronous and receive only server context (no body reader). They
must return verified Input without network I/O or business side effects. Perform
asynchronous authentication in upstream middleware. No request data is recorded.
"""
import asyncio
from dataclasses import replace
from http import HTTPStatus
from .core import Defender, Input

_BODY = b'{"error":"request_not_permitted"}\n'


def _headers(retry=0):
    result = [("content-type", "application/json"), ("cache-control", "no-store"), ("content-length", str(len(_BODY)))]
    if retry:
        result.append(("retry-after", str(retry)))
    return result


def _resolve(engine, resolve, context, method):
    try:
        value = resolve(context)
        if type(value) is not Input:
            raise TypeError("resolver must return Input")
        value = replace(value, operation="http.request", action=method)
    except Exception:
        return 401, 0
    decision = engine.decide(value)
    return (0, 0) if decision.allowed else (decision.status, decision.retry_after)


class WSGIMiddleware:
    def __init__(self, app, engine: Defender, resolve):
        if not callable(app) or not callable(resolve) or not isinstance(engine, Defender):
            raise TypeError("application, engine and synchronous resolver required")
        self.app, self.engine, self.resolve = app, engine, resolve

    def __call__(self, environ, start_response):
        status, retry = _resolve(self.engine, self.resolve, environ, environ.get("REQUEST_METHOD", ""))
        if status:
            start_response(f"{status} {HTTPStatus(status).phrase}", _headers(retry))
            return [_BODY]
        # Do not consume/wrap the input or response iterable; close semantics stay
        # with the WSGI server. No ambient request authority leaks to lazy output.
        return self.app(environ, start_response)


class ASGIMiddleware:
    def __init__(self, app, engine: Defender, resolve):
        if not callable(app) or not callable(resolve) or not isinstance(engine, Defender):
            raise TypeError("application, engine and synchronous resolver required")
        self.app, self.engine, self.resolve = app, engine, resolve

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            # This release does not authorize WebSocket sessions/messages.
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            raise RuntimeError("unsupported ASGI scope")
        task = asyncio.current_task()
        if task is not None and task.cancelling():
            raise asyncio.CancelledError()
        status, retry = _resolve(self.engine, self.resolve, scope, scope.get("method", ""))
        if status:
            try:
                await send({"type": "http.response.start", "status": status,
                            "headers": [(k.encode("ascii"), v.encode("ascii")) for k, v in _headers(retry)]})
                await send({"type": "http.response.body", "body": _BODY})
            except OSError:
                pass  # Client closed; never invoke the protected application.
            return
        # No await between local authorization and downstream invocation. Body
        # events/disconnects remain owned by the server/application: this is not
        # an in-flight cancellation guarantee or a body-inspection middleware.
        await self.app(scope, receive, send)
