# KiwiDefender for Python

Licensed under [Apache-2.0](LICENSE). Registry publication remains disabled during private validation.

Private **0.1.0a1** preview. Installable wheel and source distribution for local
request/tool **authorization**. No runtime dependencies. Python 3.11 or later.
This is not a WAF, binary/malware scanner, authentication provider or OS sandbox.
Installing it does not turn protection on. Do not assume the name is reserved on PyPI.

## Install the reviewed wheel

```sh
python -m pip install --no-index ./kiwidefender-0.1.0a1-py3-none-any.whl
```

`Private :: Do Not Upload` prevents accidental PyPI upload. No registry, package
ownership, trusted publisher or credentials have been provisioned. The wheel is
unsigned; checksums establish byte integrity, not publisher authenticity. The
source distribution is also supplied for approved internal rebuilds (requires
its declared build backend). No public redistribution licence is granted.

## Shared local policies

```python
from pathlib import Path
from kiwidefender import Defender, Input, Principal, DeniedError

engine = Defender("my-app")
engine.activate(Path("/etc/my-app/defender-policy.json").read_bytes())

# Populate from your verified session/delegation and resource ownership lookup.
# Never copy a request's user/tenant/scope headers or model text into authority.
principal = Principal(tenant="tenant-a", subject="verified-user-id",
                      scopes=("tools:search",), expires_at=verified_expiry)
context = Input(principal=principal, target_tenant="tenant-a",
                operation="tool.call", action="invoke", resource="workspace.search")
result = engine.guard(context, lambda: search_validated_workspace())
```

Names ending in `verified_*` and the search function above are application-owned
integration values, not authentication implemented by this package. Configure
one engine per application worker and a valid raw JSON version-1 policy. The
policy format and common fixtures are in the repository's
`docs/inline-protection.md` and `testdata/protection/`. Missing/expired policy
returns 503; invalid identity returns 401; policy denial returns 403; quota
exhaustion returns 429 with bounded Retry-After. Observe mode permits policy
would-block decisions but does not bypass missing identity or policy validity.

Policy size is at most 256 KiB, nesting at most 16 levels and 65,536 value/key
tokens. Duplicate decoded names, ambiguous number spellings, unknown fields,
non-ASCII labels and invalid generations reject. Invalid activation preserves
the old policy and budgets. Accepted policy generations increase within this
worker only: no signatures, durable replay floor or remote distribution yet.

## WSGI and ASGI middleware

```python
from kiwidefender import ASGIMiddleware, WSGIMiddleware

# verified_context must be synchronous and return Input from already-verified
# server context, binding the resource and target tenant on the server.
asgi_app = ASGIMiddleware(business_asgi_app, engine, verified_context)
wsgi_app = WSGIMiddleware(business_wsgi_app, engine, verified_context)
```

Place this after authentication and before business handlers/body parsers. For
ASGI async authentication, use an upstream authentication middleware; the resolver
here is synchronous to avoid a gap while authorization context is being obtained.
Bind routes explicitly: global pre-routing middleware cannot infer a framework's
route template. Never use an unvalidated URL/tenant from the client as a trusted
resource mapping. Register an adapter on every route that must be protected.

The middleware takes the actual HTTP method from the server request, performs a
local decision and never invokes the downstream app on rejection. It does not
consume or replace request bodies. It preserves WSGI lazy iterable/close handling
and ASGI receive/send messages. ASGI lifespan messages pass through; WebSocket
connections are explicitly denied because per-message protection is unsupported.
Unknown ASGI protocol types raise rather than bypass.

Neither WSGI nor this adapter guarantees detection of a disconnected client before
admission. Once a handler is admitted, disconnect handling and cancellation remain
the server/application's responsibility. This is not retrospective rollback.
Streaming, detached jobs and background tasks must reauthorize their sensitive
actions explicitly. No implicit ContextVar authority is installed or inherited.

## Async tools and worker jobs

```python
result = await engine.guard_async(context, lambda: search_async())
```

Pass a factory, not a pre-created task or already-running coroutine. Authorization
occurs when the guard is awaited, immediately before invoking the factory. A
revocation affects the next decision, not work already admitted. Do not pass a
mutable authority object across trust boundaries. A background worker must resolve
a fresh identity and authorization context when a job runs. New engines are required
after `fork`; inherited engines fail closed before acquiring inherited locks.

The guard authorizes the supplied callback ID, not its code or arguments. Direct
`subprocess`, native extensions and unwrapped functions can bypass it. Independent
OS policy and application-specific argument/output validation are still needed.

## Evidence and limits

`engine.drain_events()` returns at most 1,024 immutable Decision objects;
`engine.dropped_events` counts overflow. Metadata includes outcome/reason,
generation and rule ID, not principals, raw policy, prompts, bodies or arguments.
Drain/export outside the request path. Export is neither durable nor connected to
the portal yet. The per-process quota is not a fleet-wide rate limiter. Protect
configuration and code against untrusted modification. No AI provider or cloud
network call is made by the library.

## Build and verify

```sh
python -m pip install build 'setuptools==82.0.1'
python -m build sdks/python
PYTHONPATH=sdks/python/src python -m unittest discover -s sdks/python/tests -v
python scripts/python_package.py
```

The package verifier builds a source archive, rebuilds a wheel from that source,
compares source/wheel contents and installs into a clean venv with `--no-index`.
It runs the same shared tests against the installed wheel outside the source tree.
Framework tests are separate from the zero-dependency package and are not proof
of complete application, OWASP or malware coverage. No `twine upload` step exists.

References: Python packaging guidance https://packaging.python.org/en/latest/flow/
and ASGI HTTP semantics https://asgi.readthedocs.io/en/latest/specs/www.html
