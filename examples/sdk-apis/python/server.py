"""Synthetic inventory API with explicit KiwiDefender SDK admission."""
import json
import os
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer

from kiwidefender import Defender, Input, Principal

APPLICATION = "sdk-demo.python"
ENGINE = Defender(APPLICATION)
NOW = int(time.time())
ENGINE.activate(json.dumps({
    "version": 1, "application": APPLICATION, "generation": 1,
    "not_before": NOW - 60, "expires_at": NOW + 365 * 86400,
    "mode": "enforce", "blocked": [],
    "rules": [{"id": resource, "effect": "allow", "operation": "http.request",
               "action": "GET", "resource": resource, "scope": "demo:read"}
              for resource in ("health", "items")],
    "rate": {"limit": 120, "window_seconds": 60, "max_subjects": 1},
}).encode())
ROUTES = {"/health": "health", "/items": "items", "/blocked": "blocked"}


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def do_GET(self):
        resource = ROUTES.get(self.path.split("?")[0])
        status, body, headers = 404, {"error": "not_found"}, {}
        if resource:
            # Synthetic public data only; request headers never grant authority.
            decision = ENGINE.decide(Input(
                principal=Principal(tenant="demo", subject="public-demo",
                                    scopes=("demo:read",), expires_at=int(time.time()) + 60),
                target_tenant="demo", operation="http.request",
                action=self.command, resource=resource,
            ))
            status, body = decision.status, {"error": decision.reason}
            headers["X-Kiwi-Decision"] = decision.reason
            if decision.retry_after:
                headers["Retry-After"] = str(decision.retry_after)
            if decision.allowed:
                body = {"service": APPLICATION, "sdk": "kiwidefender", "synthetic": True}
                body.update({"items": [{"name": "kiwi", "stock": 12}]} if resource == "items" else {"ok": True})
        encoded = (json.dumps(body) + "\n").encode()
        self.send_response(status)
        for key, value in {"Content-Type": "application/json", "Cache-Control": "no-store",
                           "Content-Length": str(len(encoded)), "Connection": "close", **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(encoded)

    do_POST = do_GET
    do_PUT = do_GET
    do_DELETE = do_GET
    do_PATCH = do_GET

    def log_message(self, _format, *_args):
        pass  # SDK decision logs omit client-controlled URLs and headers.


def log_decisions():
    while True:
        time.sleep(1)
        for decision in ENGINE.drain_events():
            print(json.dumps({"service": APPLICATION, **asdict(decision)}), flush=True)


if __name__ == "__main__":
    threading.Thread(target=log_decisions, daemon=True).start()
    # ponytail: one demo worker; use a production server when concurrent load matters.
    with HTTPServer((os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8085"))), Handler) as server:
        server.serve_forever()
