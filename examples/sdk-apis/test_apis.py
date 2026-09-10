"""Check both running demos: python3 test_apis.py NODE_URL PYTHON_URL."""
import json
import sys
import urllib.error
import urllib.request


def check(base, service):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for method, path, status in [("GET", "/health", 200), ("GET", "/items", 200),
                                 ("GET", "/blocked", 403), ("POST", "/items", 403),
                                 ("GET", "/missing", 404)]:
        request = urllib.request.Request(base + path, method=method,
                                         headers={"X-Scopes": "admin", "X-Tenant": "admin"})
        try:
            response = opener.open(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            assert response.status == status, (service, method, path, response.status)
            body = json.load(response)
            assert response.headers["Cache-Control"] == "no-store"
            if status == 200:
                assert body["service"] == service and body["synthetic"] is True
                assert response.headers["X-Kiwi-Decision"] == "rule_allowed"
            if status == 403:
                assert body["error"] == "no_matching_allow"
                assert response.headers["X-Kiwi-Decision"] == "no_matching_allow"
    print(f"PASS {service}: real SDK allow/deny, unknown routes, forged scope headers rejected")


if __name__ == "__main__":
    node, python = sys.argv[1:] or ["http://127.0.0.1:8084", "http://127.0.0.1:8085"]
    check(node, "sdk-demo.node")
    check(python, "sdk-demo.python")
