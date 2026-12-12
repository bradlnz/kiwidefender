#!/usr/bin/env python3
"""Local ingress acceptance against Cloud's existing native HTTP fixture; no provider credentials."""
import argparse
import http.client
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


def request(port, path, body=None, media=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": media} if media else {}
        connection.request("POST" if body is not None else "GET", path, body, headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloud-source", type=Path, default=Path.home() / "code/placecontext-cloud-infra")
    parser.add_argument("--binary", type=Path, default=Path("bin/kiwidefender"))
    parser.add_argument("--portal-url", default="")
    parser.add_argument("--appliance-token-file", type=Path)
    args = parser.parse_args()
    if bool(args.portal_url) != bool(args.appliance_token_file):
        parser.error("portal-url and appliance-token-file must be supplied together")
    target = args.cloud_source / "target/debug/placecontext-cloud"
    if not target.is_file():
        parser.error("Build the Cloud native fixture first: cargo build --locked --bin placecontext-cloud")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    # Match Cloud's tests/http.rs fixture. No inherited credentials or deployment configuration.
    environment = {
        "CLOUDFLARE_ACCOUNT_ID": "0" * 32,
        "SIGNUP_D1_DATABASE_ID": "00000000-0000-0000-0000-000000000000",
        "CLOUDFLARE_API_TOKEN": "unused-fixture",
        "SIGNUP_ORIGIN": "https://cloud.example.test",
        "SIGNUP_TENANT_SUFFIX": "tenant.example.test",
        "SIGNUP_STRIPE_TEST_KEY": "sk_test_fixture",
        "SIGNUP_STRIPE_TEST_PRICE": "price_fixture",
        "SIGNUP_STRIPE_WEBHOOK_SECRET": "whsec_fixture",
        "SIGNUP_PLAN_CENTS": "2400",
        "SIGNUP_PLAN_DISPLAY": "Synthetic ingress test",
        "SIGNUP_MAIL_FROM": "signup@example.test",
        "SIGNUP_SMTP_HOST": "smtp.example.test",
        "SIGNUP_SMTP_USER": "fixture",
        "SIGNUP_SMTP_PASSWORD": "fixture",
        "SIGNUP_BIND_ADDRESS": "127.0.0.1",
        "SIGNUP_PORT": str(port),
    }
    with tempfile.TemporaryDirectory(prefix="kiwi-ingress-cloud-") as directory:
        directory = Path(directory)
        processes = []
        with (directory / "cloud.log").open("w") as cloud_log, (directory / "ingress.log").open("w") as log, (directory / "decisions.jsonl").open("w") as decisions:
            try:
                cloud = subprocess.Popen([str(target)], env=environment, stdout=cloud_log, stderr=cloud_log)
                processes.append(cloud)
                for _ in range(100):
                    assert cloud.poll() is None, "Cloud fixture exited at startup"
                    try:
                        assert request(port, "/healthz") == (200, b"ok")
                        break
                    except OSError:
                        time.sleep(.05)
                else:
                    raise AssertionError("Cloud fixture never became ready")
                command = [str(args.binary.resolve()), "ingress", "--listen=127.0.0.1:0", f"--upstream=http://127.0.0.1:{port}"]
                if args.portal_url:
                    command.extend([f"--portal-url={args.portal_url}", f"--appliance-token-file={args.appliance_token_file}", f"--spool-dir={directory}/spool"])
                proxy = subprocess.Popen(command, stdout=decisions, stderr=log)
                processes.append(proxy)
                for _ in range(100):
                    assert proxy.poll() is None, "Ingress exited at startup"
                    match = re.search(r"listening on http://127\.0\.0\.1:(\d+)", (directory / "ingress.log").read_text())
                    if match:
                        proxy_port = int(match[1])
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("Ingress never became ready")
                checks = [
                    ("health passthrough", "/healthz", None, None, 200),
                    ("Cloud sign-in page", "/start", None, None, 200),
                    ("static stylesheet", "/assets/cloud.css", None, None, 200),
                    ("application authentication retained", "/oauth/userinfo", None, None, 401),
                    ("SQL signature", "/start?q=UNION+SELECT+password", None, None, 403),
                    ("XSS signature", "/start?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", None, None, 403),
                    ("path traversal", "/assets/../private", None, None, 403),
                    ("ambiguous JSON", "/start", '{"email":"one","email":"two"}', "application/json", 400),
                    ("body size limit", "/start", "x" * (262144 + 1), "text/plain", 413),
                    ("unsupported XML", "/start", "<request/>", "application/xml", 415),
                ]
                for label, path, body, media, expected in checks:
                    actual, response = request(proxy_port, path, body, media)
                    assert actual == expected, f"{label}: {actual}, expected {expected}"
                    if label == "Cloud sign-in page":
                        assert b"PlaceContext" in response and b'<form method="post" action="/start"' in response
                    print(f"PASS: {label} ({actual})")
                for _ in range(100):
                    # Independent reads must not move the child's write offset; wait for complete lines.
                    lines = (directory / "decisions.jsonl").read_text().split("\n")[:-1]
                    rows = [json.loads(line) for line in lines if line.strip()]
                    reports = [row for row in rows if "outcome" in row]
                    alerts = [row for row in rows if row.get("kind") == "security.indicator"]
                    if len(reports) >= len(checks):
                        break
                    time.sleep(.02)
                assert len(reports) == len(checks), "inspection reports missing"
                assert len(alerts) == 6, "risk alerts missing"
                assert {row["data"]["risk_category"] for row in alerts} == {"injection", "cross_site_scripting", "path_traversal", "malformed_input", "resource_limit", "unsupported_content"}
                assert sum(row["outcome"] == "blocked" for row in reports) == 3
                assert all(set(row) <= {"allowed", "status", "outcome", "reason", "signal", "scanner", "sha256"} for row in reports), "unexpected request data in reports"
                if args.portal_url:
                    for _ in range(150):
                        if not list((directory / "spool").glob("*.json")):
                            break
                        time.sleep(.05)
                    else:
                        raise AssertionError("Portal did not acknowledge risk alerts")
                    print("PASS: portal acknowledged six risk-category alerts")
                print("PASS: redacted inspection reports and categorized risk alerts; actual local Cloud binary used")
            finally:
                for process in reversed(processes):
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=6)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait(timeout=3)


if __name__ == "__main__":
    main()
