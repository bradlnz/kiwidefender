#!/usr/bin/env python3
"""Live, offline portal integration test. All keys/reports are synthetic fixtures."""

import http.client
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time


def navigate(page, view, reload=False):
    target = page.locator(f"[data-view={view}]")
    if not reload and target.get_attribute("aria-current") == "page":
        return
    group = target.locator("xpath=ancestor::details")
    if group.count() and group.get_attribute("open") is None:
        group.locator("summary").click()
    target.click()


def refresh(page):
    navigate(page, page.locator('[data-view][aria-current="page"]').get_attribute('data-view'), reload=True)


class PortalHarness:
    def __init__(self, binary, tls=False):
        self.temp = tempfile.TemporaryDirectory(prefix="kdf-portal-")
        self.root = Path(self.temp.name)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir(mode=0o700)
        self.admin = secrets.token_hex(32)
        self.appliance = secrets.token_hex(32)
        for name, value in (("admin", self.admin), ("master", secrets.token_hex(32))):
            path = self.secrets / name
            path.write_text(value + "\n")
            path.chmod(0o600)
        appliance_path = self.secrets / "appliances.json"
        appliance_path.write_text(json.dumps({"test-edge": self.appliance}))
        appliance_path.chmod(0o600)

        self.tls = tls
        if tls:
            self.cert = self.secrets / "index.crt"
            self.key = self.secrets / "index.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(self.key),
                    "-out",
                    str(self.cert),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.key.chmod(0o600)
        self.events = self.root / "events"
        self.events.mkdir(mode=0o700)
        self.log = (self.root / "stderr").open("w+")
        self.command = [
            str(Path(binary).resolve()),
            "--listen=127.0.0.1:0",
            "--local-ai=false",
            f"--state-dir={self.root / 'state'}",
            f"--events-dir={self.events}",
            f"--admin-token-file={self.secrets / 'admin'}",
            "--auth-mode=token",
            f"--master-key-file={self.secrets / 'master'}",
            "--ingest-listen=127.0.0.1:0",
            f"--appliance-tokens-file={appliance_path}",
        ]
        if tls:
            self.command.extend(
                [f"--ingest-tls-cert={self.cert}", f"--ingest-tls-key={self.key}"]
            )
        self.process = None
        self.cookie = ""
        self.csrf = ""
        self.start()

    def start(self):
        self.log.seek(0)
        self.log.truncate()
        self.process = subprocess.Popen(self.command, stdout=self.log, stderr=self.log)
        for _ in range(150):
            if self.process.poll() is not None:
                self.log.seek(0)
                raise RuntimeError(self.log.read())
            self.log.seek(0)
            output = self.log.read()
            match = re.search(r"origin=(http://127\.0\.0\.1:(\d+))", output)
            ingest = re.search(
                r"scan index ingestion started.*address=127\.0\.0\.1:(\d+)", output
            )
            if match and ingest:
                self.origin, self.port = match.group(1), int(match.group(2))
                self.ingest_port = int(ingest.group(1))
                return
            time.sleep(0.05)
        self.log.seek(0)
        raise AssertionError("portal never started:\n" + self.log.read())

    def stop(self, kill=False):
        if self.process and self.process.poll() is None:
            (self.process.kill if kill else self.process.terminate)()
            result = self.process.wait(timeout=10)
            assert result == (-9 if kill else 0), result

    def request(self, method, path, data=None, auth=True, origin=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/json", "Origin": origin or self.origin}
        if auth:
            headers.update({"Cookie": self.cookie, "X-Kiwi-CSRF": self.csrf})
        try:
            connection.request(
                method, path, json.dumps(data) if data is not None else None, headers
            )
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def login(self):
        status, body, headers = self.request(
            "POST", "/api/login", {"token": self.admin}, auth=False
        )
        assert status == 200, (status, body)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = json.loads(body)["csrf"]

    def ingest(self, data, path="/v1/scans", token=None):
        if self.tls:
            connection = http.client.HTTPSConnection(
                "127.0.0.1",
                self.ingest_port,
                timeout=5,
                context=ssl.create_default_context(cafile=self.cert),
            )
        else:
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.ingest_port, timeout=5
            )
        try:
            connection.request(
                "POST",
                path,
                json.dumps(data),
                {
                    "Authorization": "Bearer " + (token or self.appliance),
                    "Content-Type": "application/json",
                },
            )
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def close(self):
        self.stop()
        self.log.close()
        self.temp.cleanup()


def fixture():
    return {
        "format": "kiwidefender.scan/v1",
        "artifact": "TEST FIXTURE — not a deployed module",
        "artifact_type": "go_module",
        "scanned_at": "2026-01-01T00:00:00Z",
        "source": "kiwidefender_osv",
        "scanner_version": "test",
        "packages": 1,
        "tags": {"environment": "test", "region": "brisbane"},
        "inventory": [
            {
                "name": "example-package",
                "version": "v1.0.0",
                "manager": "go",
                "target": "go.mod",
                "ecosystem": "Go",
            }
        ],
        "findings": [
            {
                "advisory": "TEST-ADVISORY-001",
                "package": "example-package",
                "installed": "v1.0.0",
                "fixed": "v1.1.0",
                "severity": "HIGH",
                "severity_source": "OSV",
                "target": "go.mod",
                "title": "<img src=x onerror=window.pwned=true>",
            }
        ],
    }


def runtime_fixture():
    """Labelled synthetic metadata for browser tests/documentation, never host data."""
    now = datetime.now(timezone.utc)
    events = []
    for i in range(1, 4):
        identity = {"boot_id": "demo-boot", "pid_namespace": "demo-namespace", "pid": 100 + i, "start_ticks": i * 1000}
        records = {
            "process.sample": {"key": f"demo-process-{i}", "identity": identity, "pid": 100 + i,
                               "ppid": 1, "name": f"demo-worker-{i}", "state": "S", "uid": 1000,
                               "threads": i + 1, "cpu_ticks": i * 1234, "cpu_percent": i * 17.5,
                               "rss_bytes": i * 64 * 1024 * 1024, "virtual_bytes": 512 * 1024 * 1024,
                               "read_bytes": i * 1024, "write_bytes": i * 512, "container_id": str(i) * 64},
            "docker.sample": {"container_id": str(i) * 64, "name": f"demo-container-{i}",
                              "image": "demo/workload:documentation", "state": "running", "stats_available": True,
                              "memory_bytes": i * 64 * 1024 * 1024, "memory_limit_bytes": 256 * 1024 * 1024,
                              "cpu_usage_ns": i * 1000000, "system_cpu_usage_ns": 1000000000, "online_cpus": 4,
                              "pids": i * 3, "rx_bytes": i * 4096, "tx_bytes": i * 2048},
            "agent.call": {"trace_id": str(i) * 32, "span_id": str(i) * 16, "operation": "execute_tool",
                           "agent": "demo-agent", "tool": f"demo.tool-{i}", "status": "error" if i == 3 else "ok",
                           "started_at": (now - timedelta(milliseconds=i * 400)).isoformat(), "ended_at": now.isoformat(),
                           "duration_ns": i * 400000000, "process": identity, "call_key": f"demo-call-{i}",
                           "correlation": "unmatched_self_reported_identity"},
        }
        for kind, data in records.items():
            events.append({"schema_version": 1, "id": f"demo-{kind}-{i}", "boot_id": "demo-boot",
                           "observed_at": now.isoformat(), "kind": kind, "data": data})
    return {"format": "kiwidefender.events/v1", "tags": {"environment": "demo"}, "events": events}


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    h = PortalHarness(binary)
    try:
        assert h.request("GET", "/api/overview", auth=False)[0] == 401
        h.login()
        assert (
            h.request("POST", "/api/providers", {}, origin="https://attacker.invalid")[
                0
            ]
            == 403
        )
        assert h.ingest(fixture())[0] == 200
        key = secrets.token_hex(32)
        assert (
            h.request(
                "POST",
                "/api/providers",
                {"id": "openai", "key": key, "model": "test-model", "enabled": False},
            )[0]
            == 200
        )
        status, body, _ = h.request("GET", "/api/overview")
        result = json.loads(body)
        assert status == 200 and len(result["findings"]) == 1
        assert key.encode() not in body and b"SECRET-" not in body
        assert (
            h.request(
                "POST",
                "/api/findings/triage",
                {"id": result["findings"][0]["id"], "status": "investigating"},
            )[0]
            == 200
        )
        assert (
            h.request(
                "POST",
                "/api/findings/explain",
                {
                    "provider": "openai",
                    "finding_id": result["findings"][0]["id"],
                    "consent": False,
                },
            )[0]
            == 400
        )
        for file in (h.root / "state").iterdir():
            if file.is_file():
                assert key.encode() not in file.read_bytes()
                assert file.stat().st_mode & 0o777 == 0o600
        old_cookie = h.cookie
        h.stop(kill=True)
        h.start()
        h.cookie = old_cookie
        assert h.request("GET", "/api/overview")[0] == 401
        h.login()
        result = json.loads(h.request("GET", "/api/overview")[1])
        assert result["findings"][0]["status"] == "investigating"
        assert result["providers"][0]["configured"]
        assert (
            h.request("POST", "/api/providers", {"id": "openai", "remove": True})[0]
            == 200
        )
        assert h.request("POST", "/api/logout", {})[0] == 200
        assert h.request("GET", "/api/overview")[0] == 401
        print(
            "PASS: live portal auth/CSRF, authenticated tagged appliance ingestion, triage, key encryption, restart, logout"
        )
    finally:
        h.close()


if __name__ == "__main__":
    main()
