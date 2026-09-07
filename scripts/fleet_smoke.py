#!/usr/bin/env python3
"""Offline HTTPS integration: two appliance processes, durable queue and rotation."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from portal_smoke import PortalHarness


def main():
    portal = sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender-portal"
    scanner = str(
        Path(sys.argv[2] if len(sys.argv) > 2 else "bin/kiwidefender-scan").resolve()
    )
    harness = PortalHarness(portal, tls=True)
    try:
        token_map = harness.secrets / "appliances.json"
        provision = [
            sys.executable,
            str(Path(__file__).with_name("provision_appliance.py")),
            "--tokens-file",
            str(token_map),
        ]
        credentials = {}
        for identity in ("edge-a", "edge-b"):
            token_file = harness.secrets / f"{identity}.token"
            command = provision + ["--id", identity, "--output-token", str(token_file)]
            created = subprocess.run(command, check=True, capture_output=True)
            credentials[identity] = token_file.read_text().strip()
            assert credentials[identity].encode() not in created.stdout
            assert token_file.stat().st_mode & 0o077 == 0
            assert subprocess.run(command, capture_output=True).returncode != 0
        harness.process.send_signal(signal.SIGHUP)
        time.sleep(0.1)
        for identity, token in credentials.items():
            root = harness.root / identity
            (root / "usr/lib/opkg").mkdir(parents=True)
            (root / "usr/lib/opkg/status").write_text(
                "Package: fixture-lib\nStatus: install ok installed\nVersion: 1.0\n"
            )
            token_file = harness.secrets / f"{identity}.token"
            token_file.write_text(token)
            token_file.chmod(0o600)
            command = [
                scanner,
                "--once",
                f"--root={root}",
                f"--index-url=https://127.0.0.1:{harness.ingest_port}",
                f"--token-file={token_file}",
                f"--spool-dir={root / 'spool'}",
                "--tag",
                "environment=test",
                "--tag",
                f"server={identity}",
            ]
            # A private CA must be trusted explicitly; failed delivery stays queued.
            rejected = subprocess.run(command, capture_output=True, timeout=30)
            assert rejected.returncode != 0
            assert list((root / "spool").glob("*.json"))
            subprocess.run(
                command + [f"--ca-file={harness.cert}"], check=True, timeout=30
            )
            assert not list((root / "spool").glob("*.json"))

        harness.login()
        status, body, _ = harness.request(
            "GET", "/api/search?kind=package&tag=environment%3Dtest&limit=1"
        )
        result = json.loads(body)
        assert status == 200 and result["total"] == 2 and len(result["items"]) == 1
        assert result["items"][0]["data"]["package"]["manager"] == "opkg"
        status, body, _ = harness.request(
            "GET", "/api/search?kind=package&appliance=edge-a"
        )
        assert status == 200 and json.loads(body)["total"] == 1

        old = credentials["edge-a"]
        subprocess.run(
            provision
            + [
                "--id",
                "edge-a",
                "--output-token",
                str(harness.secrets / "edge-a.token"),
                "--rotate",
            ],
            check=True,
            capture_output=True,
        )
        credentials["edge-a"] = (harness.secrets / "edge-a.token").read_text().strip()
        harness.process.send_signal(signal.SIGHUP)
        heartbeat = {
            "format": "kiwidefender.heartbeat/v1",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "complete": False,
        }
        for _ in range(50):
            if (
                harness.ingest(heartbeat, "/v1/heartbeat", credentials["edge-a"])[0]
                == 200
            ):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("rotated credential never accepted")
        assert harness.ingest(heartbeat, "/v1/heartbeat", old)[0] == 401
        harness.stop(kill=True)
        harness.start()
        harness.login()
        status, body, _ = harness.request("GET", "/api/search?kind=package")
        assert status == 200 and json.loads(body)["total"] == 2
        print(
            "PASS: two appliance processes over verified TLS, untrusted CA rejection, durable retry, identity isolation, tag search, credential rotation and restart"
        )
    finally:
        harness.close()


if __name__ == "__main__":
    main()
