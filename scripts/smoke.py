#!/usr/bin/env python3
"""Linux end-to-end smoke test. Uses only a temporary Unix socket and directory."""
import datetime
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender").resolve()
    token = secrets.token_hex(32)
    env = dict(os.environ, KIWIDEFENDER_TOKEN=token)
    with tempfile.TemporaryDirectory(prefix="kdf-smoke-") as temp:
        root = Path(temp)
        sock = root / "ingest.sock"
        command = [str(binary), "--listen=", f"--ingest-socket={sock}",
                   f"--data-dir={root / 'data'}", "--docker-socket=", "--interval=100ms"]
        with (root / "stderr").open("w+") as log:
            daemon = subprocess.Popen(command, env=env, stdout=log, stderr=log)
            child = None
            try:
                def request(method, path, body=None, auth=True):
                    connection = UnixHTTP(sock)
                    headers = {"Content-Type": "application/json"}
                    if auth:
                        headers["Authorization"] = "Bearer " + token
                    try:
                        connection.request(method, path, body=body, headers=headers)
                        response = connection.getresponse()
                        return response.status, response.read()
                    finally:
                        connection.close()

                for _ in range(100):
                    if daemon.poll() is not None:
                        raise RuntimeError("daemon stopped during startup")
                    try:
                        if request("GET", "/readyz")[0] == 200:
                            break
                    except (OSError, http.client.HTTPException):
                        pass
                    time.sleep(0.05)
                else:
                    raise AssertionError("daemon never became ready")
                assert request("GET", "/metrics", auth=False)[0] == 401
                assert request("GET", "/metrics")[0] == 200
                second = subprocess.run(command, env=env, capture_output=True, timeout=5)
                assert second.returncode != 0 and b"already in use" in second.stderr
                child = subprocess.Popen(["sleep", "30"])
                child_pid = child.pid
                def wait_for_process_event(kind):
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        if daemon.poll() is not None:
                            raise RuntimeError("daemon stopped before " + kind)
                        # Only the final, unterminated line can be in flight.
                        # Completed malformed records must still fail this test.
                        live_data = (root / "data/events.jsonl").read_bytes()
                        completed = [json.loads(line) for line in live_data.split(b"\n")[:-1]]
                        if any(r["kind"] == kind and r["data"]["pid"] == child_pid for r in completed):
                            return
                        time.sleep(0.05)
                    raise AssertionError("process event not persisted: " + kind)

                wait_for_process_event("process.observed")
                stat = Path("/proc/self/stat").read_text()
                start_ticks = int(stat[stat.rfind(")") + 2:].split()[19])
                now = datetime.datetime.now(datetime.timezone.utc)
                call = {
                    "trace_id": secrets.token_hex(16), "span_id": secrets.token_hex(8),
                    "operation": "execute_tool", "tool": "smoke", "status": "ok",
                    "started_at": (now - datetime.timedelta(milliseconds=20)).isoformat(),
                    "ended_at": now.isoformat(), "process": {
                        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                        "pid_namespace": os.readlink("/proc/self/ns/pid"),
                        "pid": os.getpid(), "start_ticks": start_ticks}}
                assert request("POST", "/v1/agent-calls", json.dumps({"calls": [call]}))[0] == 202
                assert request("POST", "/v1/agent-calls", json.dumps({"calls": [call], "prompt": "must-not-persist"}))[0] == 400
                child.terminate()
                child.wait(timeout=3)
                wait_for_process_event("process.disappeared")
                daemon.terminate()
                assert daemon.wait(timeout=5) == 0
                records = [json.loads(line) for line in (root / "data/events.jsonl").read_text().splitlines()]
                calls = [r["data"] for r in records if r["kind"] == "agent.call"]
                assert len(calls) == 1 and calls[0]["correlation"] == "matched_self_reported_identity"
                assert any(r["kind"] == "process.observed" and r["data"]["pid"] == child_pid for r in records)
                assert any(r["kind"] == "process.disappeared" and r["data"]["pid"] == child_pid for r in records)
                assert "must-not-persist" not in json.dumps(records)
                print("PASS: process observation/disappearance, call correlation, auth, metadata rejection, storage lock and graceful persistence")
            finally:
                if child is not None and child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=5)
                if daemon.returncode not in (0, None) or sys.exc_info()[0] is not None:
                    log.seek(0)
                    print(log.read(), file=sys.stderr)


if __name__ == "__main__":
    main()
