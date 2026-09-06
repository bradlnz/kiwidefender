#!/usr/bin/env python3
"""Live Linux crash recovery and credential-rotation checks. No Docker required."""
import datetime
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

from smoke import UnixHTTP


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "bin/kiwidefender").resolve()
    with tempfile.TemporaryDirectory(prefix="kdf-recovery-") as tmp:
        root = Path(tmp)
        token_file = root / "token"
        token = secrets.token_hex(32)
        token_file.write_text(token + "\n")
        token_file.chmod(0o600)
        sock = root / "ingest.sock"
        command = [str(binary), "--listen=", f"--ingest-socket={sock}",
                   f"--token-file={token_file}", f"--data-dir={root / 'data'}",
                   "--docker-socket=", "--interval=100ms"]
        daemon = None
        with (root / "stderr").open("w+") as log:
            def request(method, path, credential, body=None):
                connection = UnixHTTP(sock)
                try:
                    connection.request(method, path, body=body, headers={
                        "Content-Type": "application/json", "Authorization": "Bearer " + credential})
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()

            def start():
                process = subprocess.Popen(command, stdout=log, stderr=log)
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("collector failed during startup")
                    try:
                        if request("GET", "/readyz", token)[0] == 200:
                            return process
                    except OSError:
                        pass
                    time.sleep(0.05)
                process.kill()
                process.wait(timeout=5)
                raise AssertionError("collector never became ready")

            try:
                daemon = start()
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                call = {"trace_id": secrets.token_hex(16), "span_id": secrets.token_hex(8),
                        "operation": "chat", "status": "ok", "started_at": now, "ended_at": now}
                code, response = request("POST", "/v1/agent-calls", token, json.dumps({"calls": [call]}))
                assert code == 202 and json.loads(response)["durability"] == "local_fsync"
                daemon.kill()
                daemon.wait(timeout=5)
                # Intentionally append an interrupted tail while the collector is stopped.
                with (root / "data/events.jsonl").open("ab") as output:
                    output.write(b'{"interrupted":')
                    output.flush()
                    os.fsync(output.fileno())
                daemon = start()  # must recover the stale socket and partial log tail
                # A live buffered writer may expose an unfinished final line.
                # Validate every completed record; only the unterminated tail is ignored.
                live_data = (root / "data/events.jsonl").read_bytes()
                records = [json.loads(x) for x in live_data.split(b"\n")[:-1]]
                assert any(r["kind"] == "agent.call" and r["data"]["span_id"] == call["span_id"] for r in records)
                newer = secrets.token_hex(32)
                replacement = root / "token.new"
                replacement.write_text(newer + "\n")
                replacement.chmod(0o600)
                os.replace(replacement, token_file)
                daemon.send_signal(signal.SIGHUP)
                for _ in range(100):
                    if request("GET", "/metrics", newer)[0] == 200:
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("new credential not activated")
                assert request("GET", "/metrics", token)[0] == 401
                token_file.write_text("invalid\n")
                daemon.send_signal(signal.SIGHUP)
                time.sleep(0.1)
                assert request("GET", "/metrics", newer)[0] == 200
                daemon.terminate()
                assert daemon.wait(timeout=5) == 0
                records = [json.loads(x) for x in (root / "data/events.jsonl").read_text().splitlines()]
                assert any(r["kind"] == "agent.started" and r["data"]["recovered_partial_bytes"] > 0 for r in records)
                print("PASS: fsynced acknowledgement survives SIGKILL; stale socket/tail recovery; atomic token reload; invalid reload retains credential")
            finally:
                if daemon is not None and daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=5)
                if sys.exc_info()[0] is not None:
                    log.seek(0)
                    print(log.read(), file=sys.stderr)


if __name__ == "__main__":
    main()
