#!/usr/bin/env python3
"""Real Engine integration: image build, process/call correlation, stats and lifecycle.
Creates only a uniquely named scratch test image/container and removes them on exit.
Requires Docker access. The monitoring daemon itself still makes GET requests only.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from smoke import UnixHTTP


def main():
    repo = Path(__file__).resolve().parents[1]
    binary = (repo / "bin/kiwidefender").resolve()
    suffix = secrets.token_hex(6)
    name = "kiwidefender-test-" + suffix
    image = name + ":local"
    token = secrets.token_hex(32)
    env = dict(os.environ, KIWIDEFENDER_TOKEN=token)
    subprocess.run(["docker", "version"], check=True, timeout=30)
    subprocess.run(["go", "build", "-o", "bin/docker-workload", "./testdata/workload"],
                   cwd=repo, env=dict(os.environ, CGO_ENABLED="0"), check=True, timeout=120)
    with tempfile.TemporaryDirectory(prefix="kdf-docker-") as tmp:
        root = Path(tmp)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        sock = runtime / "ingest.sock"
        daemon = None
        with (root / "stderr").open("w+") as log:
            try:
                (root / "docker-workload").write_bytes((repo / "bin/docker-workload").read_bytes())
                (root / "docker-workload").chmod(0o755)
                subprocess.run(["docker", "build", "-t", image, "-f", "-", str(root)],
                               input=b"FROM scratch\nCOPY docker-workload /workload\nENTRYPOINT [\"/workload\"]\n",
                               check=True, timeout=120)
                daemon = subprocess.Popen([str(binary), "--listen=", f"--ingest-socket={sock}",
                    f"--data-dir={root / 'data'}", "--interval=100ms", "--docker-interval=1s"],
                    env=env, stdout=log, stderr=log)
                for _ in range(200):
                    if daemon.poll() is not None:
                        raise RuntimeError("collector stopped")
                    connection = UnixHTTP(sock)
                    try:
                        connection.request("GET", "/readyz", headers={"Authorization": "Bearer " + token})
                        response = connection.getresponse()
                        status = response.status
                        response.read()
                        if status == 200:
                            break
                    except OSError:
                        pass
                    finally:
                        connection.close()
                    time.sleep(0.05)
                else:
                    raise AssertionError("Docker collector did not become ready")
                cid = subprocess.check_output(["docker", "run", "-d", "--name", name,
                    "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL", "--network=none",
                    "--security-opt=no-new-privileges", "--read-only", "--pids-limit=32",
                    "-e", "KIWIDEFENDER_TOKEN", "-v", f"{runtime}:/collector:ro", image],
                    env=env, text=True, timeout=30).strip()
                for _ in range(100):
                    output = subprocess.check_output(["docker", "logs", name], stderr=subprocess.STDOUT, timeout=10)
                    if b"call persisted" in output:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError("instrumented container did not persist its call")
                subprocess.run(["docker", "exec", name, "/workload", "--once"], check=True, timeout=20)
                subprocess.run(["docker", "stop", "-t", "5", name], check=True, timeout=15)
                time.sleep(1.2)
                daemon.terminate()
                assert daemon.wait(timeout=10) == 0
                records = [json.loads(x) for p in (root / "data").glob("events.jsonl*")
                           for x in p.read_text().splitlines()]
                calls = [r["data"] for r in records if r["kind"] == "agent.call"]
                assert len(calls) == 2, calls
                assert all(c.get("matched_container") == cid for c in calls), calls
                assert any(r["kind"] == "process.observed" and r["data"].get("container_id") == cid for r in records)
                assert any(r["kind"] == "docker.sample" and r["data"]["container_id"] == cid
                           and r["data"]["stats_available"] for r in records)
                actions = {r["data"]["action"] for r in records
                           if r["kind"] == "docker.event" and r["data"]["container_id"] == cid}
                assert {"start", "die", "exec_start"}.issubset(actions), actions
                assert token not in json.dumps(records)
                print("PASS: real Docker process/call correlation, resource samples, start/die/exec events, metadata privacy")
            finally:
                if daemon is not None and daemon.poll() is None:
                    daemon.kill()
                    daemon.wait(timeout=5)
                subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                subprocess.run(["docker", "image", "rm", "-f", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                if sys.exc_info()[0] is not None:
                    log.seek(0)
                    print(log.read(), file=sys.stderr)


if __name__ == "__main__":
    main()
