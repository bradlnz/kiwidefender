#!/usr/bin/env python3
"""Disposable internal Docker network: CouchDB, isolated portal, two real nodes.

No published ports, host PID namespace, Docker socket mounts or live credentials.
The package databases are labelled offline fixtures; collectors and scanners are real.
"""
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
COUCH = "apache/couchdb@sha256:f64db91fa08ecafada590785d3e3ebf8d9d7ecd7e5b8bc95d18fbdc74b2d5ac1"


def docker(*args, data=None, check=True):
    result = subprocess.run(["docker", *args], input=data, text=True,
                            capture_output=True, timeout=120)
    if check and result.returncode:
        # Credentials are only in stdin or private files, never command arguments.
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr}")
    return result


def main():
    prefix = "kdf-fleet-" + secrets.token_hex(6)
    image = prefix + ":local"
    containers = []
    uid = f"{os.getuid()}:{os.getgid()}"
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        root = Path(tmp)

        def private(name, value):
            path = root / name
            path.write_text(value)
            path.chmod(0o600)
            return path

        def run(name, *args):
            name = prefix + "-" + name
            containers.append(name)
            docker("run", "-d", "--name", name, *args)
            return name

        def probe(container, url, method="GET", body=None, headers=None, **extra):
            result = docker("exec", "-i", container, "/client", data=json.dumps(dict(
                URL=url, Method=method, Body=body, Headers=headers or {}, **extra)))
            return json.loads(result.stdout)

        def ready(container, url, headers=None):
            last = "no response"
            for _ in range(100):
                try:
                    last = probe(container, url, headers=headers)["status"]
                    if last == 200:
                        return
                except RuntimeError as error:
                    last = str(error)
                time.sleep(0.2)
            raise AssertionError(f"{container} did not become ready: {last}")

        try:
            subprocess.run(["go", "build", "-o", str(root / "client"), "./testdata/fleet-client"],
                           cwd=ROOT, env=dict(os.environ, CGO_ENABLED="0"), check=True)
            for name in ("kiwidefender", "kiwidefender-scan", "kiwidefender-portal"):
                shutil.copy2(ROOT / "bin" / name, root / name)
            docker("build", "-t", image, "-f", "-", str(root), data=
                   'FROM scratch\nCOPY client kiwidefender kiwidefender-scan kiwidefender-portal /\n')
            docker("network", "create", "--internal", prefix)
            docker("volume", "create", prefix)
            db_password = secrets.token_hex(32)
            envfile = private("couch.env", f"COUCHDB_USER=lab\nCOUCHDB_PASSWORD={db_password}\nERL_FLAGS=+S 2:2\n")
            private("couch.json", json.dumps({"username": "lab", "password": db_password}))
            private("master", secrets.token_hex(32))
            tokens = {node: secrets.token_hex(32) for node in ("edge-a", "edge-b")}
            private("appliances.json", json.dumps(tokens))
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(root / "index.key"), "-out", str(root / "index.crt"),
                            "-days", "1", "-subj", "/CN=index", "-addext", "subjectAltName=DNS:index"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            (root / "index.key").chmod(0o600)
            db = run("db", "--network", prefix, "--network-alias", "index",
                     "--env-file", str(envfile), "--user", "5984:5984", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--memory=256m", "--pids-limit=128",
                     "-v", f"{prefix}:/opt/couchdb/data",
                     "-v", f"{root / 'client'}:/client:ro",
                     "-v", f"{ROOT / 'deploy/couchdb.ini'}:/opt/couchdb/etc/local.d/10-lab.ini:ro", COUCH)
            basic = "Basic " + base64.b64encode(f"lab:{db_password}".encode()).decode()
            ready(db, "http://127.0.0.1:5984/", {"Authorization": basic})
            assert probe(db, "http://127.0.0.1:5984/lab", "PUT", headers={"Authorization": basic})["status"] == 201
            for name in ("state", "events"):
                (root / name).mkdir(mode=0o700)
            common = ["--user", uid, "--cap-drop=ALL", "--security-opt=no-new-privileges",
                      "--read-only", "--pids-limit=64", "--memory=256m"]
            portal = run("portal", "--network", "container:" + db, *common,
                         "-v", f"{root}:/lab:ro", "-v", f"{root / 'state'}:/lab/state", image, "/kiwidefender-portal",
                         "--local-ai=false", "--state-dir=/lab/state", "--events-dir=/lab/events",
                         "--master-key-file=/lab/master", "--ingest-listen=0.0.0.0:4330",
                         "--appliance-tokens-file=/lab/appliances.json",
                         "--ingest-tls-cert=/lab/index.crt", "--ingest-tls-key=/lab/index.key",
                         "--couchdb-url=http://127.0.0.1:5984/lab", "--couchdb-credentials-file=/lab/couch.json")
            # The browser stays loopback-only inside the portal/DB network namespace.
            # /client is run by docker exec; no HTTP forwarding bypasses origin checks.
            ready(portal, "http://127.0.0.1:4320/api/auth")
            origin = "http://127.0.0.1:4320"
            session = {}

            def api(method, path, body=None, auth=True):
                return probe(portal, origin + path, method, body,
                             {"Origin": origin, "Content-Type": "application/json", **(session if auth else {})})

            def login(name="admin", password="disposable-lab-password"):
                response = api("POST", "/api/login", {"username": name, "password": password}, auth=False)
                assert response["status"] == 200, response["status"]
                session.update({"Cookie": response["headers"]["Set-Cookie"][0].split(";", 1)[0],
                                "X-Kiwi-CSRF": json.loads(response["body"])["csrf"]})

            assert json.loads(api("GET", "/api/auth")["body"])["setup_required"]
            assert api("GET", "/api/overview", auth=False)["status"] == 401
            assert api("POST", "/api/setup", {"username": "admin", "password": "disposable-lab-password"})["status"] == 200
            assert api("POST", "/api/setup", {"username": "second", "password": "disposable-lab-password"})["status"] == 409
            login()
            assert api("POST", "/api/users", {"username": "reader", "password": "disposable-reader-password", "role": "viewer"})["status"] == 200
            login("reader", "disposable-reader-password")
            assert api("GET", "/api/users")["status"] == 403
            assert api("POST", "/api/providers", {})["status"] == 403
            login()

            nodes = {}
            def pending(node):
                return [p for p in (root / node / "spool").glob("*.json") if p.name != "cursor.json"]
            for node, token in tokens.items():
                directory = root / node
                (directory / "usr/lib/opkg").mkdir(parents=True)
                (directory / "usr/lib/opkg/status").write_text("Package: lab-fixture\nStatus: install ok installed\nVersion: 1.0\n")
                for name in ("events", "spool", "collector"):
                    (directory / name).mkdir(mode=0o700)
                private(node + "/token", token)
                shutil.copy2(root / "index.crt", directory / "index.crt")
                nodes[node] = run(node, "--hostname", node, "--network", prefix, *common,
                                 "-v", f"{directory}:/node:ro", "-v", f"{directory / 'collector'}:/collector",
                                 "-v", f"{directory / 'events'}:/node/events", "-v", f"{directory / 'spool'}:/node/spool",
                                 image, "/kiwidefender", "--token-file=/node/token",
                                 "--data-dir=/node/events", "--ingest-socket=/collector/ingest.sock",
                                 "--docker-socket=", "--interval=500ms")
                ready(nodes[node], "http://127.0.0.1:4319/healthz")
                response = probe(nodes[node], "http://127.0.0.1:4319/readyz", TokenFile="/node/token", Record=True)
                assert response["status"] == 200

            def scan(node, trusted=True, check=True):
                return docker("exec", nodes[node], "/kiwidefender-scan", "--once", "--root=/node",
                              "--index-url=https://index:4330", "--token-file=/node/token",
                              "--events-dir=/node/events", "--spool-dir=/node/spool",
                              "--tag=environment=docker-lab", "--tag=server=" + node,
                              *(["--ca-file=/node/index.crt"] if trusted else []), check=check)

            assert scan("edge-a", trusted=False, check=False).returncode != 0
            assert pending("edge-a"), "untrusted delivery lost its queue"
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(scan, nodes))

            def search(kind, node=""):
                response = api("GET", "/api/search?kind=" + kind + ("&appliance=" + node if node else ""))
                assert response["status"] == 200
                return json.loads(response["body"])

            def verify():
                packages = search("package")
                assert packages["total"] == 2, packages
                for node in nodes:
                    assert search("package", node)["total"] == 1
                    calls = search("agent.call", node)
                    assert calls["total"] == 1, (node, calls["total"])
                    assert calls["items"][0]["data"]["tool"] == "collector.health"
                    assert search("process.observed", node)["total"] > 0
                    assert not pending(node), [p.name for p in pending(node)]
                overview = json.loads(api("GET", "/api/overview")["body"])
                assert overview["storage_healthy"]
                assert len(overview["telemetry"]["calls"]) == 2
                assert len(overview["appliances"]) == 2

            verify()
            print("PASS: isolated Docker portal/CouchDB, first admin, RBAC, two concurrent TLS nodes, real collector health calls", flush=True)
            docker("stop", "-t", "10", portal)
            (root / "edge-a/usr/lib/opkg/status").write_text("Package: lab-fixture\nStatus: install ok installed\nVersion: 1.1\n")
            assert scan("edge-a", check=False).returncode != 0
            assert pending("edge-a")
            docker("start", portal)
            ready(portal, origin + "/api/auth")
            assert not json.loads(api("GET", "/api/auth")["body"])["setup_required"]
            login()
            scan("edge-a")
            verify()
            assert search("os.package.changed", "edge-a")["total"] == 1
            assert search("os.package.changed", "edge-b")["total"] == 0
            # A database process restart must retain both nodes and account roles.
            docker("stop", "-t", "10", portal)
            docker("restart", db)
            ready(db, "http://127.0.0.1:5984/", {"Authorization": basic})
            docker("start", portal)
            ready(portal, origin + "/api/auth")
            login()
            verify()
            for name in containers:
                config = json.loads(docker("inspect", name).stdout)[0]
                assert not config["HostConfig"]["PortBindings"]
                assert config["HostConfig"]["PidMode"] != "host"
                assert not any("docker.sock" in mount["Destination"] for mount in config["Mounts"])
            print("PASS: durable outage retry, separate node patch histories, portal and CouchDB restart, no duplicate calls or host exposure", flush=True)
        finally:
            for name in reversed(containers):
                docker("rm", "-f", "-v", name, check=False)
            docker("network", "rm", prefix, check=False)
            docker("volume", "rm", prefix, check=False)
            docker("image", "rm", image, check=False)


if __name__ == "__main__":
    main()
