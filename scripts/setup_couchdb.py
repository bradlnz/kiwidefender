#!/usr/bin/env python3
"""Start private, persistent development CouchDB and create the portal database."""
import base64
import json
from pathlib import Path
import secrets
import subprocess
import time
import urllib.error
import urllib.request

from provision_appliance import atomic, private_directory, read_private


def main():
    repo = Path(__file__).resolve().parent.parent
    root = repo / "portal-secrets"
    private_directory(root)
    credentials, environment = root / "couchdb.json", root / "couchdb.env"
    if credentials.exists():
        auth = json.loads(read_private(credentials))
    else:
        if environment.exists():
            raise ValueError("existing CouchDB environment has no matching credential file")
        auth = {"username": "kiwidefender", "password": secrets.token_hex(32)}
        atomic(credentials, json.dumps(auth).encode())
    if any(not isinstance(auth.get(k), str) or not auth[k] or any(c in auth[k] for c in "\r\n") for k in ("username", "password")):
        raise ValueError("invalid CouchDB credentials")
    encoded = f"COUCHDB_USER={auth['username']}\nCOUCHDB_PASSWORD={auth['password']}\n".encode()
    if environment.exists():
        if read_private(environment) != encoded:
            raise ValueError("CouchDB environment does not match the credential file")
    else:
        atomic(environment, encoded)
    subprocess.run(["docker", "compose", "-p", "kiwidefender-dev", "-f", str(repo / "deploy/compose.dev.yaml"), "up", "-d"], check=True)
    authorization = "Basic " + base64.b64encode(f"{auth['username']}:{auth['password']}".encode()).decode()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(method, path, data=None):
        req = urllib.request.Request("http://127.0.0.1:5984" + path, method=method,
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Authorization": authorization, "Content-Type": "application/json"})
        with opener.open(req, timeout=5) as response:
            return json.load(response)

    for attempt in range(30):
        try:
            info = request("GET", "/")
            break
        except (urllib.error.URLError, TimeoutError):
            if attempt == 29:
                raise
            time.sleep(1)
    try:
        request("PUT", "/kiwidefender")
    except urllib.error.HTTPError as error:
        if error.code != 412:
            raise
    else:
        member = {"names": [auth["username"]], "roles": []}
        request("PUT", "/kiwidefender/_security", {"admins": member, "members": member})
    print(f"CouchDB {info['version']} ready at http://127.0.0.1:5984/kiwidefender; credentials saved privately")


if __name__ == "__main__":
    main()
