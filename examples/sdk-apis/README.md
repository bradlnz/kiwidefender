# SDK test APIs

One dependency-free Go HTTP server runs as three separate services. It uses the
real `pkg/protection` admission engine and `pkg/agentcall` telemetry SDK. All data
is synthetic and the public-demo principal is fixed by the server. No payment,
stock mutation, external model or privileged operation is performed.

| Service | Request | Expected result |
|---|---|---|
| catalog | `GET /items` | 200, three sample products |
| payments | `POST /charge` | 500, `DemoPaymentError` |
| inventory | `GET /stock` | 500, recovered `DemoInventoryPanic` |
| all | `GET /ok` or `GET /health` | 200 |
| all | unconfigured method on a known route | SDK denies with 403 |

Build: `go build -o bin/kiwidefender-sdk-api ./examples/sdk-apis`.
Run with `--service=catalog --listen=127.0.0.1:8081`. Repeat using payments:8082
and inventory:8083. The process needs read access to the local collector token
(default `/etc/kiwidefender/token`) and its Unix socket. Use the supplied systemd
template and `/etc/kiwidefender-demo/SERVICE` containing `LISTEN=IP:PORT`.

Every admitted request returns `X-Kiwi-Trace-ID` and an `X-Kiwi-Telemetry` status.
An accepted export means the local collector synchronized the record; check the
portal to verify central delivery. Exceptions return only fixed error labels;
request bodies, secrets, exception messages and stack locals are not exported.

Search the portal's Agent calls or MCP `search_fleet` with
`{"kind":"agent.call","q":"sdk-demo.payments"}`. Process observations include
executable path, SHA256 and embedded Go build metadata where permissions allow.
The demo policy expires one year after startup and limits requests to 120/minute
per service. It is demonstration configuration, not application authentication.

Run the regression check with `go test ./examples/sdk-apis`.

## Node and Python SDK APIs

Two additional synthetic APIs use the actual packaged Node/Python authorization
SDKs. Their server-owned demo identity can read `/health` and `/items` only.
`GET /blocked` and `POST /items` return 403 from the SDK. Client scope/tenant
headers do not grant authority. These examples handle no real user data or writes.
The policy permits 120 requests per minute per process; restart after a year to
renew the demo policy. SDK decision metadata is drained to systemd logs once per
second, with no request bodies, credentials or client-controlled URLs.

| Runtime | VM endpoint | Source / Code scans artifact |
| --- | --- | --- |
| Node 24 | `http://10.10.0.31:8084/items` | `/opt/kiwidefender-sdk/node` |
| Python 3.13 | `http://10.10.0.31:8085/items` | `/opt/kiwidefender-sdk/python` |

Install SDK packages offline from each `vendor/` directory after verifying its
`SHA256SUMS`. Node uses `npm ci --offline --ignore-scripts`; Python uses a venv and
`pip install --no-index --find-links vendor -r requirements.txt`. The small archives
are built from this repository's private SDKs; neither registry publication nor
runtime dependencies are required. Python uses one standard-library HTTP worker,
suited to this small demo. Service units bind only the VM's lab interface.

The existing appliance scanner includes both directories in its hourly cycle;
Semgrep, ESLint and Ruff run on the VM. Code scans show source files, analyzer
coverage and findings. Dependency advisory coverage is reported separately and
may be partial for private SDK package names. The apps and their source stay on
the VM; only scanner reports go to the portal.

Verify the running APIs:

```sh
python3 examples/sdk-apis/test_apis.py http://10.10.0.31:8084 http://10.10.0.31:8085
```

Services: `kiwidefender-sdk-node` and `kiwidefender-sdk-python`.
Read SDK decisions with `journalctl -u kiwidefender-sdk-node -u kiwidefender-sdk-python`.

## License

Licensed under the [Apache License 2.0](../../LICENSE).
