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
