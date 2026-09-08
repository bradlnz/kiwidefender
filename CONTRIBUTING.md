# Contributing

KiwiDefender is a security engine for self-hosted infrastructure, licensed under
[Apache-2.0](LICENSE). Contributions are under that license unless explicitly agreed
otherwise. The repository is in private validation; this document does not authorize
publication, a repository visibility change or a registry release.

Use the Go toolchain in `.go-version`. Build with `make build portal`; run `make check`
and checks relevant to your change. Fleet changes also require `make docker-fleet-test`;
Docker collection changes require `make docker-test`. UI changes require the
Playwright checks documented in `docs/portal.md`. SDK checks are documented alongside
each package. Keep dependencies and changes focused on the supported behavior.

Describe the problem, resulting behavior, verification and remaining limitations in
pull requests. Use disposable evidence and credentials in tests and screenshots.
Never commit local credentials, provider keys, event logs, databases or customer data.
Report vulnerabilities privately according to `SECURITY.md`.

Keep package publication disabled and CI permissions read-only. Release validation,
secret/history review and explicit owner authorization must precede any public launch.
