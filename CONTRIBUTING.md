# Contributing to Agent Wallet

Start with the [architecture](docs/architecture.md) and [security boundaries](SECURITY.md). Report suspected vulnerabilities privately using the security policy. For bugs, include a minimal reproduction with synthetic data, the commit, platform, component versions and the first error.

## Local checks

Use Linux or macOS with Git, Make, Go 1.26.12, a C compiler for the race detector, Node.js 24 with npm, Python 3.9+ and OpenSSL. Run these commands from a checkout. The first build needs access to the Go and npm registries. The tests below use local fixtures and require no funded account or external RPC endpoint.

```sh
make build
./walletd/bin/walletd version
make fmt-check vet
make vectors-check
go -C walletd test -count=1 ./internal/domain/... ./internal/application/... ./internal/adapters/... ./tests/...
(cd cli && npm ci && npm test && node tests/integration/agent_skill_package.mjs agent/dist/main.js)
python3 -B -m unittest discover -s examples/docker-sepolia
```

For EVM changes, run `make -C walletd evm-integration` to exercise the in-memory chain. The [payment scenarios](cli/tests/integration/agent_payment.py) additionally need Anvil and built clients. The [Sepolia example](examples/docker-sepolia/) uses Docker. Keep real credentials and persistent wallet data outside the checkout.

## Which checks run on GitHub?

The [CI workflow](.github/workflows/ci.yml) runs the checks above on Go 1.26.12 for branch pushes and pull requests. Changes confined to guides, READMEs and dependency notes skip this run. The bundled Agent skill and third-party notices still trigger CI.

Before publishing, select **Actions → CI → Run workflow** on the release candidate and check the commit ID. Pushing a `v*` tag also triggers the full suite. Both paths test Go 1.26.12 and 1.27.x, add fuzzing and cross-compilation, and replace the focused Go test command with the two rounds below. Wait for both versions to pass before publishing. CI does not create a release.

## Full daemon and client checks

Use a clean commit and build the daemon and both CLIs as above. Allow loopback connections and temporary Unix sockets. The [test runner](cli/tests/integration/full_walletd.py) calls the Make targets with the `agentcli` build tag. It groups long MPC tests into processes with a ten-minute timeout each. The race round uses the first round's test inventory and timings. Use the same checkout and evidence directory for both rounds.

```sh
export WALLETD_LIFECYCLE_TEST_BINARY="$PWD/walletd/bin/walletd"
evidence="$(mktemp -d)"
python3 -B cli/tests/integration/full_walletd.py test "$evidence" --jobs 2 &&
  python3 -B cli/tests/integration/full_walletd.py race "$evidence" --jobs 2
```

Check `test/summary.json`, `race/summary.json` and the corresponding group logs under the evidence directory. Inspect skipped tests separately. Release artifact, container and audit export checks may require additional fixtures. Keep evidence local and redact diagnostics before sharing.

## Submitting a change

- Keep each change focused. Include a regression test and update any affected commands, protocol examples and translations.
- Use `make fmt` for Go formatting. Run the relevant tests and list any skipped checks in the pull request.
- Preserve the [SQLite baseline](walletd/migrations/) and published test vectors. Explain compatibility and recovery implications for changes to persistent or signed data.
- Use an English Conventional Commits title such as `fix: resume an interrupted payment by request ID`.
- Never include passwords, seeds, shares, recovery packages, private RPC URLs, wallet databases or unredacted logs.
