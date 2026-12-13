# walletd

The Go daemon runs a Local node (A), a Policy node (B), or an optional backup service (S). Run one process per node with separate keys, configuration and data. Start with the [Sepolia guide](../docs/getting-started.md) or read the [architecture walkthrough](../docs/architecture.md).

## Build and inspect

From the repository root on macOS or Linux, with Go 1.26.12 and Make installed, run

```sh
make build
./walletd/bin/walletd version
```

For development use `make -C walletd fmt-check vet` and `make vectors-check`. The [contributor guide](../CONTRIBUTING.md) covers the test suite, including the optional in-memory EVM test.

## Find the implementation

| Area | Code |
| --- | --- |
| Executable, configuration and wiring | [cmd/walletd](cmd/walletd/) · [bootstrap](internal/bootstrap/) |
| Signing and lifecycle rules | [domain](internal/domain/) · [application](internal/application/) |
| Identity, authorization and replay | [auth](internal/application/auth/) · [management](internal/application/management/) |
| Wallet material and signing | [key runtime](internal/application/keyruntime/) · [Local HD](internal/adapters/localhd/) · [Taurus CMP](internal/adapters/mpc/tauruscmp/) |
| Peer protocol and signing gate | [pairing](internal/application/pairing/) · [MPC sessions](internal/application/mpcsession/) |
| API and chain access | [API](internal/adapters/api/) · [EVM](internal/adapters/chain/evm/) |
| Durability | [SQLite baseline](migrations/) · [storage](internal/adapters/storage/) · [workers](internal/workers/) |

Use a new database for each role. Keep administrative access separate from Agent access. Read the [security boundaries](../SECURITY.md) and [dependency notes](DEPENDENCIES.md) before handling test assets.
