# Dependencies and security checks

The runtime module is [walletd/go.mod](go.mod). Its checksums are committed in [go.sum](go.sum). The [in-memory EVM harness](tests/evmintegration/) has its own module file. The CLI workspace uses a [separate lockfile](../cli/package-lock.json).

| Component | Role |
| --- | --- |
| modernc.org/sqlite | Local database accessed by the storage adapter |
| golang.org/x/crypto | Password protection, key derivation and authenticated encryption |
| github.com/cosmos/go-bip39 and btcsuite | Local HD mnemonic and derivation support |
| github.com/ethereum/go-ethereum | EVM types, signatures, transaction encoding and RPC |
| github.com/taurusgroup/multi-party-sig | Two-party CMP key generation, signing and refresh |
| github.com/coder/websocket | Peer transport |

## Reproduce the checks

Run from the repository root. Module verification checks the local module cache. Vulnerability checks require network access and their results can change as advisories are updated.

```sh
go -C walletd mod verify
go -C walletd test ./tests -run 'Test(WalletdTaurusDependencyGraphExcludesOT|TaurusImportsStayInCMPAdapter)'
make security-scan
(cd cli && npm ci && npm audit)
```

## Taurus review

The daemon pins `github.com/taurusgroup/multi-party-sig` at `d489e309bba4` through the exact pseudo-version in the module file. Only the [CMP adapter](internal/adapters/mpc/tauruscmp/) imports Taurus directly in production.

**Known nonzero scan result**. The Go scanner reports [GO-2024-3288](https://pkg.go.dev/vuln/GO-2024-3288). The [upstream advisory](https://github.com/taurushq-io/multi-party-sig/security/advisories/GHSA-7f6p-phw2-8253) describes the OT-based DKLS protocol and identifies a fixed release that predates the pinned commit. The reviewed Darwin and Linux builds for amd64 and arm64 use CMP and exclude the Doerner and internal OT packages. [Tests](tests/taurus_dependency_boundary_test.go) check the import boundary. This assessment is specific to the reviewed code and dependency graph. Recheck the advisory, protocols, persisted share encoding and recovery fixtures before updating the library.

## Distribution

[Apache-2.0](../LICENSE) covers original project code. Third-party modules and reference fixtures retain their licenses. Review the [third-party notices](THIRD_PARTY_NOTICES.md) and the distribution obligations for the actual artifact, including Geth's LGPL-licensed libraries. The CLI build generates an inventory and license texts for bundled ethers components in each package's `dist/ethers-notices.json`. Keep these with the respective artifacts.
