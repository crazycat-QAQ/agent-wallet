# Security

[Simplified Chinese](docs/security.zh-CN.md) · [Architecture](docs/architecture.md) · [Sepolia deployment](examples/docker-sepolia/README.md)

**Use fresh wallets and test assets only.** This source release is for self-hosted testing on isolated EVM networks and Sepolia. Keep mainnet funds, production credentials and existing seed phrases out of the test environment.

> **Plaintext keys in memory.** A node caches decrypted data keys while unlocked. Local HD derivation and signing can expose the seed or derived private keys in A's memory. During MPC signing, each node handles its own decrypted share. A host administrator or a process with memory access may obtain these secrets. Clearing application buffers cannot guarantee erasure of every copy.
>
> Limit unlock periods and access to debuggers and memory dumps. Run A and B on independently administered hosts. The Agent signer has a separate lock. Version 1 has no built-in KMS, HSM or TEE integration. See [runtime memory](docs/security-architecture.md#runtime-memory) and [possible extensions](docs/security-architecture.md#possible-extensions).

## Report a vulnerability privately

If the repository's **Security** tab offers **Report a vulnerability**, use that private form. If it is unavailable, use a private channel you have already verified with a maintainer. If you have no such channel, ask only for a private contact method in a public issue. Wait for a verified private channel before sharing details.

Include the affected commit or version, component, platform, required access, expected behavior, observed impact and a minimal reproduction using disposable test data. Test only on systems you control or have permission to assess. Keep vulnerability details out of public issues, pull requests and CI logs.

Even in a private report, omit personal information, credentials, recovery material, signed transactions, database copies, configuration files and unredacted logs. Replace real addresses and endpoints with placeholders.

## Who can authorize a payment?

| Role | Security boundary |
| --- | --- |
| Owner | Controls bindings, policies and wallet unlocks. Protect the management device, its database and any handover archives. Run one active controller. |
| Agent | Signs requests with a separate Ed25519 identity. For a payment it retrieves and verifies the signed transaction from A, then broadcasts it. It does not need a wallet seed or MPC share. |
| Local HD | Node A holds the wallet key material, enforces limits and signs. Compromise of an unlocked A can expose the wallet. |
| Two-party MPC | A and B each hold a share. Both participate in signing. B maintains the authoritative spending ledger. Running both on one host leaves both exposed to a host compromise. |

**Closing the terminal leaves the Agent unlocked.** After `wallet-cli --profile NAME agent unlock`, the background signer stays available until locked or stopped. A process that can reach its local socket can use the identity within its permissions. Run `wallet-cli --profile NAME agent lock` and check `wallet-cli --profile NAME agent status` for each profile you used. Replace `NAME` with the profile name. Omit `--profile NAME` for an unconfigured default identity. Wallet unlocks and policy expiry are independent.

An Agent allowed to prepare and confirm can spend within policy without further human review. Limit destinations, assets, amounts, fees and validity periods. Trusting a contract address grants access to **all methods**, including future behavior after upgrades. Spending limits on the outer transaction cannot bound internal token movements. Revoking the Agent leaves existing on-chain allowances in force.

## Deployment, recovery and incidents

- Separate the Agent, Owner and node accounts. Keep admin sockets, node data and Docker control away from the Agent. Use the dedicated Agent socket or mutually authenticated HTTPS. Restrict network access and verify node fingerprints independently before pairing.
- Use trusted RPC endpoints. Check chain IDs and review settlement settings. The Sepolia templates count inclusion as the first of three confirmations. A reorganization remains possible.
- Keep the Owner database, encrypted recovery packages and matching recovery keys available off-host. An Owner handover omits recovery keys. Export and check them separately before handover. Store the archive apart from its passphrase. Verify each backup by reading it back and practice recovery. Optional backup node S stores ciphertext and receipts. It cannot sign or reconstruct the spending ledger.
- If you suspect compromise, stop automation and isolate affected hosts. From a trusted Owner device, suspend or revoke affected Agent permissions and verify the change on the nodes. Preserve the original data and request IDs.
- Stopping a node cannot recall a signed transaction. After an interruption, check the original request, nonce and chain receipt before taking further action. Retrying under a new business key can create a second payment.
- If the authoritative ledger is missing or may have rolled back, suspend signing. A valid old snapshot can omit outstanding transactions. Do not reset limits or infer safety from possession of the keys alone.

## Known dependency finding

The [dependency review](walletd/DEPENDENCIES.md) records a Go scanner finding for **GO-2024-3288** in Taurus `multi-party-sig`. The upstream advisory concerns DKLS/OT. The pinned commit follows the upstream fix tag. The reviewed walletd builds use CMP and exclude Doerner and OT packages. Keep the finding visible and reassess it when changing the dependency, protocol or build.
