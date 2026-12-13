# Security architecture

[Simplified Chinese](security-architecture.zh-CN.md) · [Payment flow](architecture.md) · [Incident response and reporting](../SECURITY.md) · [Recovery](recovery.md)

Agent Wallet lets an Agent request payments without giving it a wallet seed or a signing share. **An Agent with permission to prepare and confirm can spend within policy without asking the Owner again.** Treat a compromised Agent as able to use that entire permission, including any remaining budget.

This guide covers ordinary EVM payments on fresh v1 test installations. It assumes an Owner who controls the intended policy, trustworthy software on the nodes enforcing it, and reliable chain evidence. Use fresh keys and test assets only.

## Who can authorize a payment?

The Owner signs management commands, approves the Agent binding and spending policy, and authorizes wallet unlocks. The Agent signs requests with its own Ed25519 identity. An Agent signature authenticates the request. The EVM transaction still needs a wallet signature.

| Decision | Local HD | 2-of-2 MPC |
| --- | --- | --- |
| Who holds the signing material? | A holds an encrypted seed and derives the signing key. | A and B jointly generate the key. Each holds an encrypted CMP share. Normal signing uses both shares without assembling the private key on one node. |
| Who enforces spending limits? | A checks the policy and keeps the ledger. | A checks the signed policy and plan. B independently checks the request and owns the authoritative spending ledger. |
| What must stay independent? | Protect A from the Agent and other workloads. | Separate A and B across hosts and administrative accounts. A shared host administrator can compromise both processes. |

Use separate Agent and Owner interfaces. Restrict access to Unix sockets and keep node data, administrative sockets and Docker control away from the Agent. Remote Agent access requires a client certificate. A and B use mutual TLS for the peer connection. Verify node fingerprints independently before pairing. The signing nodes also check signed messages against registered identities and applicable wallet bindings.

## How W1 authorizes one payment

In the [Base example](architecture.md), W1 sends 0.05 ETH at nonce 9. `R9` is the CLI business key. A assigns a separate `request_id`. Follow these identifiers through retries.

1. **Prepare and confirm.** The Agent signs the payment intent. A records the plan, including the chain, destination, amount, nonce and fee bounds. The CLI checks `plan_hash` before signing the confirmation. An accepted confirmation can start asynchronous signing. HTTP 202 alone does not establish that a signature exists.
2. **Check authority.** Handlers check the caller, target and operation before serving a saved result. Signed requests bind the body digest and replay fields. The [replay guard](../walletd/internal/application/auth/replay.go) checks the credential and rejects conflicting reuse of an idempotency key. Owner commands also link to the previous command on that instance. See the [signed message formats](walletd-signed-messages.md).
3. **Reserve and sign.** For Local HD, A [records the potential spend before signing](../walletd/internal/application/signing/local_hd.go). For MPC, B [verifies both Agent proofs](../walletd/internal/application/pairing/signing_check.go), checks the active binding, configuration, policy and budget, then [reserves funds against the limit](../walletd/internal/application/pairing/signing_reserve.go). Before releasing its final signature contribution, B [commits the exposure and receipt](../walletd/internal/application/pairing/signing_gate.go). A verifies the result and stores encrypted material for retrieval.
4. **Broadcast and settle.** The [Agent CLI](../cli/agent/src/commands/broadcast.ts) verifies the sender, transaction fields and hash before broadcasting. Anyone with the signed bytes can broadcast them. Locking the wallet or revoking the Agent cannot recall them. A in Local HD, or B in MPC, reconciles the ledger with chain evidence. `SUBMITTED` says the CLI observed submission. Check `nonce_finalized`, `winner_hash` and `receipt_success` to learn which transaction used nonce 9 and whether it succeeded.

**If the reply is lost**, check the original request first. In MPC, if B saved a deliverable result, A can [retrieve it from B](../walletd/internal/application/pairing/sign_result_recovery.go) using the original request and session. Otherwise the outcome may remain unknown. If a signature may exist, a timeout alone cannot release the budget. The CLI can resume `R9` using the original profile and journal. Resuming after confirmation may broadcast. A new business key can authorize another payment. Lost replies alone do not require a new Owner signature. An expired wallet lease or a policy change needs Owner action.

## How nodes protect keys

- **Storage.** Each node has its own random instance data key (IDK). Each signing node also holds a separate wallet data key (WDK) for each wallet it hosts. The [password protector](../walletd/internal/adapters/password/protector.go) derives a wrapping key with Argon2id. The node uses [HKDF-SHA-256](../walletd/internal/adapters/keyderivation/hkdf.go) to derive keys for distinct purposes from a data key. [XChaCha20-Poly1305](../walletd/internal/adapters/envelopecipher/xchacha.go) authenticates the encrypted secret and its [context](../walletd/internal/domain/secret/secret_aad.go), including the instance, role, purpose, key version and wallet where applicable. A copied database can expose metadata and permit offline password guesses. Use strong, independent passwords.
- **Unlock.** The [runtime cache](../walletd/internal/application/keyruntime/key_cache.go) holds unwrapped data keys while access is active. Wallet leases expire. A and B can remain unsealed until explicitly sealed or stopped. [Changing a password](../walletd/internal/application/keyruntime/password_change.go) rewraps a data key. It cannot invalidate a seed, share or old backup that someone already copied.
- **Rotation.** [Rotating an identity](../walletd/internal/application/keyruntime/credential_rotation.go) changes which credential a node accepts. [Refreshing MPC shares](../walletd/internal/adapters/mpc/tauruscmp/refresh_test.go) changes the shares while preserving wallet addresses. Verify the backups for the new generation and keep older packages protected.
- **Recovery.** The Owner keeps recovery keys separately from the encrypted packages. One export may include recovery keys for both nodes. Protect it as a combined secret and store the passphrase separately. Anyone who obtains both matching decrypted shares from the same generation can sign outside the live policy. The [Owner handover](recovery.md) omits recovery keys.

## Runtime memory

During [Local HD derivation](../walletd/internal/application/keyruntime/wallet_derivation.go), A decrypts the seed on demand and clears the seed buffer after opening the root key. During [MPC signing](../walletd/internal/adapters/mpc/tauruscmp/sign.go), each node processes its own decrypted [CMP configuration](../walletd/internal/adapters/mpc/tauruscmp/config.go), including its share. The [Owner client](../cli/owner/src/state/vault.ts) also handles plaintext secrets during management and recovery operations.

Lock or expiry revokes access to cached keys. [SecretBytes](../walletd/internal/domain/secret/secret_bytes.go) clears its owned buffer after active users return. The runtime, cryptographic libraries and operating system can retain other copies. **A process with memory access may obtain usable secrets.** Restrict debugging and memory dumps, limit unlock periods and isolate signing hosts.

The [Agent signer](../cli/agent/src/identity/session-process.ts) has a separate lifetime. Closing the terminal leaves it running. A process that can use its socket can request signatures without reading the key. Run `wallet-cli --profile NAME agent lock` and verify each profile with `wallet-cli --profile NAME agent status`.

## What if a component fails or is compromised?

| Scenario | Impact and response |
| --- | --- |
| Agent or its signer | Assume all authorized actions are available. Suspend the binding from a trusted Owner device. Check transactions and on-chain allowances separately. A trusted contract address exposes every method and may change after an upgrade. Outer transaction limits cannot bound internal token transfers. |
| Owner device | Management authority and recovery material may be exposed. Isolate the device, stop automated payments and review bindings, policy changes, pending commands and backup access from a trusted device. |
| Unlocked Local HD node A | Seed or signing key exposure can allow spending outside wallet policy. Treat the wallet as compromised even after locking it. |
| Only MPC node A | A can leak requests or existing signed transactions and interrupt service. A single share cannot sign a fresh transaction alone. An independent B still checks Agent authorization and budget. |
| Only MPC node B | B can deny service or corrupt spending decisions. B still needs A to produce a new signature. A checks its local plan and signed policy but cannot independently establish B's cumulative spending history. Stop signing if that history is suspect. |
| Backup node S | S holds encrypted packages and issues receipts. It can lose or withhold packages. Keep and verify independent copies. S has no signing share in plaintext and cannot reconstruct the spending ledger. |
| RPC or ledger | False chain data can mislead nonce selection and settlement. Cross-check disputed receipts with a trusted independent source. An authentic old database can omit outstanding exposure. Suspend signing if the authoritative ledger is missing or may have rolled back. Recovering keys alone cannot prove the ledger is current. |

For a lost MPC node A, the [replacement procedure](recovery.md) relies on an intact B. The Owner freezes W1, replaces A, reconciles outstanding nonces and authorizes the new binding before normal signing resumes.

## Possible extensions

Version 1 [registers only the password protector](../walletd/internal/bootstrap/composition/key_protector.go). The options below require engineering work. There is no configuration switch to enable them.

- **Key management service (KMS).** A provider could control who may unwrap data keys. The current [KeyProtector interface](../walletd/internal/ports/crypto/key_protector.go) returns the unwrapped key to the process. A service that [returns a plaintext data key](https://docs.aws.amazon.com/kms/latest/developerguide/data-keys.html) leaves the runtime memory risk in place.
- **Hardware security module (HSM).** Keeping private material inside hardware requires support for the actual derivation or signing operations. A generic signing API cannot replace the CMP rounds. The system must still check which transaction the caller may sign.
- **Trusted execution environment (TEE).** An [isolated environment](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html) could run decryption, derivation and signing, with key release conditioned on verification of the running code. The existing MPC protocol implements a [threshold signature scheme (TSS)](https://csrc.nist.gov/projects/threshold-cryptography). TSS distributes authority across nodes. A TEE would isolate computation within a node.

## Tests to inspect

The repository exercises [authorization on retries](../walletd/internal/application/auth/authorization_replay_test.go), [revocation during key use](../walletd/internal/application/keyruntime/key_handle_drain_test.go), [interrupted signing and uncertain commits](../walletd/internal/bootstrap/composition/mpc_sign_session_test.go) and [restoration of an old snapshot](../walletd/internal/bootstrap/composition/authority_drill_test.go). See [how to run the checks](../CONTRIBUTING.md) and [known dependency findings](../walletd/DEPENDENCIES.md).
