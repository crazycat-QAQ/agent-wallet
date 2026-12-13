# Owner Policy Manifest v1

This directory defines the manifest fields, wire encoding and public reference vectors dated 2026-10-28. A policy manifest has its own encoding, separate from the [shared v1 Owner Command and Agent Request envelopes](../v1/README.md). Those envelopes reject the Policy domain. Their existing vectors remain unchanged.

## Encoding and signatures

- Use length-first canonical CBOR with fixed positive integer map keys, the shortest integer and length encodings, and definite-length containers. Reject unknown, duplicate or out-of-order fields, tags, floats, type aliases and trailing items.
- All base fields are required, including false, 0, an all-zero previous hash and empty lists. Encode lists as arrays. An empty array is `0x80`. Reject null. After decoding, reconstruct the full schema and compare the exact bytes. Never repair the input.
- Domain is `agent-wallet/policy-manifest/v1` and Algorithm is `ed25519`. ManifestVersion and RulesVersion are both 1.
- `RulesHash = SHA256(ASCII("agent-wallet/policy-rules/v1") || CanonicalCBOR(Rules))`.
- `ManifestHash = SHA256(ASCII("agent-wallet/policy-manifest/v1") || CanonicalCBOR(Manifest))`. Both hashes follow the identity v1 rule of **no separator**. Do not insert the NUL used for EVM plans. To avoid a circular dependency, the manifest excludes its own ManifestHash. It includes the complete Rules and the recomputed RulesHash.
- The Owner signs the exact 32-byte ManifestHash with plain Ed25519. Do not use Ed25519ph or sign the CBOR directly. walletd verifies this signature and accepts no Owner private key.
- The signed map is `{1: Manifest, 2: ManifestHash(bstr32), 3: OwnerSignature(bstr64)}`. Decoding recomputes ManifestHash and RulesHash. A separate adapter verifies the signature.
- The maximum encoded size is 256 KiB. CBOR limits are 16 nesting levels, 1024 elements per array and 128 pairs per map. The lists below have stricter limits. The identity codec retains its 64 KiB limit.

## Manifest map

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | Domain | Fixed text specified above |
| 2 | ManifestVersion | uint, fixed at 1 |
| 3 | Environment | ASCII token, 1–64 bytes |
| 4 | InstanceID | Original authorizing instance ID, preserved when forwarding |
| 5 | WalletID | Exact wallet ID |
| 6 | KeyRef | Exact key reference |
| 7 | PolicyVersion | uint, 1–2^63−1 |
| 8 | PreviousPolicyHash | bstr32, all zeros if and only if PolicyVersion is 1 |
| 9 | Algorithm | Fixed at ed25519 |
| 10 | OwnerCredentialVersion | uint, 1–2^63−1 |
| 11 | OwnerKeyID | bstr32, derived by the standard walletd Ed25519 Key ID algorithm |
| 12 | AgentBinding | Exactly one designated Agent, defined below |
| 13 | NotBefore | Positive uint, Unix milliseconds, inclusive |
| 14 | ExpiresAt | uint, Unix milliseconds, strictly after NotBefore, exclusive, at most 253402300799999 |
| 15 | RulesHash | bstr32, must match the digest recomputed from field 16 |
| 16 | Rules | Complete typed rules map |

IDs and KeyRef use ASCII tokens of at most 128 bytes. Do not trim, fold case or apply Unicode normalization. The Owner signature covers Environment, InstanceID, WalletID and KeyRef. When a peer forwards the manifest, verify the original trust anchor through the trusted peer and wallet binding. The network sender alone cannot establish the Owner's identity.

## AgentBinding map

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | AgentID | Bounded token |
| 2 | AgentPublicKey | bstr32, checked at signature verification for a canonical nonzero prime-order Ed25519 point |
| 3 | AgentKeyID | bstr32, must match the ID derived from the public key |
| 4 | CredentialVersion | uint, 1–2^63−1 |
| 5 | BindingVersion | uint, 1–2^63−1, wallet-wide binding generation |
| 6 | Status | ACTIVE, SUSPENDED or REVOKED |
| 7 | Scopes | 1–16 defined Agent actions, in strictly increasing ASCII order without duplicates |

The Owner and Agent Key IDs must differ. Reject unknown actions and Owner, Device or Recovery scopes. A manifest allows neither a second Agent nor a wildcard. SUSPENDED and REVOKED preserve the disabled binding's identity. Successful signature verification never restores its permissions. These fields describe the binding. See [binding management](../../../walletd/internal/application/policy/agent_binding.go) for continuity checks against the registered Agent, enrollment, rotation and revocation.

## Rules map

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | RulesVersion | uint, fixed at 1 |
| 2 | Window | rolling_24h or utc_day |
| 3 | TransactionCount | uint, 0–2^63−1, per-window limit shared across all chains and operations in the wallet |
| 4 | CountReverted | bool, whether a finalized revert counts toward the settled transaction count |
| 5 | Rate | `{1: WindowSeconds(uint 1..86400), 2: MaxRequests(uint 0..2^63−1)}`, wallet-wide request rate limit |
| 6 | EVM | 0–8 EVM rule maps, strictly increasing by canonical ChainID text in ASCII order |

`utc_day` uses calendar days in UTC. `rolling_24h` uses a moving 24-hour window. Neither uses the host time zone. A zero count or rate limit denies requests. An empty EVM list grants no chain permissions. Each additional chain family needs its own explicit schema and validation. Reject unknown namespaces without interpreting them as EVM.

## EVM rule map

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | ChainNamespace | Fixed at eip155 |
| 2 | ChainID | Canonical decimal text for a positive uint256 |
| 3 | ProfileID | Fixed at evm/eip1559/v1 |
| 4 | ProfileRulesVersion | uint, fixed at 1, checked before conversion to prevent truncation |
| 5 | AllowNativeTransfer | bool, controls ordinary native transfers only |
| 6 | Recipients | 0–128 bstr20 addresses allowed for ordinary transfers |
| 7 | DeniedRecipients | 0–128 bstr20 addresses denied for ordinary transfers. Denials take precedence. |
| 8 | Tokens | 0–64 Token maps |
| 9 | TrustedCalls | 0–64 independent Trusted maps |
| 10 | NativeMetadata | Metadata map |
| 11 | NativeValue | AmountLimit map, shared outer value cap for all three operations |
| 12 | Fees | `{1: MaxGasLimit(positive uint64), 2: MaxFeePerGas(bstr32), 3: MaxPriorityFeePerGas(bstr32)}` |
| 13 | GasBudget | AmountLimit map, in the chain's smallest native unit, separate from value |
| 14 | MaxOutstanding | uint, 1–2^63−1, maximum distinct nonce slots for this wallet on this chain |
| 15 | MaxVariantsPerNonce | uint, 1–2^63−1, including the original variant |
| 16 | FeeContract | Optional text. Omission preserves the execution fee cap used by the original vectors. |

The [wire codec](../../../walletd/internal/adapters/canonicalcbor/policy_manifest_wire.go) omits field 16 when FeeContract is empty. Explicit [fee contracts](../../../walletd/internal/domain/evm/fee_contract.go) are `execution/cap/v1`, `inclusive-rollup/cap/v1`, `additive-rollup/cap/v1` and `additive-rollup/estimate/v1`. A supplied fee contract is part of the signed rules.

Amounts and fees use big-endian bstr32. Explicit zero differs from a missing value. Never convert through floating point or display decimals. Addresses are exactly bstr20. Bind the same address independently for each full chain selection. Address lists must be strictly increasing by raw bytes. Order Tokens and TrustedCalls separately by contract address and reject duplicates. The codec does not sort input lists. Empty lists grant no implicit wildcard.

- AmountLimit is `{1: PerTransaction(bstr32), 2: PerWindow(bstr32)}`. PerTransaction must not exceed PerWindow. A zero limit is valid.
- Metadata is `{1: Decimals(uint 0..255), 2: Version(uint 1..2^63−1)}`. Check Decimals before conversion. Amounts always use base units. The signature also binds the metadata version.
- Token is `{1: Contract(bstr20), 2: Metadata, 3: AmountLimit}`.
- Trusted is `{1: Contract(bstr20), 2: Methods("all_methods"), 3: Accounting("outer_transaction_only")}`. Ordinary Token and Recipient entries grant no trusted-call permission. A trusted entry covers every method, with no selector, ABI or parameter restrictions and no guarantee of zero internal asset movement. The full chain identity, wallet and Agent in the manifest limit each entry.
- MaxPriorityFeePerGas must not exceed MaxFeePerGas. Maximum gas times the fee cap, and the sum of that product and per-transaction NativeValue, must fit uint256. GasBudget adds a separate native fee budget. PolicyEngine checks these limits together.
- A native transfer amount is the outer native value and counts once. Token amounts and native fees are separate. Outer-only accounting cannot establish that a trusted call has zero internal effects on tokens or allowances. All operations share the chain's value, gas and outstanding nonce limits. Count and rate limits apply across the wallet.
- These declarations alone perform no policy evaluation, quota checks, nonce allocation or chain-state checks. Changing quota windows must never release exposure that can still execute. Binding rotation must preserve the ledger.

## Signatures, version history and time

Verify with the Owner public key from a trusted lookup. Never use the Agent public key inside the manifest as the trust anchor. The application checks that the current ACTIVE Owner's Key ID and generation match the scope, enforces `[NotBefore, ExpiresAt)`, and checks the clock and context before and after verification.

The trusted head contains the same scope and the current version and hash. Only a confirmed empty history permits `0 + zero hash`. The first version must be 1. Every successor increments the version by exactly 1 and points PreviousPolicyHash at the current hash. The same version and content hash return unchanged. Reject forks, gaps, broken links, rollback and counter overflow. The unchanged result identifies an exact retry and permits no duplicate side effects.

Verification alone grants no persistent authorization. [Activation](../../../walletd/internal/application/policy/activation.go) rechecks the current Owner, head, wallet key and Agent binding inside a transaction and uses compare-and-swap (CAS). Never treat a read failure as empty history. The protocol cannot detect a complete database rollback to an older snapshot after a disaster.

## Independent manifest vectors

`vectors.json` contains six complete sets of inputs, CBOR, RulesHash, ManifestHash, Owner signature and signed CBOR. An independent Python standard library implementation handles encoding and SHA-256. OpenSSL performs plain Ed25519 signing. Neither Go nor fxamacker generates the expected outputs. The Owner and Agent identities are public test examples from RFC 8032 section 7.1. The fixtures contain no real account data.

The cases cover all three operations, removal of trusted permissions, revocation with empty rules, an exact successor, the same address on several chains, counts above 2^53 and uint256 boundaries. All protocol integers in fixture JSON are decimal strings and binary values are hex. This is a test input convention only. It does not define the HTTP schema. Go tests build values from the same inputs and independently check encoding, decoding, both hashes and the signature.

The SHA-256 of `vectors.json` is `db2a54ceeef45b8fbce0cb6ded8fff9038da62e54f5e9966e0b9a4ad73ae8ba9`.

```sh
python3 -B protocol/testdata/policy-manifest-v1/reference_verify.py
```

The default is read-only. Reserve `--write` for creating reviewed reference outputs for the first time. Never regenerate expected values to resolve a test failure. The existing `protocol/testdata/v1` vectors and domain sentinels retain their exact bytes.

## Agent binding changes and proof of possession

The binding rules dated 2026-10-29 use `agent_credentials`, the unique index for a single active binding and the credential and binding versions. They require no second permissions table and leave the manifest wire format above unchanged.

| Change | CredentialVersion | Wallet-wide BindingVersion | Credential row CAS | Agent proof of possession |
| --- | --- | --- | --- | --- |
| Enroll for the first time | 1 | 1 | New CANDIDATE v1 → ACTIVE v2 | Required |
| Replace with a different AgentID | Highest previous generation for the target Agent + 1, or 1 if none | Highest wallet version + 1 | Revoke the old generation, new generation v1 → v2 | Required |
| Rotate the key or scopes for the same Agent | Previous generation + 1 | Highest wallet version + 1 | Revoke the old generation, new generation v1 → v2 | Required |
| Suspend | Unchanged | Unchanged | +1 | Not required |
| Resume | Unchanged, only SUSPENDED → ACTIVE | Unchanged | +1 | Required |
| Revoke | Unchanged | Unchanged | +1 | Not required |
| Keep or retry exactly | Unchanged | Unchanged | No write | Optional. If present, it must still be valid and match. |

A wallet can have a binding history with no ACTIVE row. A revoked generation cannot resume. Reusing the same AgentID requires the next credential generation and wallet binding version. Never reuse a public key that has been replaced or revoked. A still-valid key can carry over to a new scope generation explicitly signed by the Owner. Reject a rotation that changes nothing. SQLite constraints reject reuse of old keys across Agents, wallets or identity roles.

Every change requires a new policy version signed by the current Owner. Only an exact retry of the identical policy can return unchanged. If a policy exists, the authoritative current manifest's hash, version and scope must match the trusted head. Its AgentID, public key, scopes, status and both versions must also match the current registry. Reject any disagreement. Prepare performs no database writes. Apply runs only in the caller's transaction and returns an uncommitted result. A credential change requires the wallet to be LOCKED and leaves it LOCKED. The activation flow handles lease revocation and draining outside the transaction, then coordinates policy persistence, replay records and the single COMMIT.

### Short-lived Agent proof of possession

Use the [shared v1](../v1/README.md) `SignedAgentRequest` and `AgentRequest` encodings and Ed25519 rules. No new algorithm or general-purpose signing interface is needed. All original fields are required.

| Field | Required value |
| --- | --- |
| Header.APIVersion / Domain / Algorithm | 1 / agent-wallet/agent-request/v1 / ed25519 |
| Header.Environment / Resource | Original manifest scope, ResourceKind=wallet |
| Header.KeyID / CredentialVersion / AgentID | Target Agent KeyID / CredentialVersion / AgentID from the manifest |
| Header.BodyType | agent.binding.v1 |
| Header.BodyHash | ManifestHash recomputed by the trusted codec, raw bstr32 |
| Request.RequestID / Replay.MessageID | ManifestHash as 64 bytes of lowercase hex text |
| Request.IdempotencyKey / Replay.SessionID | policy-agent-binding-v1 |
| Replay.Sequence | 1 |
| Replay.IssuedAt / Expiry | Unix milliseconds within the manifest validity period, with a positive window of at most 900000 milliseconds |

The Agent signs with the private key corresponding to the target public key. Verification requires `IssuedAt <= now < Expiry` with no allowance for a future issue time. Recheck validity, clock direction and context after signature verification and writes. The full ManifestHash binds BindingVersion, all rules and the Owner and policy versions. The proof cannot be transferred to another wallet, Agent, scope, quota or policy successor.

This proof establishes possession of the target private key only. It cannot replace the Owner signature or authorize a regular API call. The action `agent.binding` is absent from the APIAction registry. APIAuthorizer rejects its BodyType for wallet.read, transaction.prepare, transaction.confirm and all Owner actions. The Owner can suspend or revoke without the Agent's cooperation. These two operations reject an extra proof.

### Independent proof vectors

`binding_proofs.json` contains three sets of original messages, hashes, signatures and complete envelopes covering the base manifest, a successor and large-integer boundaries. They use the existing Python reference encoder for identity CBOR, independent field mapping and SHA-256, and OpenSSL Ed25519. The Agent is a public RFC 8032 example. The original `vectors.json` and shared v1 corpus remain unchanged.

The SHA-256 is `b841196e0c0fb31db13971170e13d6569bcb83e350dd76560fb613cdc20115bb`.

```sh
python3 -B protocol/testdata/policy-manifest-v1/binding_reference_verify.py
```

The default is read-only. Go tests check construction, encoding, hashing, signatures and decoding separately. The vectors establish format and cryptographic interoperability. They cannot establish whether a policy is active or the runtime has enforced revocation.

## Policy activation and resolution

The two fixed Owner Command bodies dated 2026-10-29 preserve the manifest, Owner and Agent envelope formats, signature algorithm and hash formulas. The Owner signs in an independent client. walletd never receives the Owner private key.

### Activation body

The OwnerCommand uses the owner-command/v1 domain, BodyType=policy.write.v1 and the exact wallet resource. Environment matches the manifest. KeyID and credential generation must match both the current Owner and the manifest. RequestID must equal OperationID below. The command follows the Owner sequence, previous hash and idempotency rules.

| Key | Field | Type |
| --- | --- | --- |
| 1 | Version | uint, fixed at 1 |
| 2 | Environment | Bounded token from the scope |
| 3 | InstanceID | Original authorizing instance from the scope |
| 4 | WalletID | Wallet from the scope |
| 5 | KeyRef | Key reference from the scope. The server must also verify actual ownership. |
| 6 | OperationID | ID for this Owner operation |
| 7 | ManifestHash | bstr32 digest of the complete canonical manifest |
| 8 | PossessionHash | bstr32, explicitly all zeros if the Agent proof is absent |

`PossessionHash = SHA256(ASCII("agent-wallet/policy-agent-possession-proof/v1") || CanonicalCBOR(SignedAgentRequest))`. This commits to the exact proof and its signature. The server recomputes it from the full proof and must never trust a client-supplied digest alone.

`BodyHash = SHA256(ASCII("agent-wallet/policy-activation-body/v1") || CanonicalCBOR(Body))` uses no additional separator. OwnerCommand.Header.BodyHash must match. The Owner signature on the manifest requires separate verification. Neither proof can substitute for the other.

### Resolution body

Use a fresh OwnerCommand signed by the current Owner, with BodyType=policy.activation.resolve.v1 and the same wallet scope. It checks only the target operation. It cannot change the policy or automatically unlock the wallet.

| Key | Field | Type |
| --- | --- | --- |
| 1 | Version | uint, fixed at 1 |
| 2–5 | Environment / InstanceID / WalletID / KeyRef | Same as the activation body |
| 6 | OperationID | New query ID |
| 7 | TargetOperationID | Original activation operation ID, distinct from the query ID |
| 8 | TargetBodyHash | Original activation BodyHash, nonzero bstr32 |

`BodyHash = SHA256(ASCII("agent-wallet/policy-activation-resolution/v1") || CanonicalCBOR(Body))`. The fixed body and domain separation rules cannot be exchanged with those of credential.rotation.resolve or policy.write. Verify the current Owner identity, action, resource, command sequence and replay state as usual.

### Activation and recovery behavior

The server resolves KeyRef and RootIdentityHash from the actual root record, then reads the authoritative policy and head. The current policy, activation receipt and registry must agree on the Agent binding and credential CAS version. Local HD uses the local wallet root. See [wallet binding](../../../walletd/internal/application/pairing/mpc_binding.go) and [policy synchronization](../../../walletd/internal/application/pairing/policy_sync.go) for MPC node binding and policy verification. A client-supplied root hash cannot replace those records.

Before applying a new version, the runtime blocks new leases for the target wallet. It checks the preconditions again, revokes outstanding access and waits for borrowers to release secrets. A single SQLite transaction commits the Agent credential changes, any wallet CAS to LOCKED, new manifest and head, activation receipt, Owner replay and idempotency records, and operation result. Any error rolls back the transaction. Revoked leases stay revoked. Wallets whose Agent was replaced or disabled stay LOCKED. Restoring ACTIVE status or unlocking requires a separate Owner wallet lifecycle action.

An exact retry of the same operation returns its original committed result. A different valid Owner command for the identical version and content can produce an unchanged receipt without modifying credentials again or revoking newer leases. Reject same-version forks, rollback, version gaps, broken links, an incorrect root or wallet, and expired proofs. A policy-managed wallet cannot change credentials through a separate RotateAgent transaction.

An unknown commit outcome or post-commit failure returns a zero result and leaves the POLICY_ACTIVATION_UNCERTAIN barrier in place. Ordinary password or credential checks cannot clear it. During resolution, the current Owner's request triggers verification of the original policy signature, Owner and Agent proofs, historical credentials, operation, replay and idempotency records, and current state. Without a success receipt, the process can release its barrier only if the exact original snapshot still matches. In a process without a barrier, Applied=false means only that the database snapshot has no success receipt. It grants no permission to sign after restoring an old database.

The query itself has replay and idempotency records. The service rereads the actual result before returning and releases only the exact barrier it observed. A previous negative query conflicts if a later attempt succeeded or the state changed. It cannot release a newer barrier. Restarting defaults to SEALED. Resolution neither unlocks the wallet nor reruns activation automatically.

Activation persists public policy history, the head and activation receipts. A receipt grants no permission to sign a specific transaction. Payments still require [policy evaluation](../../../walletd/internal/application/policy/engine.go) and quota checks.

### Independent activation vectors

`activation_vectors.json` contains three sets of activation and resolution bodies, hashes and signed Owner envelopes. They cover requests with and without a proof of possession and an Owner generation above 2^53. Independent Python CBOR and SHA-256 mapping and OpenSSL use public RFC 8032 examples. The previous two corpora remain unchanged. The SHA-256 is `4537ec0f8c8eea7075f726f518b2b1e0528456b802e4fe7a77ce1747c603404b`.

```sh
python3 -B protocol/testdata/policy-manifest-v1/activation_reference_verify.py
```

The default is read-only. Use `--write` only to create reviewed expected values for the first time. Go tests check field encoding, BodyHash, Owner SigningHash and signatures separately. The vectors cannot establish actual policy activation.
