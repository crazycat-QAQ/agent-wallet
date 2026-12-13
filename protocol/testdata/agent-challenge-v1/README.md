# Agent binding handoff v1

These independent Python/OpenSSL vectors cover Agent binding claims and wallet discovery. See the [Agent client tests](../../../cli/agent/tests/challenge.test.mjs) and [Go vector tests](../../../walletd/tests/agent_challenge_vectors_test.go). Times are integer Unix milliseconds. Version fields use the types specified below. Use definite-length CBOR maps with integer keys and shortest encodings. Reject unknown, missing, duplicate or noncanonical fields. In HTTP JSON, use padded standard Base64 for binary values and lowercase hexadecimal for fields marked as hex.

## Creating and reading a draft on A

The Owner chooses a local application ID and stores the original request before delivery. Use a random 128-bit ID encoded as 32 lowercase hex characters. The protocol accepts tokens of 1–128 bytes. The vectors use the valid token `bind-W1` for readability.

Send the following POST requests to A under `/v1/admin/agent-bindings` through the Admin socket or Owner HTTPS. The JSON fields are `body` and `proof`. The proof is a SignedOwnerCommand whose header binds the current Owner credential generation, the target wallet resource on A and the specified BodyType. Follow the per-instance command sequence. Use the stable operation ID as both RequestID and IdempotencyKey.

| POST suffix | BodyType | Canonical body fields in order, starting at key 1 |
| --- | --- | --- |
| `:draft` | `agent.binding.draft.v1` | BodyType, 1, environment, recipient A, W1, management operation ID, application ID, original manifest CBOR (bstr), ManifestHash (bstr32), Agent public key (bstr32), draft expiry in milliseconds, recovery context |
| `:read` | `agent.binding.read.v1` | BodyType, 1, environment, recipient A, W1, management read operation ID, application ID |

Compute `BodyHash = SHA256(ASCII(BodyType) || NUL || body)`. The recovery context is an empty map for ordinary applications. When replacing A, keys 1–4 hold the recovery ID, source A, new A and KeyRef. The new A checks them against the confirmed replacement record. The manifest scope always refers to the original authorizing instance.

A recomputes the digest and checks the manifest's environment, wallet and public key. A digest alone cannot replace the original manifest. A draft lasts at most 15 minutes and cannot outlive the manifest. Redelivery never extends it. Each application ID identifies exactly one immutable draft.

Creation returns `application_id`, `manifest_hash`, `expires_at` and `state`. Reading by the original ID adds `manifest` and, when available, `proof`, `issued_at` and `proof_expires_at`. The state is DRAFT, PROVED or EXPIRED. Reads return only records in the current environment that the Owner is authorized to see.

## Claiming the draft and returning a proof

Use A's Agent socket or its dedicated Agent HTTPS endpoint when configured with mutual TLS. A binds a challenge to the [client identity](../../../walletd/internal/adapters/api/local/agent_challenge.go) (socket UID or verified client certificate), A, the environment and the application ID. The application ID only locates a record. The challenge reveals no public key, manifest or wallet.

All three requests use POST under `/v1/agent/bindings`. Reject an incorrect version, extra fields and noncanonical Base64. Times are integer milliseconds. The JSON fields `key_id` and `manifest_hash` use hex.

| Suffix | JSON request | Success response |
| --- | --- | --- |
| `:challenge` | version, application_id, key_id | version, environment, instance_id, application_id, key_id, challenge (32 random bytes), issued_at, expires_at |
| `:claim` | version, application_id, challenge, signature (64 bytes) | application_id, manifest, manifest_hash, expires_at, recovery (when applicable) |
| `:prove` | version, application_id, manifest_hash, proof (complete SignedAgentRequest) | application_id, manifest_hash, state, issued_at, proof_expires_at |

The claim domain is `agent-wallet/agent-binding-claim/v1`. Canonical map keys 1–10 hold, in order, the domain, version 1, purpose `binding.claim`, environment, current A, Key ID (bstr32), challenge (bstr32), issue time in milliseconds, expiry in milliseconds and application ID. Use plain Ed25519 to sign `SHA256(ASCII(domain) || CanonicalCBOR(map))` with no separator.

The client first checks the expected A, environment, original application ID and its own Key ID. A retrieves the public key from the trusted draft, reconstructs the map, verifies the signature and atomically consumes the challenge. Its validity interval is `[issued_at, expires_at)`, at most 60 seconds and bounded by the draft expiry. Restarting A invalidates outstanding challenges. After a lost claim reply, request a new challenge for the same application. Unknown, mismatched and consumed challenges produce the same authentication failure.

For the [proof of possession](../policy-manifest-v1/README.md#short-lived-agent-proof-of-possession), recompute the original ManifestHash and sign `agent.binding.v1`. See [binding_proofs.json](../policy-manifest-v1/binding_proofs.json) for the exact bytes. A stores a proof only for an existing application with the matching digest. An exact retry returns the original receipt. After a proof expires, replace it with a more recently issued proof only if the draft is still valid and the installation is confirmed uncommitted. A late older proof cannot overwrite the newer one.

If the installation outcome is unknown, [check the original installation operation](#checking-an-installation-result) first. The Owner signs the changed installation body again. The installation operation ID, draft operation ID, application ID and ManifestHash are distinct. A draft neither reserves a wallet slot nor grants `wallet.read`.

## Binding ownership and interrupted installations

A tracks ownership by environment, A's instance ID and the Key ID of Agent key K1. It also checks the full public key. A reservation permanently binds the installing instance, wallet W1, binding generation, ManifestHash and installation operation ID. During recovery on a new A, it also binds the recovery ID and the source and new instances.

A signs confirmation to B with its paired Device identity. B checks the signature against the current pairing and wallet binding, and independently verifies the Owner's original installation signature and K1's proof. A confirms ownership from the installing node's durable commit receipt for the same operation ID, digest and version.

To release an uncommitted reservation, require termination evidence from the installing node. That node must durably reject all late deliveries of the old operation and check the current policy head. A single NOT_FOUND, timeout or expired proof of possession cannot release a reservation. After commitment, release requires an effective revocation or replacement binding version. A resolves competing requests for the same K1 within one transaction. If A is unavailable, the existing reservation stays in place. Nodes unable to verify the reservation confirmation must not commit a new binding.

### MPC installation

1. The Owner signs `policy.reserve` for A with the same operation ID, manifest and Agent proof used for installation on B. A atomically reserves K1 and returns a Device-signed `POLICY_RESERVATION` receipt.
2. The Owner encodes `reservation, proof` as JSON in the Possession field of B's `policy.install` command, using A's receipt and the original proof of possession. The Owner then signs the command for B.
3. B recomputes the target installation body and verifies A's Device receipt. B checks local ownership and installs the policy in the same transaction. Synchronization preserves the original proof of possession.
4. During recovery, the new A's readiness receipt includes the ownership check version. Both B's completion and the new A's finalization recheck it. An unknown outcome leaves the reservation in place.

To abandon an ordinary installation that has not committed, the Owner signs `policy.install.abort` for B with A's original receipt as Payload. The Owner then uses B's termination receipt to sign `policy.reserve.release` for A. B enforces mutual exclusion between installation and termination. Other pending operations on the same key retain their reservations. Previously used public keys remain subject to credential ownership history. Both A and B must support the reservation protocol.

The [cross-node test](../../../walletd/internal/bootstrap/composition/agent_binding_scope_audit_test.go) activates K1 for a Local HD wallet on A and then tries to install two independently authorized MPC manifests using the same public key. A must find only the original wallet. B must have no active policy using that key. See also the [credential storage tests](../../../walletd/internal/adapters/storage/sqlite/identity_repository_test.go) and [binding transition tests](../../../walletd/internal/application/policy/agent_binding_test.go).

## Wallet discovery v1

Both POST requests use A's trusted Agent endpoint. The same binary and timestamp rules apply. Each request is limited to 16 KiB. The Agent CLI accepts a discovery result up to 256 KiB in one response. Unknown, invalid and previously consumed challenges cannot retrieve wallet data.

| Path | Base request | Success response |
| --- | --- | --- |
| `/v1/agent/discovery:challenge` | version=1, key_id | version, environment, instance_id, key_id, challenge, issued_at, expires_at |
| `/v1/agent/discovery:list` | version=1, key_id, challenge, signature | version, environment, instance_id, key_id, challenge, observed_at, wallets |

The signing domain is `agent-wallet/agent-discovery/v1` and the purpose is `wallet.discovery`. Use keys 1–9 of the binding claim map with this domain and purpose, omitting the application ID. The signature is the 64-byte plain Ed25519 signature over `SHA256(ASCII(domain) || CanonicalCBOR(map))`.

A generates the challenge from a secure random source and binds it to the client identity, A, environment, Key ID and purpose. Both ends enforce the half-open validity window and the 60-second maximum. When checking the response, match the instance, environment, Key ID and nonce to the original challenge. A uses only a public key from trusted registration records, atomically verifies and consumes the challenge, then checks the current readable binding. The signature authenticates this discovery request only. The response grants no transaction authority. Obtain a fresh challenge after expiry, restart or a lost reply.

### Base response fields

- `wallets` contains 0 or 1 entry. Return an empty array only after verifying identity and checking the full binding when there is no readable wallet. A locked wallet with `wallet.read` remains discoverable. Writes still require a valid lease.
- Each base wallet entry contains only `wallet_id`, `mode` (`local_hd` or `mpc_2of2`), `agent_id`, `credential_version`, `binding_version`, `policy_version`, `actions` and `chains`. The three versions are positive decimal strings bounded by 2^63−1. Actions are in increasing ASCII order and include `wallet.read`. Derived addresses never count as extra wallets.
- The `chains` array holds at most 8 entries in ascending order by canonical `chain_id` text. Each has `namespace=eip155`, `chain_id` (a positive uint256 decimal string), `profile_id=evm/eip1559/v1`, `rules_version=1`, `fee_contract`, `native_unit` and `tokens`. The fee contract comes from the manifest. Policies that omit it return `""`.
- A unit contains `decimals` (integer 0–255) and `version` (same version format as above). The base `tokens` array contains at most 64 currently authorized contract units, ordered by lowercase 0x address. Each entry contains only `contract` and `unit`.
- Reject missing required fields. Never expose KeyRef, seeds, shares, keys or unauthorized wallets. A records `observed_at` when verification finishes, within the original challenge window.

The vectors exercise the base schema. The [discovery handler](../../../walletd/internal/adapters/api/local/discovery.go) also supports `include_rules`, `include_leases` and `address_query` on `:list`. An address query cannot be combined with either other option. See the [response types](../../../walletd/internal/ports/protocol/discovery.go) for the optional fields. Reject fields outside the selected schema.

### Discovery errors

| Result | Meaning or next step |
| --- | --- |
| 400 INVALID_ARGUMENT | Invalid type, field, encoding or size. Oversized requests may also return 413 REQUEST_TOO_LARGE. |
| 401 AUTHENTICATION_FAILED | Uniform response for an unknown identity, wrong public key or domain, or an invalid, expired or consumed challenge. |
| 401 AUTHENTICATION_EXPIRED | The challenge expired while the server was checking the result. Request a new challenge. |
| 409 BINDING_CONFLICT | Multiple valid bindings exist in the registry. No wallet is returned. |
| 503 POLICY_SYNC_PENDING | A has not verified B's current policy or B is unreachable. Obtain a fresh challenge later. |
| 429 RESOURCE_LIMITED | Honor Retry-After when present. The response discloses no registration information. |
| 404 route unavailable | The CLI reports that this node version does not support discovery. |

The [signature vectors](vectors.json) use the same nonce for a binding claim and discovery. The [JSON fixtures](discovery.json) cover empty, single-wallet, multiple-wallet, wrong-instance and unexpected internal-field responses. From this directory, verify the checked-in results with the independent reference.

```sh
python3 reference.py
```

Go and TypeScript independently rebuild the CBOR, check SHA-256 and signatures, and test changes to the instance, environment, Key ID, challenge, signing domain and time boundaries. Nodes enforce per-client rate limits and use authorized registration records. Each operation after discovery still needs its own wallet-scoped signature.

## Checking an installation result

The Owner sends `POST /v1/admin/agent-bindings:installation` to the original node. The `body` field contains the original complete SignedOwnerCommand in Base64. The `proof` field carries a newly signed query. The query binds the instance resource, a distinct query ID, sequence 1, an all-zero previous hash and BodyType `agent.binding.installation.read.v1`. Its digest is `SHA256(ASCII(BodyType) || NUL || original_signed_envelope_bytes)`.

The node first verifies the current Owner, then checks the operation, replay and idempotency records against the original operation and full signed evidence. The response contains `query_id`, `operation_id`, `command_hash`, `phase`, `original_expired`, `head_sequence` and `head_hash`. COMMITTED also includes the original Base64-encoded `result`. UNOBSERVED leaves K1 reserved. The query consumes no write command sequence number.
