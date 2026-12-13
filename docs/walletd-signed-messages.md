# walletd signed messages and request formats v1

[简体中文](walletd-signed-messages.zh-CN.md) · [Architecture](architecture.md) · [Protocol vectors](../protocol/README.md) · [Owner commands](../cli/owner/README.md)

Use this reference when implementing a client or diagnosing a rejected request. It describes which bytes the Agent, Owner and nodes sign, how a receiver checks authorization and how to retry after losing a reply. For a payment with the existing CLI, start with the [first payment guide](getting-started.md).

| Task | Sections |
| --- | --- |
| Encode a request, compute its digest and verify a signature | [Shared structures](#3-shared-structures) · [Message types](#4-message-types) · [Identity signatures](#7-ed25519-identity-signatures) |
| Prevent duplicate execution and check permissions | [Replay and idempotency](#12-persistent-replay-protection-and-idempotent-execution-v1) · [Authorization matrix](#13-api-authorization-matrix) |
| Submit an Owner task, install a policy or retrieve a signing result | [Owner tasks](#owner-wallet-tasks) · [Binding](#agent-binding-protocol) · [Signing and quota](#mpc-sign-result-peer) |
| Replace a lost device, authorize cancellation or change a password | [Device replacement](#owner-remote-recovery) · [Cancellation grants](#owner-cancel-grant) · [Password changes](#owner-wallet-password-change) |

## 1. What a signature covers

Each request binds the target resource, body digest, signing identity and replay protection fields under one signature. When A forwards an Agent request, B must still verify the original signature. This reference describes the shared envelope, the individual message types and their operation-specific bodies. Check the [API adapters](../walletd/internal/adapters/api/) for the routes the server exposes.

## 2. Data types and limits

- Every map uses fixed positive integer keys and length-first canonical CBOR. Key numbers are local to each map. Never repurpose a field number used by a stored proof.
- All fields in the tables are required. Do not use omitempty or supply defaults. Reject missing, null, unknown and duplicate fields, as well as alternative representations of a different type. For instance scope, explicitly encode walletId as the empty text string `""`. It identifies no wallet. Wallet scope requires a nonempty ID.
- InstanceID, WalletID and other IDs are case-sensitive ASCII tokens. The first character must be a letter or digit. Subsequent characters may also include `-_.:`. IDs are limited to 128 bytes, Environment to 64 bytes and IdempotencyKey to 256 bytes. Do not trim or normalize them.
- bodyType is a lowercase, dot-separated schema label of at most 96 bytes ending in `.v1`, such as `wallet.read.v1`. Each segment starts with a lowercase letter followed by lowercase letters, digits or `-`. A syntactically valid label grants no permission and may have no registered route. The handler must require the exact known bodyType and validate the corresponding data transfer object (DTO).
- Versions and sequence numbers are CBOR unsigned integers. APIVersion must be 1. CredentialVersion, Sequence and CommandSequence must be in `1..2^63-1`, the positive integer range supported by SQLite. Reject floats, decimal text and other substitutes. TypeScript must preserve this entire range exactly without converting through Number.
- Timestamps are unsigned integers in UTC Unix **milliseconds** with `0 < issuedAt < expiry <= 253402300799999` (end of year 9999). Structural validation does not consult the clock. The authenticator checks expiry, clock skew and message lifetime.
- A Key ID or hash is a CBOR byte string of exactly 32 bytes. A signature takes exactly 64 bytes. Reject integer arrays, hex or base64 text, truncation and zero padding. Key ID, BodyHash and Signature cannot be all zeros. Section 7 explains how to derive a Key ID from a public key. The server never treats a request-supplied public key as a trust anchor.
- PreviousCommandHash is an explicit 32-byte value. It must be all zeros when CommandSequence=1 and nonzero thereafter. This checks the shape of the chain only. Accepting a new chain head or credential version requires separate checks.
- Messages are value types. Domain objects contain no `any`, maps, slices, floating-point values, time objects, private keys, passwords, SecretBytes, leases or handles. Client-supplied signing metadata alone never establishes identity.

## 3. Shared structures

### 3.1 Outer signed envelope

SignedAgentRequest, SignedOwnerCommand, SignedRecoveryCommand and SignedPeerEnvelope share one outer layout. Each requires a specific inner message type. The types are not interchangeable.

| Key | Field | CBOR type |
| --- | --- | --- |
| 1 | message | Message map of the required type |
| 2 | signature | Byte string, 64 bytes |

The signature covers **message** and excludes the outer signature field. Algorithm, Key ID, credential version and domain are already in message.header. Each typed `Hash*` method computes `SHA-256(ASCII(domain) || canonical_message_bytes)`. The domain is the method's versioned constant. Append no NUL, length or other separator. The domain inside the message must match. Sign and verify this digest with plain Ed25519 as described in section 7.

### 3.2 MessageHeader

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | apiVersion | uint, fixed at 1 |
| 2 | domain | text, fixed domain for the message type |
| 3 | environment | text, Environment token |
| 4 | resource | MessageResource map |
| 5 | algorithm | text, exactly `ed25519`, case-sensitive |
| 6 | keyId | bstr32 |
| 7 | credentialVersion | Positive integer, ownerCredentialVersion for Owner and Recovery |
| 8 | bodyType | text, versioned operation body type |
| 9 | bodyHash | bstr32, nonzero digest committing to the operation body |

The signature covers every header field. The handler must recompute `bodyHash` from the exact typed body and compare it with the supplied value. Never trust the supplied digest alone or use it as an arbitrary SignHash for an on-chain transaction. Keep passwords, seeds, MPC shares and other secrets out of these envelopes, both as raw values and as bare hashes. Use the designated secure input channels.

### 3.3 MessageResource

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | kind | text, `instance` or `wallet` |
| 2 | instanceId | text, original target or managing instance |
| 3 | walletId | text, explicit empty string for instance scope or a valid nonempty ID for wallet scope |

When forwarding an Agent or Owner proof, keep its original instanceId. The Policy node checks the original target against the confirmed binding and leaves the signed field unchanged. The resource in the outer Peer message identifies the recipient of that transfer. Authorization must still compare the actual route, resource binding and credential.

### 3.4 SessionReplay

| Key | Field | Type |
| --- | --- | --- |
| 1 | messageId | text ID |
| 2 | sessionId | text ID |
| 3 | sequence | Positive integer |
| 4 | issuedAt | uint, Unix milliseconds |
| 5 | expiry | uint, Unix milliseconds |

### 3.5 RequestBinding

| Key | Field | Type |
| --- | --- | --- |
| 1 | requestId | text ID |
| 2 | idempotencyKey | text token |

Both fields are required even for read-only operations using this envelope. Replay proofs and idempotency checks are still required. Section 12 explains how identity, the request hash and persisted records determine whether an exact retry can return the original result.

## 4. Message types

### 4.1 AgentRequest

The domain is `agent-wallet/agent-request/v1`. The credential is wallet-scoped, so this signed request requires a wallet resource. Instance-level status and capability queries follow their own API authorization rules. A wallet credential grants no access across wallets.

| Key | Field | Type |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | agentId | text ID |
| 3 | replay | SessionReplay |
| 4 | request | RequestBinding |

### 4.2 OwnerCommand

The domain is `agent-wallet/owner-command/v1`. Both instance and wallet resources are valid. The instance's Owner trust anchor, Key ID and credential version identify the Owner. Clients cannot assert the Owner role themselves.

| Key | Field | Type |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | messageId | text ID |
| 3 | request | RequestBinding |
| 4 | commandSequence | Positive integer |
| 5 | previousCommandHash | bstr32, explicit first-command sentinel as defined in section 2 |
| 6 | issuedAt | uint, Unix milliseconds |
| 7 | expiry | uint, Unix milliseconds |

OwnerCommand has no SessionReplay. The command chain spans all resources the Owner manages on that instance. Changing walletId must never reset the sequence. Credential rotation and replay state determine whether a new credential may establish a chain head.

### 4.3 RecoveryCommand

RecoveryCommand uses the same field numbers as OwnerCommand, has its own Go type and fixes the domain to `agent-wallet/recovery-command/v1`. Decoding one command type as the other must fail in both directions. Both use the same command chain for the instance and Owner credential. Switching to the Recovery domain cannot reset the sequence. The recovery body binds the exact cancellation plan, budget and type of recovery authorization. The envelope alone cannot execute a recovery action.

### 4.4 PeerEnvelope

The domain is `agent-wallet/device-envelope/v1`. Both instance and wallet resources are valid. Sender and target instances must differ.

| Key | Field | Type |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | senderInstanceId | text InstanceID |
| 3 | senderDeviceId | text ID |
| 4 | senderRole | text, `local` or `policy` |
| 5 | replay | SessionReplay |
| 6 | request | RequestBinding |

SenderRole and DeviceID are claims to verify. The receiver must still check mTLS, device trust and wallet binding. This envelope carries no MPC round state or material. The MPC body must bind the session, configuration, round, plan and other required context.

## 5. Implementation and validation

- [Domain types](../walletd/internal/domain/identity/signed_messages.go) contain no CBOR or JSON tags or third-party dependencies. Validate checks values and relationships between fields. Success does not authenticate the request.
- [CBOR DTOs](../walletd/internal/adapters/canonicalcbor/messages.go) use private, fixed-field structures and four typed conversion and decoding paths. Production signing inputs accept no arbitrary maps or `any` values.
- The decoder checks size, type and canonical form before decoding into a fresh temporary DTO. It then re-encodes against the fixed schema, compares the bytes, checks required pointers and byte lengths, and converts to domain values. Any failure returns the zero value of the corresponding domain type and a stable error. It exposes no partial result or underlying error details.
- The byte comparison rejects implicit conversions such as missing fields, field aliases and arrays used in place of byte strings. Canonical CBOR inputs still require schema and domain validation.
- Domain objects retain no references to input bytes or mutable DTO buffers. Key IDs, digests and signatures are copied by value. Encoding validates the domain values before constructing DTOs with fixed fields and bounded lengths.
- [CanonicalCodec](../walletd/internal/ports/protocol/canonical_codec.go) exposes typed methods for encoding and hashing each of the four messages and encoding and decoding their signed envelopes. No hash method takes arbitrary objects, domains or raw bytes. [IdentitySignatures](../walletd/internal/ports/protocol/identity_signatures.go) performs cryptographic verification separately. JSON decoders in HTTP handlers and TypeScript clients must also enforce strict types and fields.

Tests cover field numbers and round trips for all four types, missing, null and unknown fields at every nesting level, integer precision, type confusion, byte lengths, domain separation, instance and wallet scopes, the first Owner command, input buffer isolation and zero results on error. Fuzz tests exercise the private schemas and the public codec. Envelope layout tests use public synthetic signature bytes solely to check encoding and field shape.

## 6. Test vectors and digest definitions

The [Canonical Message v1 vectors](../protocol/testdata/v1/README.md) contain 14 sets of message inputs, CBOR bytes for the message and full envelope, and the SigningHash. An independent Python standard library implementation supplies the expected values. Tests check Go encoding and decoding separately. JSON fixtures use decimal strings for large integers and hexadecimal for binary data. These fixture conventions do not define CBOR types or HTTP formats.

Separate tests hash one CBOR value under six domains and use test-only Ed25519 keys from the standard library to verify that signatures cannot be reused across domains. The shared message tests cover the Audit and Policy domain constants and prefixes only. Audit events and policy manifests have dedicated codecs.

The public `Hash*` methods return the **message digest** used for identity signatures. It includes the supplied BodyHash field. Callers must compute and check BodyHash against the operation body separately. The on-chain TxHash, final PlanHash and full proof digest each have distinct definitions. A successful hash operation establishes only that the message satisfies the v1 structure and encoding rules.

## 7. Ed25519 identity signatures

See the [Ed25519 implementation](../walletd/internal/adapters/identity/ed25519.go) and [tests](../walletd/internal/adapters/identity/ed25519_test.go) for the signing and verification rules.

- Identity public keys use the RFC 8032 32-byte compressed point encoding. Reject noncanonical encodings without normalization. Reject invalid curve points, the identity, low-order points and mixed-order points with a torsion component. Accept only nonzero points of prime order. The pinned version of `filippo.io/edwards25519` parses and checks public points. Go's standard library `crypto/ed25519` signs and verifies.
- Compute the Key ID as `SHA-256(ASCII("agent-wallet/ed25519-key-id/v1") || 0x00 || canonical_public_key_bytes)`. The result is 32 bytes. This NUL belongs to the Key ID format. The message hash in section 6 still has no separator. Key IDs exclude display names, roles, environments and credential versions. The same public key always yields the same ID. Trusted credential management decides whether registration or reuse is allowed.
- Sign the 32-byte SigningHash from section 6 with plain **Ed25519**. Pass the digest as the Ed25519 message input. Do not select Ed25519ph or Ed25519ctx or modify the domain separation in section 6.
- For verification, obtain the public key from a trusted credential, Owner or Device binding. Check that the derived Key ID equals Header.KeyID, recompute the message digest with the matching typed codec, then verify the signature. The Key ID in a request only selects a candidate credential. Never trust a public key supplied by the request.
- For these four message types, walletd's production signing interface accepts only Device identity material and a PeerEnvelope. It verifies Agent, Owner and Recovery signatures. Tests use a separate fixture signer. The interface provides no methods to generate or store the corresponding client private keys. Audit and receipt signatures follow their own schemas.
- A Device private key starts as a 32-byte Ed25519 seed borrowed through SecretBytes for one call. The adapter derives the Go standard library's 64-byte private key and clears the expanded buffer it controls when the call ends. To prevent an incorrect public key suffix, it rejects caller-constructed 64-byte `seed || public` inputs. The adapter neither stores nor caches the seed. Immediate erasure of internal Go standard library objects, weak caches and copies made by the garbage collector is not guaranteed.
- Ed25519 verification alone produces no PrincipalContext. Credential version and revocation, time, replay, BodyHash, wallet and principal bindings, and API authorization all require separate checks.

## 8. Instance initialization intent v1

`InstanceIdentityInitializer.Initialize` consumes this local input under operating system access controls. It is unavailable through the regular Agent API or unauthenticated Owner registration. The installer first selects a trusted Owner public key. A signature then proves possession of the corresponding private key. See [Register a node](../cli/owner/README.md#register-a-node).

`InstanceInitIntentCodec` encodes the following public body using a fixed CBOR schema. Never include passwords or password hashes.

| Key | Field | v1 constraints |
| --- | --- | --- |
| 1 | version | uint, fixed at 1 |
| 2 | instanceId | text, stable instance ID |
| 3 | operationId | text, original Instance Init Operation ID saved at initialization |
| 4 | nodeRole | text, local or policy |
| 5 | environment | text, fixed instance environment |
| 6 | ownerPublicKey | bstr32, canonical nonzero prime-order Ed25519 public key |
| 7 | ownerCredentialVersion | uint, fixed at 1 |

`BodyHash = SHA-256(ASCII("agent-wallet/instance-init-intent/v1") || CanonicalCBOR(Body))` uses no additional separator. The codec checks structure. The identity adapter checks the public key cryptographically.

The SignedOwnerCommand commits to this body under the owner-command/v1 domain. BodyType is `instance.initialize.v1`. Resource identifies the target instance with an explicitly empty walletId. KeyID corresponds to the Owner public key in the body. CredentialVersion=1, CommandSequence=1 and PreviousCommandHash is all zeros. RequestID must equal the original OperationID, IdempotencyKey is fixed at `initialize-identity-v1`, and MessageID must be a valid nonempty token. IssuedAt and Expiry follow the millisecond rules. The window lasts at most 15 minutes, IssuedAt can be at most 30 seconds ahead of the server clock, and Expiry must be strictly later than the current time. Check expiry again before returning success.

The service recomputes BodyHash, checks every binding, verifies the signature, then uses a secure password input to verify the original wrapped IDK. Once the Owner binding is stored, initialization cannot continue with a different public key, role, environment or operation ID. If a proof expires, the same Owner can sign a new short-lived command over the same body. After initialization succeeds, a valid retry only reads and verifies the original identity. It cannot overwrite the successful proof hash or generate new keys.

The successful command's message hash becomes the initial Owner command chain head in `InstanceIdentityRecord.OwnerCommandHash`. ReplayGuard must continue from sequence 1 and that hash. Starting the management interface for the first time must never reset the chain. BodyHash identifies the stable intent. OwnerCommandHash identifies the particular authorization message that succeeded.

The [initialization body vectors](../protocol/testdata/v1/instance_init_v1.json) cover four cases. The independent [Python reference](../protocol/testdata/v1/reference/instance_init_reference.py) runs in verification-only mode by default. Envelope fields, signing domains and earlier vectors remain unchanged.

## 9. Controlled signing of Peer messages by a Device

After instance initialization, the internal Device signing service provides `DeviceKeyService.Open` and `DeviceKeyHandle.SignPeerEnvelope`. No HTTP API lets an external caller obtain a signature over an arbitrary envelope. Other layers enforce operation authorization, peer trust, wallet binding, replay protection and BodyHash checks against the actual body.

The initial v1 DeviceID is the 64-character lowercase hexadecimal encoding of the initial Device Key ID. It derives from the public key registered at instance initialization. Requests and display names cannot supply it. SenderInstanceID, SenderDeviceID, SenderRole and Header.Environment/KeyID/CredentialVersion must match the handle's public identity. The initial credential version is 1. After credential rotation, changing request fields cannot bypass revocation of an old handle.

Unlock verifies both encrypted identity records. Open and each Peer signing operation use only the Device seed. The Audit seed cannot sign Peer messages through this interface. The signing hash, domain and fields of all four envelopes remain unchanged. The handle cannot sign arbitrary hashes or bytes or sign as an Owner or Agent.

The service rechecks the instance lease and persisted identity snapshot before and after signing. An error returns a zero envelope. Seal, lease expiry, a password change or Close invalidates existing handles. A signature already returned legitimately cannot be withdrawn. Receivers must still verify current Device trust and credential status on receipt.

## 10. Credential lookup

IdentityRepository supplies trusted local registration data. A request cannot establish trust by including a public key. An Owner reference consists of Instance + CredentialVersion. A Device reference consists of registry Instance + DeviceID + CredentialVersion, with the actual SubjectInstanceID and Role stored separately. An Agent reference consists of Wallet + AgentID + CredentialVersion. CredentialVersion identifies a protocol identity generation. Credential status rows and IDK/WDK wrapping each have separate compare-and-swap (CAS) versions.

Within a generation, the public key, Key ID, subject, scopes and ciphertext references are immutable. A revoked generation can never become ACTIVE again. Agent BindingVersion increases continuously across Agents within a wallet, so changing the Agent ID cannot reset binding history. Each wallet allows at most one ACTIVE Agent. Valid scope labels alone grant no API permissions. The action matrix and Owner manifest still require verification.

The initial v1 Owner and Device credentials match the instance initialization receipt. New instances register them in the initialization transaction. For an existing instance, the internal compatibility path checks the original operation without selecting a new Owner. The runtime checks the status and CAS versions of both credentials and rejects old handles after deactivation or revocation. Peer trust and request authentication also require pairing records, original signatures and replay state. Envelope definitions, the Key ID formula and golden vectors remain unchanged.

## 11. Authenticator output and ProofHash v1

The authentication entry points are AgentAuthenticator.VerifyAgentRequest, OwnerAuthenticator.VerifyOwnerCommand, OwnerAuthenticator.VerifyRecoveryCommand and PeerAuthenticator.VerifyPeerEnvelope. Each accepts only its typed signed envelope. For direct requests, it relies on the configured instance and current database credentials. Callers cannot supply a trusted public key, role or scope.

Checks cover the fixed domain, API version and algorithm, the direct target instance and environment, the configured NodeRole, target wallet existence and ownership, and the current ACTIVE credential, Key ID and generation. The Owner version must also match the instance's OwnerPublicKeyVersion. The Peer SenderInstanceID and Role must match the registered Device subject. Agent scopes and BindingVersion come from the registry. The authenticator checks status and CAS versions in consistent snapshots before and after signature verification. It holds no transaction open during cryptographic work.

A regular authentication proof lasts at most 15 minutes. IssuedAt can lead the server clock by up to 30 seconds, and Expiry must be strictly later than the current time. The authenticator checks again before returning success. This fixed v1 window is independent of node and wallet unlock leases. Invalid timing or a dependency failure yields no principal. ReplayGuard in section 12 durably consumes message sequences, message IDs and Owner command chain entries.

The read-only PrincipalContext binds the verified identity, signed resource and domain, BodyType and BodyHash, RequestBinding, timestamps, current credential, row CAS version and Agent BindingVersion. It also carries two digests.

```text
SigningHash = Codec.Hash*(Message)

ProofHash = SHA-256(
    ASCII("agent-wallet/authenticated-proof/v1") || 0x00 ||
    ASCII(MessageDomain) || 0x00 ||
    CanonicalCBOR(SignedEnvelope)
)
```

ProofHash includes the outer signature and identifies the entire signed proof. The message hash in sections 3 and 6 still has no separator. The Owner command chain uses SigningHash. Never substitute ProofHash. Typed methods compute ProofHash after successful authentication. There is no external method for hashing arbitrary domains or bytes. The 14 [ProofHash vectors](../protocol/testdata/v1/authenticated_proofs_v1.json) reuse the independent Python/OpenSSL envelopes. The [Python reference](../protocol/testdata/v1/reference/authentication_reference.py) runs in verification-only mode by default.

Principal fields are private. Scope accessors return copies. A caller cannot construct or deserialize claims, and JSON, Text, Binary and Gob encoding are rejected. The Owner ID denotes an instance-level management identity. The wallet credential identifies the Agent ID. The Peer ID is the Device ID, with the local registry instance and remote subject instance retained separately. Recovery produces an Owner principal with MessageDomain set to recovery-command/v1.

Authentication alone does not establish that the actual body matches BodyHash, that the route and action are authorized, that mTLS, peer and wallet bindings are confirmed, that replay state has been consumed or that the instance is unsealed. Handlers must complete the entire pipeline before executing an operation. Authentication can still succeed on a previously consumed proof. Replay and idempotency checks must prevent duplicate execution. A principal grants no lasting authorization.

Forwarded Agent or Owner proofs must retain their original Resource.InstanceID and undergo separate verification against a confirmed binding. Direct authenticators reject proofs addressed to another instance and provide no option to accept arbitrary cross-instance targets.

Stable errors are AUTHENTICATION_FAILED, AUTHENTICATION_EXPIRED and AUTHENTICATION_UNAVAILABLE. Unknown, inactive or incorrectly versioned credentials and invalid signatures all return the same failure. Errors expose neither underlying storage or cryptographic diagnostics nor a partial principal. Context cancellation and timeouts retain their semantics.

## 12. Persistent replay protection and idempotent execution v1

The authenticator copies the signed replay fields by value into read-only `PrincipalContext.ReplayProof()`. A caller cannot supply these fields as separate unverified claims. This leaves CBOR, domain and signature rules unchanged. `ReplayGuard.Execute` takes a principal produced by the application authenticator, a `ReplayExecution{OperationID, BodyType, BodyHash}` chosen by the trusted handler, and a database callback. The handler must select the exact BodyType and recompute BodyHash from the actual operation DTO. Copying the client's declarations is insufficient. The service checks both values against the principal. The handler defines the DTO.

Before calling Execute, the handler must authorize the API, route and wallet binding on the initial request and every retry. An idempotency hit can skip the callback, so the callback cannot be the only place that checks permissions. Section 13 covers the separate APIAuthorizer.

### 12.1 Message and sequence scope

- The Agent subject is `registryInstanceId + Wallet + agentId + credentialVersion`. The Device subject is `registryInstanceId + deviceId + credentialVersion`. Message IDs must be unique across sessions for the same subject. Each new session starts at 1 and advances by exactly `previous + 1`. Reject gaps and out-of-order values. Never use floating point or allow integer wraparound.
- The Owner subject is `instanceId + ownerIdentity + credentialVersion`. Message IDs must be unique across target wallets and the Owner and Recovery domains. Both command types share one instance command chain. Changing wallets, switching domains or restarting cannot reset the sequence.
- Successful initialization creates the first chain head, `OwnerCommandHash / sequence=1`, in the same transaction. Regular commands continue from 2. The `previousCommandHash` must equal the current head's **SigningHash**. Never substitute BodyHash or ProofHash. Never reconstruct or reset a missing head.
- Recheck the maximum 15-minute window, maximum 30-second clock lead and `expiry > now` on entering the transaction and before returning. An expired proof cannot retrieve a result even if it previously succeeded. A caller whose identity remains valid can sign the same stable request in a fresh valid message with the next sequence number.
- ReplayGuard persists history and sequence numbers together. It provides no automatic cleanup, TTL deletion or sequence reset. Credential rotation in section 14 handles transitions between generations. A new Owner credential version cannot reset the instance chain.

### 12.2 Idempotency identity and request digest

The internal encoding uses ASCII followed by one `0x00` for each string. Validation excludes NUL from IDs and labels. Encode `credentialVersion` as decimal ASCII without leading zeros. The following internal digests are persisted separately and leave the signing hash unchanged.

```text
CallerID = "replay-v1-" + lowercaseHex(SHA-256(
  nulTerminated("agent-wallet/replay-caller/v1", registryInstanceId,
    subjectWalletId, principalType, principalId, credentialVersion, messageDomain)))

RequestHash = SHA-256(
  nulTerminated("agent-wallet/replay-request/v1", messageDomain, environment,
    resourceKind, resourceInstanceId, resourceWalletId, bodyType, requestId)
  || rawBodyHash32)
```

Only an Agent has a nonempty subjectWalletId. The idempotency lookup also binds the target instance and wallet, the fixed operation type `AUTHENTICATED_REQUEST` and the signed IdempotencyKey. Requests cannot supply CallerID. Results cannot be shared across subjects, credential generations, wallets or domains. Re-signing a stable request must preserve RequestID, IdempotencyKey, resource, BodyType and BodyHash.

An independent [Python hashlib script](../protocol/testdata/v1/reference/replay_reference.py) checks six [binding digest vectors](../protocol/testdata/v1/replay_bindings_v1.json). The message and ProofHash vectors remain unchanged.

### 12.3 Atomic commits and retries

1. In the transaction, recheck the current ACTIVE credential, generation, row CAS version, Agent scopes and binding, instance, wallet and time. An existing principal cannot bypass revocation.
2. If the Message ID has already been consumed, return the original result only if every identity and proof field, including the complete ProofHash, matches the stored record and the idempotency entry matches the RequestHash, original OperationID and successful result. This lookup can succeed even after the chain head advances. It runs no callback and advances no sequence.
3. For a fresh message, check the current identity's idempotency record first. The same key with a different stable RequestHash yields `IDEMPOTENCY_CONFLICT`. The same key and digest return the original successful operation. The service must still consume the new valid sequence number and record the new proof.
4. For a new operation, create a PENDING operation and its idempotency mapping. Check and consume the sequence or chain head, run the database callback and store the public success result in the same transaction. The callback may use only the supplied TxPorts. It must never sign in advance, broadcast, issue network requests or commit independently.
5. Callback failure, panic, expiry or cancellation at the final check, a credential change or a storage failure rolls back all writes. An unknown commit outcome returns `COMMIT_UNKNOWN` and a zero result without an automatic retry. After authenticating again, use the same idempotency identity to retrieve the committed result. Execute only after confirming that the operation did not commit. External effects require an outbox or idempotent workflow recorded in the same transaction.

A replay or sequence violation on a fresh message returns `REPLAY_DETECTED`. Failed or corrupted dependencies yield stable errors without exposing raw diagnostics. Each Store allows one operation transaction at a time. A competing caller may receive `TRANSACTION_IN_USE`. The store does not retry the callback automatically. The guarantee covers local database transactions and normal restarts. Restoring the entire database and chain head together to an earlier snapshot can go undetected.

## 13. API authorization matrix

`APIAuthorizer.Authorize(ctx, principal, action, actualResource)` accepts only the read-only principal produced by the application authenticator. The trusted handler or use case selects a fixed action and derives actualResource from the real route or operation target. Request claims grant no permission. After matching the fixed rule, the authorizer rechecks the current credential in a consistent read-only transaction. Success returns only nil. It issues no serializable permit or reusable authorization token.

The table shows **selected permission rules**. A rule alone does not imply that a handler or body DTO is available. Unknown actions always fail. The matrix supports no wildcards, prefix inheritance, automatic Owner access to Agent actions or runtime overrides. See [authorization.go](../walletd/internal/domain/identity/authorization.go) for the full set of rules.

| Action | Principal / signing domain | Target resource | Receiving node |
| --- | --- | --- | --- |
| wallet.read, address.derive, transaction.prepare, transaction.confirm, transaction.read, transaction.wait, transaction.signed-payload, transaction.report-broadcast, transaction.reconcile, transaction.speedup, transaction.cancel, events.read | Agent / agent-request | Wallet | local |
| instance.seal, instance.unseal, owner.rotate, device.rotate, credential.rotation.resolve | Owner / owner-command | Instance | local / policy |
| wallet.create, wallet.import | Owner / owner-command | Instance, because the target wallet does not yet exist | local |
| agent.enroll, agent.rotate, agent.revoke, wallet.lock, wallet.unlock, policy.read, policy.write, policy.activation.resolve | Owner / owner-command | Wallet | local / policy |
| mpc.wallet.unlock | Owner / owner-command | Activated MPC wallet | local / policy, each issuing a lease for its own Config. See [unlock payload and encryption context](../walletd/internal/domain/peering/mpc_unlock.go). |
| recovery.start | Owner / recovery-command | MPC wallet | local / policy |
| peer.pairing.claim | Device / device-envelope | Instance | policy, sender must be local |
| peer.wallet.state, peer.authorization.evaluate | Device / device-envelope | MPC wallet | policy, sender must be local |

Each Agent action requires an exact match with a scope in the database. For example, transaction.prepare does not include transaction.confirm, and transaction.confirm.extra does not match transaction.confirm. A Policy node denies Agent actions even if it has a registered Agent credential. Devices have no Admin permissions. Ordinary Owner commands cannot invoke actions in the Recovery domain. The recovery.start permission alone cannot confirm cancellations, read raw transactions, transfer funds or change the Owner. Confirming a recovery cancellation requires recovery.cancel.confirm. Each recovery action requires its own body schema and final authorization checks.

The default BodyType is exactly `action + ".v1"`. The three Peer actions shown above require `pairing.claim.v1`, `wallet.state.v1` and `authorization.evaluate.v1`, respectively. Peer action names and body labels are not interchangeable. Each new body must use the exact label or have an explicitly reviewed rule. The operation body defines the amount, plan, manifest or recovery budget fields.

For policy.write.v1 and policy.activation.resolve.v1, see the [activation body](../protocol/testdata/policy-manifest-v1/README.md#%E6%BF%80%E6%B4%BB-body) and the [resolution body](../protocol/testdata/policy-manifest-v1/README.md#%E6%A0%B8%E5%AF%B9-body), respectively. A resolution request needs a fresh signature from the current Owner. An old receipt cannot authorize a new request. A permission rule does not establish the availability of an HTTP route, CLI command, MPC root or peer processing path.

The actual resource must exactly match the signed Kind, InstanceID and WalletID and agree with the configured instance. Instance scope grants no blanket access to wallets. A signature for one wallet cannot be used for another. The authorizer checks MPC restrictions against current WalletMetadata.Mode. A client-supplied mode cannot override it.

Inside the transaction, the authorizer rechecks the INITIALIZED instance, environment, NodeRole, wallet existence and ownership, current ACTIVE public key, Key ID, credential generation, credential row CAS version, Agent scopes and BindingVersion, and Peer subject and role. It shares the identity check with ReplayGuard, but never queries or consumes replay, idempotency or operation records. It reads no secrets, IDK, WDK or leases. It rechecks the 15-minute and 30-second limits at entry and completion. Cancellation, an unknown read transaction commit outcome or an error prevents successful authorization.

Unknown or unauthorized actions, mismatched resources, body types or domains, expiry and stale snapshots return `AUTHORIZATION_DENIED`. Dependency failure, an invalid clock or an unknown read transaction commit outcome returns `AUTHORIZATION_UNAVAILABLE`. Cancellation and timeout semantics are preserved. Errors expose no underlying diagnostics and occur before an operation is created. The credential rotation service stores rotation receipts. The authorizer writes no decision record.

Handlers first parse and validate the actual body strictly, authenticate the request and authorize the fixed action against the actual resource. They then check the required transport, peer and wallet bindings and operation rules before invoking ReplayGuard or the use case. **Run Authorize before every exact retry, renewed proof and idempotent result lookup.** Never rely solely on a check inside a callback that a retry might skip. Authorization applies only to the current snapshot. Sensitive transactions must recheck credentials even if an earlier Authorize call returned nil.

Peer rules check only the interface category and direction between nodes. Dedicated verifiers still need to establish mTLS, Owner pairing, wallet binding, the original Agent or Recovery proof and policy compliance. General API authorization also leaves transaction ownership, amount, allowlists, quota, wallet unlock state and SEALED route restrictions to separate checks. A successful check alone opens no network interface and authorizes no on-chain signature.

## 14. Routine credential rotation v1

Use `CredentialRotationService.RotateOwner/RotateAgent/RotateDevice/Resolve` for credential rotation. All three rotations require a SignedOwnerCommand from the current ACTIVE Owner, an exact match on Action, Resource and BodyHash, a continuous command chain, the expected credential generation and a successful compare-and-swap on the record version.

Rotation applies only to existing ACTIVE identities. AgentID and the local DeviceID stay fixed. Rotation covers neither initial Agent enrollment nor an approval queue, a full Policy Manifest or separate HTTP routes. The Owner and Agent hold their own private keys. For those identities, walletd stores only public keys and public proofs of possession.

### 14.1 Bodies and canonical encoding

Each Body or Statement has its own concrete type with fixed positive integer keys. All fields are required. Arbitrary maps and floating-point values are forbidden. The `version` field is always 1. Public keys and hashes are bstr32. Scopes form a bounded, sorted array of unique text strings. Counters range over `1..2^63-1`. A value to be incremented must be below the upper bound.

| Type | Numbered CBOR fields |
| --- | --- |
| OwnerRotationBody | 1 version, 2 instanceId, 3 operationId, 4 expectedCredentialVersion, 5 expectedRecordVersion, 6 new credentialVersion = previous + 1, 7 publicKey |
| AgentRotationBody | 1 version, 2 instanceId, 3 walletId, 4 operationId, 5 agentId, 6 expectedCredentialVersion, 7 expectedRecordVersion, 8 expectedBindingVersion, 9 new credentialVersion, 10 new bindingVersion, 11 publicKey, 12 scopes |
| DeviceRotationBody | 1 version, 2 instanceId, 3 operationId, 4 stable deviceId, 5 expectedCredentialVersion, 6 expectedRecordVersion, 7 new credentialVersion |
| DeviceRotationStatement | 1 version, 2 complete DeviceRotationBody map, 3 previousPublicKey, 4 publicKey, 5 ownerCommandHash |
| RotationResolutionBody | 1 version, 2 instanceId, 3 operationId of this resolution, 4 target walletId (explicit empty string for instance scope), 5 target operationId, 6 target type (owner/agent/device), 7 original BodyHash of the target |

Compute each hash as `SHA256(ASCII(domain) || CanonicalCBOR(value))`. In table order, the domains are `agent-wallet/owner-rotation-body/v1`, `agent-wallet/agent-rotation-body/v1`, `agent-wallet/device-rotation-body/v1`, `agent-wallet/device-rotation-statement/v1` and `agent-wallet/rotation-resolution-body/v1`. Do not insert a separator. The existing envelopes and SigningHash and ProofHash formulas still apply.

The BodyTypes for routine rotation are owner.rotate.v1, agent.rotate.v1 and device.rotate.v1, respectively. The outer RequestID must equal Body.operationId. Owner and Device rotations use an Instance Resource. Agent rotation uses the exact Wallet Resource. The public Body excludes passwords, IDKs, WDKs, Device seeds and ciphertext.

A new key cannot be an old key or a key already used by another identity or role. An Owner cannot reuse any previous key. An Agent may explicitly change scopes and advance the generation while retaining the current key. An operation that changes nothing is invalid.

The current ACTIVE Agent key may go through consecutive scope changes even if it appears in earlier generations. Once the Agent replaces the public key, a scope change cannot restore the old key. The signed Environment on a historical rotation receipt must match the target instance’s persisted Environment. When Resolve clears a block caused by an unknown commit outcome, it must match the specific attempt seen in the consistent read. A reusable OperationID and BodyHash alone cannot clear the state of another retry.

The five sets of [independent CBOR and hash vectors](../protocol/testdata/v1/credential_rotation_v1.json) and two Device statement signatures come from the [Python/OpenSSL script](../protocol/testdata/v1/reference/credential_rotation_reference.py). The script verifies them without regenerating them by default. Never use the public RFC 8032 test seed in production.

## Transaction Prepare body

New Prepare requests use Intent v2. The signed envelope and `transaction.prepare.v1` stay the same. Canonical CBOR field 2 contains version 2. Field 5 is required. When its value is `null`, A estimates fees using W1’s active Owner policy and trusted RPC. A three-field map specifies Gas Limit, Max Fee and Priority Fee in that order. A checks the submitted values against the limits and the network quote. It rejects incomplete, over-limit or unexecutable transactions.

New requests require `network_v1` on the selected chain. A limits outstanding requests through `evm_preparation.max_outstanding`. The fixed fee settings for the three transaction types do not apply to new requests. For an authenticated replay of an existing v1 Prepare, A returns the original Plan, Nonce and digest.

[Intent v1](../walletd/internal/adapters/canonicalcbor/testdata/evm-intent-v1/README.md) specifies the three variants of the `transaction.prepare.v1` AgentRequest body, their fields, canonical CBOR, BodyHash and independently computed answers. The signed envelope, API Action and Scope catalog, and Plan v1 are unchanged. The client RequestID is distinct from the server’s transaction Job RequestID. Prepare stores and returns the final Plan. At [Confirm](../protocol/testdata/transaction-confirmation-v1/README.md), the Agent signs again and submits the Final Plan Proof.

## Pairing and two levels of binding

[Pairing v1](../protocol/testdata/pairing-v1/README.md) specifies the canonical bodies and hashes for four fixed domains, session states and version chains. Use it for exact key numbers, limits and independent byte samples. The outer Owner and Peer envelopes and earlier vectors remain unchanged. The pairing service verifies actions and signatures before it writes session, device trust and wallet binding records. A valid format, a hash or an UNSEALED state alone establishes neither device trust nor wallet authorization.

## Pairing control and Owner approval

The instance-scoped Owner actions instance.pair.prepare, instance.pair.read and instance.pair are available on local and policy nodes through Admin only. [Pairing control v1](../protocol/testdata/pairing-control-v1/README.md) specifies the first two bodies and the Device checkpoints. Final approval uses pairing-authorization/v1. Each original proof binds its own Resource.InstanceID and command chain. Matching body hashes do not make the complete envelopes interchangeable. A different instance’s Owner proof cannot substitute for the receiving instance’s authorization. AUTHORIZED alone does not register a PeerPrincipal. See the [pairing authorization checks](../walletd/internal/application/pairing/authorization.go).

## Peer control and certificate binding

[Peer control v1](../protocol/testdata/peer-control-v1/README.md) defines the public domains, fixed field numbers, signatures for Peer requests and complete responses, and independent samples. Admin `/v1/admin/peer-control` requires an Owner Command for the receiving instance. Peer HTTPS accepts only Device-signed control requests over mTLS and checks the environment, role, source, destination, current wallet binding and revocation state. An Agent or Owner envelope cannot establish Peer identity. The four original envelope encodings and replay rules still apply. MPC sessions and round traffic use separate connections.

<a id="keygen-owner-api"></a>
## Per-instance MPC Keygen administration (compatibility API)

New creation tasks use [shared authorization on both nodes](#owner-wallet-tasks). Existing per-instance commands and stored historical receipts retain their own verification rules.

Send `POST /v1/admin/peer-control` through the local Admin socket. Each request carries a canonical Peer Command body and a separate signature from the current Owner. The command binds the receiving instance, environment, PairingID, W1, wallet binding version and the OperationID of this query or approval. The Agent socket does not expose these operations. The node must be unsealed and able to verify the active device pairing and wallet binding.

| Command Action | Owner BodyType | Payload / Profile | Effect |
| --- | --- | --- | --- |
| `keygen.inspect` | `mpc.keygen.read.v1` | Payload is a valid creation task ID encoded in UTF-8 of 1–128 bytes. Local may specify a trusted Policy Profile. | Read the latest session observation for CREATE1 under this binding. With a Profile, also fetch B’s signed result. |
| `keygen.events` | `mpc.keygen.read.v1` | Payload is an 8-byte unsigned big-endian cursor. Start at zero. The maximum is the largest positive signed 64-bit integer. Leave Profile empty. | Read up to 8 committed events after the cursor for this node, wallet and binding. Save the returned next_cursor to resume. |
| `keygen.reauthorize` | `mpc.keygen.reauthorize.v1` | Payload is the fixed reauthorization intent below. Leave Profile empty. | The current Owner signs a separate command addressed to each of A and B. Each node must verify the same retirement evidence from both nodes before registering the designated S2. |

Only Local may query Policy with `keygen.peer-state`, using the paired mTLS connection and a Device signature. The response state is `KEYGEN_SESSION_STATUS` for status or `KEYGEN_SESSION_EVENTS` for events. Both include the binding version and the binding digest in lowercase hexadecimal without a 0x prefix. JSON encodes payload and receipt in Base64 using the existing Result format.

Local retains B’s original request body, signed request and signed result in the aggregate so callers can independently verify their source and scope. If B is offline or declines to provide a result, Local reports `UNCONFIRMED` and omits the remote result. Local rejects invalid or out-of-scope signed receipts. Its aggregate receipt binds the digest of the current Owner query proof. Replaying the same valid signed request retrieves the original snapshot. To refresh or change pages, use a new query operation ID and a valid Owner command sequence number.

### Owner status and receipts

`session_state`, `session_id`, `start_allocated` and the public error category describe the reporting node. `NO_LOCAL_EVIDENCE` means this node has no observation. Ordinary terminal states lead to `RECONCILE_CREATION`. Check the original creation task even if one node reports COMPLETED.

The node reports `OWNER_REAUTH_REQUIRED` only when the current creation evidence source verifies both nodes’ retirement decisions and provides a complete retry_proposal with the permanent nomination and two signed receipts. The creation service calls `PublishKeygenRetryReady` in the transaction that persists retirement. This records a single `OWNER_REAUTH_REQUIRED` event. Its `successor_id` identifies the proposed successor and `proposal_hash` identifies the permanent nomination. Repeat notifications reuse the same cursor. Events recording a new authorization also include `grant_hash`.

Events describe the situation at publication. The Owner should query the task again before acting. The query returns the permanent nomination and both original Device receipts from A and B. The node rechecks current candidate and commit evidence when the Owner submits a new command. A signed reauthorization has its own `REAUTH_RECORDED` event and operation receipt. W1 can become ACTIVE only with READY, backup verification and COMMIT evidence from both nodes for the same CREATE1.

### Owner-signed retry intent

Concatenate the raw bytes of old S1 (32 bytes), new S2 (32 bytes), the previous DescriptorHash (32 bytes), start time in milliseconds (8 bytes, big-endian), end time in milliseconds (8 bytes, big-endian) and the ASCII bytes of the creation task ID, in that order. The intent digest is SHA-256(ASCII bytes of `agent-wallet/keygen-reauthorize/v1` || one zero byte || intent). Each outer Owner proof binds its own instance, command chain and deadline. Both nodes derive the same intent digest. The S2 Descriptor uses this digest as the new Owner authorization reference. The window lasts at most 10 minutes and cannot extend beyond the Owner command deadline.

The creation service issues `mpc.keygen.retired-no-result.v1` only after it has durably isolated the previous execution on this node, checked the candidate and commit state and permanently nominated S2 as the sole successor. This directed Device PeerEnvelope uses the permanent nomination digest as its BodyHash. The nomination body concatenates 32 raw bytes each for S1, S2 and the previous DescriptorHash, followed by the ASCII creation task ID. The nomination digest is SHA-256(`agent-wallet/keygen-retirement/v1` || one zero byte || nomination body).

When the Owner comes online, it chooses a validity window for the new authorization of that nomination. The session and request IDs are S1. Both the message ID and the idempotency key are `retired-` followed by S1. The sequence number is 1. The retirement proof must be issued no later than the new Owner command.

If either node has started, treat the entire attempt as started. A local start_allocated value of false does not undo a start permit consumed on the other node. A permanent nomination rules out a new handoff for an unstarted session. Only the trusted creation store can supply the evidence. Admin rejects client assertions of rollback or candidate state. Without trusted retirement evidence, the node refuses a new approval.

Each node verifies the current Owner and binding, both retirement signatures, the unique successor and the deadline in one transaction. It stores the authorization, the event and the CREATED record for S2 together. The original UNKNOWN or ABORTED state of S1, its start records and round deduplication history remain available. Repeating the command retrieves the original receipt. The node rejects a competing grant.

If only one node has registered the authorization and the other is offline, reconcile the original task and keep the reservation in place. S2 can run only after both nodes have registered it, completed the normal handshake and allocated start permits. If only the opening receipt was lost and neither node has started, continue with the existing two-node `mpc.opening.stop.v1` flow.

### Event storage and delivery

Each node commits state changes and the corresponding Owner events in the same transaction. After a missed notification, resume with the same task and cursor. Each cursor belongs to a node, wallet and binding. The Owner client may cache its own commands, receipts and cursors. Local maintains the quota ledger for Local HD and Policy maintains it for MPC. This interface returns public identifiers, digests, signed proofs and status. Protocol payloads, private key shares and Config stay within their respective security boundaries. See [Owner task authorization and result queries](#owner-wallet-tasks) for tracking wallet creation.

<a id="owner-wallet-tasks"></a>
## Owner task authorization and result queries

Shared authorization requires A and B to trust the same current Owner public key and credential version. The Owner signs the intent once and delivers it to each node through its local Admin Unix socket or enabled Owner HTTPS endpoint. Each node independently checks the current Owner, environment, device public keys, roles, Wallet/KeyRef, versions, validity period and original signature. On each instance the task ID is permanently bound to one authorization. Changing the content under the same ID returns a conflict. A coordinates creation. B independently decides whether to participate. [Register a node](../cli/owner/README.md#register-a-node) · [Local and HTTPS tests](../walletd/internal/bootstrap/composition/owner_https_test.go)

Single-node management actions use canonical encoding. The signature commits to the original ciphertext. A separate read-only query retrieves the receipt. For Local HD, obtain the actual wallet ID after creation on A. A supports four write actions with encrypted inputs for creation, backup, initial package verification and unlock. It also provides read-only queries for the original operation and the wallet snapshot. To recheck MPC backups, look up the original operation on A and B with each node’s own package and Config ID. [Remote Owner management v1 and vectors](../protocol/testdata/owner-remote-management-v1/README.md)

### Signing and delivery

`POST /v1/admin/tasks:submit` takes a Base64-encoded canonical task `body`, the same `proof` on both nodes and an optional `sealed_input` for the receiving node. To create W1, `CREATE1` uses `wallet.task.sealed.v1`. The Owner encrypts each node’s wallet password and recovery credential with that node’s recipient public key. Field 11 of the signed body commits to both envelopes in A, B order. Field 12 is present when backup destinations are specified. Both nodes receive the same body and signature, each with its own envelope. If a reply is lost, resend the original inputs to the affected node. Successful submission returns `task_id` and the local `phase`. Check both nodes’ COMMIT receipts separately to confirm creation. [Ciphertext encoding and vectors](../protocol/testdata/owner-task-v1/README.md)

`WALLET_CREATE` can authorize a new pairing, a wallet binding and one Keygen. `WALLET_BIND` authorizes only a wallet binding. `KEYGEN` requires an active wallet binding with an exactly matching declaration and no activated key. The table describes the base `wallet.task.v1` format. Verify older authorizations under the domains in which they were signed.

| CBOR integer key | Type | Content |
|---|---|---|
| 1 | text | Fixed domain `agent-wallet/owner-wallet-task/v1` |
| 2, 3 | text | Task ID, task type |
| 4, 5 | bool | Permission to establish pairing, permission to replace a session before it starts. Field 5 is false for binding-only tasks. |
| 6, 7 | bstr | Original canonical PairingAuthorization and WalletPeerBinding. The latter fixes the participants, threshold and instance binding digest derived from the former. |
| 8, 9 | uint | Task start and expiry in Unix milliseconds. The window is at most five minutes. |

The body digest is `SHA-256(UTF8(domain) || 0x00 || body)`. The Owner signs the canonical OwnerCommand signing input with its registered Ed25519 key. The Header uses the Owner domain and the task’s BodyType. The base format is `wallet.task.v1` and current creation tasks with sealed inputs use `wallet.task.sealed.v1`. BodyHash is the domain-separated digest for that format. The instance Resource is always A. The body includes the complete Device identities of both A and B. MessageID, RequestID and IdempotencyKey all equal the task ID. The timestamps match the body. Sequence is 1 and PreviousHash is all zeros.

Tasks have separate persistent idempotency records. Each phase receipt commits to the body digest and the authenticated ProofHash of the complete SignedOwnerCommand (section 11). After renewal, it also commits to the signing input digest of the latest renewal command. The initial S1 uses the original ProofHash as ownerCommandHash. Device confirmation fails if the signers differ, even if each node received a valid signature.

Per-instance management commands retain their own sequence chains. For a pairing created by a task, legacy PairClaim/Commit cannot bypass the task proof. The per-instance reauthorization API cannot replace a permit already consumed by a task. Tasks using an existing pairing carry the original pairing declaration for exact verification. Check the authorization’s start deadline separately from the validity period of the long-lived wallet binding. [Cross-language examples](../protocol/testdata/owner-task-v1/vectors.json)

### Queries, renewal and reauthorization

The following actions use `POST /v1/admin/peer-control` over local Admin or restricted Owner HTTPS with Base64-encoded `body/proof` in the outer request. Sign queries separately for each target instance. Each new read consumes that instance’s Owner sequence number. Renewals and reauthorizations follow the shared authorization rules below.

| Action | BodyType | Input and effect |
|---|---|---|
| `task.inspect` | `wallet.task.read.v1` | Payload is the task ID. Returns the overall task phase, local binding phase, wallet state, current protocol result, creation receipts and next step. A may specify a trusted Profile for a signed observation from B. If unreachable, B’s status is `UNCONFIRMED`. |
| `task.receipt` | `wallet.task.read.v1` | Payload is the task ID. Returns the node’s original signed READY or COMMIT record. Aggregate queries include only its digest to avoid nesting both nodes’ receipts repeatedly. |
| `task.events` | `wallet.task.read.v1` | Payload contains two 8-byte big-endian cursors followed by the task ID bytes. The first tracks task events, including commit receipts. The second tracks MPC events. Both start at zero. The Owner stores both per node, binding and task. Use a new read command ID for each page. |
| `task.renew` | `wallet.task.renew.v1` | Extend only an expired task whose MPC start permit is unused. Send the same new proof to both nodes. OperationID is a new 64-character lowercase hexadecimal Session ID. Payload concatenates the previous authorization digest (32 bytes), the original Session ID (32 bytes, all zeros if none proposed) and the original task ID bytes. The first renewal references the original BodyHash. Subsequent renewals reference the signing input digest of the previous OwnerCommand. The proof carries the validity period. |
| `keygen.reauthorize` | `wallet.task.retry.v1` | For an S1 that started, trusted evidence must show that both nodes permanently retired it, with no usable candidate or pending commit. Send the same new proof to both nodes. Use the retry intent format above to bind the original task, S1 descriptor digest, S2 and new validity window. |

Both renewal and task reauthorization commands bind the original environment, P1, W1, binding version and coordinator A. The Header uses the action’s dedicated BodyType. MessageID, RequestID, IdempotencyKey and OperationID all equal the nominated new Session ID. Sequence is 1 and PreviousHash is all zeros. The two dedicated domains let B independently verify the signature shared by both nodes.

If B missed the original task, include it in the renewal command’s Possession field as the 4-byte big-endian original body length, original body and original signed proof, in that order. B verifies both signatures within one transaction before accepting the expired task. If an unstarted session was already registered, handoff after renewal still requires retirement receipts from both devices. Reauthorization requires evidence of MPC session termination, candidate state and commit state. A timeout alone is insufficient.

### Connections and policy

Ordinary MPC signing uses the task WebSocket path with `requestId` as task ID and `agent-wallet.sign.v1` as subprotocol. A and B check policy, Device-signed control frames and the original Agent proof on that connection. B commits the reservation and returns a signed receipt. Only after A verifies and stores it do the nodes exchange MPC Open/ACK and round frames bound to the receipt digest on the same connection. B’s Taurus callback locks the original reservation before sending the final share that can complete the signature.

After A verifies the signature locally and stores it encrypted, the Agent’s Confirm response reports `authorization_status=EXPOSED`. If A cannot determine the outcome, the Agent checks the original request to avoid duplicate signing. An authenticated MPC Confirm whose local Job has been confirmed allows up to 60 seconds for signing. An earlier caller deadline or disconnect ends the wait. Background policy distribution can use a separate HTTPS connection. [Payment signing flow](architecture.md#one-payment-on-base)

Task connections use `/peer/v1/tasks/{taskId}` and the `agent-wallet.task.v1` WebSocket subprotocol. With several trusted TLS endpoint profiles, A selects the profile named for B’s instance ID. A single endpoint may use any valid name. A and B use Device signatures to confirm first the pairing and then the wallet binding under the same task. They then exchange signed MPC Open/ACK messages. Starting the rounds requires an operational MPC implementation. The commit recovery connection at `/peer/v1/tasks/{taskId}/commit` exchanges the original READY/COMMIT evidence. After going offline, the Owner can retrieve progress using the original task. A query preserves the creation state. The node stores the idempotent result of the signed read. [Task query implementation](../walletd/internal/application/pairing/task_report.go)

MPC background policy synchronization uses HTTPS. The Owner installs the original signed Manifest on B. A sends a Device-signed `policy.head` query, then retrieves missing declarations one version at a time with `policy.deliver`. A verifies the Owner signature, authorization scope, version chain, binding and required Agent proof of possession. A checks periodically after startup. Ordinary signing obtains and verifies the current version during the WebSocket opening exchange above. B maintains dynamic quotas and rechecks them at the final signing gate. In Local HD, A enforces both policy and quotas locally.

<a id="agent-binding-protocol"></a>

### Agent binding handoff and installation

**Binding handoff v1.** The Owner submits a draft to A through a separate management action that commits to the target public key, environment, wallet, manifest digest and deadline. A persists the original manifest. The Agent signs a one-time claim challenge through A’s local endpoint. The signature covers the claim purpose, A’s instance, environment, application ID, Key ID, random challenge and expiry. A verifies it with the public key from the verified Owner draft, consumes the challenge and returns the corresponding canonical bytes. When the Agent submits its proof of possession, A recomputes the manifest digest and checks the target and validity period. The application ID identifies the handoff record. The proof still uses the ManifestHash and message ID of `agent.binding.v1`. [Routes, encoding, independent vectors and retries](../protocol/testdata/agent-challenge-v1/README.md) · [Proof fields](../protocol/testdata/policy-manifest-v1/README.md#%E7%9F%AD%E6%97%B6-agent-%E6%8C%81%E6%9C%89%E8%AF%81%E6%98%8E) · [Bind K1 to W1](../cli/owner/README.md#bind-k1-to-w1)

**Wallet discovery v1.** A’s local Agent socket exposes `POST /v1/agent/discovery:challenge` and `POST /v1/agent/discovery:list`. Binding claims, wallet discovery and wallet-scoped AgentRequests each check the intended use of the signature separately. A verified result contains 0 or 1 wallet. Pending MPC policy synchronization returns a retryable status. [Signing domains, fields, errors and public results](../protocol/testdata/agent-challenge-v1/README.md)

While policy synchronization awaits verification, an error may include `blocked_reason`. If A has already verified the policy for the same wallet and Agent public key during this process lifetime, it also includes `last_verified_policy_version` and `last_verified_at_ms`. If the lease probe on B fails, current status is `UNKNOWN`. A may include the time of the last successful observation from B during this process lifetime. If pending policy synchronization also blocks wallet discovery, the error may include `last_verified_policy_lease_at_ms` for the same Agent. Historical observations are diagnostic only. Payments still require current authorization and lease checks.

**Installation.** The Owner signs the final Manifest. The Local HD `policy.write.v1` installation command commits to both ManifestHash and PossessionHash. For MPC, `policy.install` on B covers the signed Manifest, K1’s proof and A’s `policy.reserve` receipt for this operation. Replace an expired proof only after confirming installation has not committed. Obtain a new signature for the changed installation command. If B verified and committed within the validity period, A can verify a late proof using the original verification time in B’s signed record. A must still check the current Owner, wallet binding and policy version. [Local HD installation body](../protocol/testdata/policy-manifest-v1/README.md#%E6%BF%80%E6%B4%BB-body) · [MPC command encoding](../walletd/internal/adapters/canonicalcbor/peering.go) · [Delayed synchronization checks](../walletd/internal/application/pairing/policy_sync.go)

<a id="mpc-sign-result-peer"></a>

### Signature result redelivery and quota reconciliation

A can query B about the original request’s quota on this channel. When the reservation has settled or been released, B returns a Device-signed receipt bound to the query. If an older authorization lacks the original plan, B returns `PLAN_REQUIRED` and A resends the public plan matching the original PlanHash. B’s live quota snapshot counts principal once across authorized speedup-only replacements and uses the highest gas budget among active variants in the group. Transaction queries show the quota status A has verified and the winning transaction hash.

The Agent submits a new plan for the same Nonce through the existing speedup or restricted cancellation endpoint. A cancellation requiring individual approval references a limited Grant signed by the Owner. Autonomous cancellation uses a separate action `transaction.cancel-own.v1` and replacement kind `CANCEL_OWN` through A’s Agent `:cancel` endpoint. The Grant ID is empty and the digest is all zeros. The current Owner Manifest must explicitly authorize this Scope. A and, for MPC, B check the Agent, Key ID, credential version and binding version of the original request and enforce the wallet’s current fee and quota policy. Both kinds of cancellation produce only a zero-value self-transfer from the original address with the same Nonce and empty data. Both use synchronous confirmation and finality queries.

For signature result redelivery use `WS /peer/v1/tasks/{requestId}/result` with subprotocol `agent-wallet.sign.v1`. A checks its local checkpoint first and connects to B if the result is missing. This connection permits only queries, retrieval and acknowledgment for the original signing session. Normal signing stays on the original task WebSocket. A can deliver results it already holds independently. [Recovering from a lost reply](architecture.md#when-a-reply-is-missing)

Once B has computed and verified the complete signature, it stores the original encrypted result under a separate 15-second local write deadline. If A disconnects at this point it can retrieve the result by the original request. Signing rounds remain subject to the original connection and authorization deadlines. If no final signature was produced or B’s local write also failed, both nodes retain their existing exposure records.

**Recipient.** When a signing session supports redelivery, B checks A’s X25519 recipient public key at session opening against the fingerprint and version in the trusted Owner authorization. B binds the original A identity, recipient version and fingerprint to the updated authorization receipt. B seals the original signature under an HPKE context dedicated to signing results. It binds the environment, wallet, KeyRef, request, signing session, PlanHash, original Config, authorization receipt digest and recipient. The Device Key signs control messages. Reconnection cannot change the recipient. Verify historical receipts with their original version and digest. If a request lacks a trusted recipient binding or deliverable ciphertext, reconcile it using only existing results and gate evidence. [Recipient key and fingerprint registration](../walletd/internal/application/keyruntime/owner_recipient.go)

**Authentication.** Over paired mTLS, A and B verify the current device and wallet binding and check the identities and versions bound to the original task. Each reconnection request uses a fresh Device signature, message ID and validity window. B’s signed response binds that request’s digest. All three actions verify the original `walletId / requestId / sessionId / planHash / activeConfigId / authorizationReceiptHash`. Fetching ciphertext also requires the original Agent to have current delivery permission. When the Agent retrieves RawTx from A, A authenticates it against the original request and current Agent binding.

| Control action | B’s response and storage behavior |
|---|---|
| `sign.result.status` | Returns original gate and delivery evidence. B distinguishes a task still in progress, available ciphertext (`READY`), acknowledged delivery (`RECEIVED`) and no result currently available. A historical request with only the expected hash returns `HASH_ONLY`. When the result is available, Expected TxHash identifies the signed transaction and the ciphertext digest identifies the stored envelope. A missing result alone does not establish that no signature was produced. |
| `sign.result.fetch` | Returns the same committed ciphertext to the original A if it remains authorized. B’s Device signature covers the original lock receipt digest, Expected TxHash and ciphertext digest. A verifies each against the original request. A revoked device, mismatched binding or conflicting digest prevents delivery. |
| `sign.result.ack` | After verifying the signature and the durable local WDK checkpoint, A sends a Device-signed acknowledgment covering the original request, Expected TxHash and ciphertext digest. B persists the acknowledgment idempotently. Duplicate ACKs return the original receipt. The original ciphertext and both nodes’ acknowledgment evidence remain available for repeat checks. |

A’s background worker rechecks the original request or resends its ACK. A Device-authenticated `sign.result.status` supports a read-only `EvidenceOnly` query for B’s signed lock receipt and signed audit events. This variant returns only ledger evidence. It exposes neither the transaction signature nor result ciphertext. None of these operations triggers `sign.reserve`, MPC Open or CMP rounds. Result acknowledgment follows signature generation. A verifies B’s signed receipt and original audit records, then emits a local `EXPOSURE_MIRRORED` event for readers. B’s ledger remains authoritative for quotas.

### Previously issued raw32 creation tasks

Older authorizations use `wallet.task.protected.v1`. The Owner retains the original task ID, pairing and wallet declarations, participants and validity period. The signed body uses `agent-wallet/owner-wallet-task/protected/v1`. Canonical CBOR fields 1–9 have the same structure as task v1. Field 10 contains 128 bytes, in order, for A’s RecoveryID and InputMAC followed by B’s RecoveryID and InputMAC. The two RecoveryIDs must differ. The Owner independently generates a random 32-byte Recovery Key for each node. In these formulas `00` denotes a single zero byte.

```text
RecoveryID = SHA256(UTF8("agent-wallet/mpc-recovery-id/v1") || 00 || recoveryKey)
InputMAC   = HMAC-SHA256(recoveryKey, UTF8("agent-wallet/mpc-wallet-password/v1") || 00 || walletPassword)
```

All secret inputs to the current Owner management API use HPKE ciphertext. The Owner can redeliver the historical signature and commitments above with the original task over Unix or HTTPS. The recipient checks the decrypted credentials against the original fingerprint and InputMAC. New creation tasks use `wallet.task.sealed.v1`. See the [Owner task interoperability vectors](../protocol/testdata/owner-task-v1/README.md) for the encryption context and ciphertext examples for both nodes. If an older binding task is confirmed, execution has not started and no wallet material exists, the Owner can separately sign a single protected KEYGEN. Existing candidates, backups and pending COMMITs still belong to the original CREATE1.

<a id="mpc-agent-remaining-quota"></a>

### Remaining Agent quota

`GET /v1/quota` uses the Agent query headers and QueryBody with action `transaction.quota`. The Owner policy must grant the matching scope. The Agent contacts only A. For Local HD, A checks the current Owner policy, Agent binding and quota ledger in one transaction and calculates the remaining quota for each chain. For MPC, A queries B in real time and verifies B’s device signature. B computes the remaining quota from its authoritative ledger. If B is unreachable, A does not return a historical value. This abbreviated response shows asset amounts as decimal strings in the smallest unit of each asset.

```json
{"wallet_id":"W1","quota":{"as_of":"2026-11-11T03:00:00Z","policy_version":1,"ledger_version":1,"chains":[{"chain_id":"1","native_remaining":"30000000000000000","gas_remaining":"42000000000000","tokens_remaining":{},"transactions_remaining":3,"outstanding_slots_remaining":2,"outstanding_slots_limit":3,"rate_remaining":3}]}}
```

Each chain entry also includes a `fee_policy` with `max_gas_limit`, `max_fee_per_gas_wei`, `max_priority_fee_per_gas_wei`, `budget_per_transaction`, `budget_per_window`, `window` and `fee_contract`. The entry’s `gas_remaining` gives the gas budget still available for that window in wei, as calculated by the ledger at the time of the query.

A quota query reserves nothing. At confirmation, the authoritative node (A for Local HD, B for MPC) checks quota again and reserves it atomically. [Signing authorization and quota reservation](../walletd/internal/application/pairing/signing_reserve.go)

### Local Owner backup management

The POST paths below start with `/v1/admin/wallets/{walletId}:`. Use a management v1 canonical CBOR body and a SignedOwnerCommand proof. Sign for each node’s own instance and wallet. Optional signed field 20 carries a 32-byte ConfigID for MPC only. To retry an approved operation, resend the original request with the original idempotency key. For a new check, use a new operation and a valid Owner command.

| Path suffix | Signed action | Inputs and results |
|---|---|---|
| backup / restore | wallet.backup / wallet.restore | Local HD export also registers the ciphertext. For restore, specify packageHash, expectedVersion and inputID. Supply recovery_key and a new candidate password. The result is CANDIDATE_STAGED. |
| mpc-backup / mpc-restore | mpc.backup / mpc.restore | Sign packageHash, ConfigID, expectedVersion and inputID. Submit recovery_key only to the corresponding node. The creation receipt and trusted Config identify the source. Restore requires a valid unlock lease on the target wallet. |
| verify-stored-backup / mpc-verify-backup | wallet.verify-stored / mpc.verify-stored | Sign the relevant package, version and inputID and supply the node’s recovery_key. For Local HD, the caller may attach the original v1 package. The node verifies it against the signed digest and its actual root identity before registration. The response gives the result of this check. |
| backup-health / mpc-backup-health | wallet.backup-health / mpc.backup-health | Sign the package, version and MPC ConfigID. This query needs no secrets. checked_at and verification_operation refer to the most recent verification. A failure to read the current file degrades its health status. |
| restore-status / mpc-restore-status | wallet.restore-status / mpc.restore-status | Sign the package, version and MPC ConfigID. Use the creation field to reference the original restore operation. The current Owner can check after a restart whether the node persisted the candidate. |

For a new MPC wallet, CREATE1 automatically backs up local files on both nodes. Before signing its first CREATE_READY, each node must read the package back from RecoveryStore, restore the full Config with its own recovery credential and commit the file index and device verification evidence. The Owner can query :mpc-backup-health directly. Use :mpc-backup for explicit registration of an existing backup or for older wallets. A later Owner verification takes precedence over creation-time evidence.

By default, local RecoveryStore uses a sibling of the SQLite instance directory. Append `.recovery-packages` to the original path. Each package takes its digest as its filename. Deploy and safeguard the two stores separately. The Owner arranges transfers across devices and offline storage. Use the Refresh protocol below to verify committed generations and historical sources.

Under the same Admin prefix, the Owner can call :list-backups (wallet.backup-list) with limit (1–100) and optional afterId (the package digest from the previous page). Each page lists package digests, KeyRef, role, creation time and MPC ConfigID for the wallet on that node.

### Backup node API scope

If the registration reply is lost, the Owner may resend the original request. If the original signature has expired, the Owner signs the same registration content again. S checks the current Owner signature and validity period before reading and verifying the original authorization and historical evidence. It acknowledges success only if the device, scope, version and revocation status still match the current record. History stays intact. S rejects older versions and conflicting content at the same version.

Owner operations on S register, rotate or revoke device public keys and wallet permissions. The calling device signs each access request, binding the target service, environment, wallet, KeyRef, source role, generation, operation ID and package digest. S checks expiry, replay protection and idempotency. After persisting the object, S issues a receipt for it. Cross-device downloads also require a time-limited retrieval authorization from the current Owner and proof that the new device holds its key. The authorization permits reading only the specified ciphertext. Each READY from A or B binds the required destinations, corresponding storage evidence and the node’s own verified readback receipt. See [Backup node protocol and compatibility](#backup-node-protocol-and-compatibility) for routes and signed bodies.

### Owner-initiated MPC Refresh and recovery from an earlier generation

Both nodes accept `POST /v1/admin/wallets/{walletId}:refresh` on their Owner management interfaces, including Owner HTTPS where configured. Send the same Peer Command body and Owner proof to both nodes, with a separate sealed_input for each. Encode these fields in Base64. Operation ID F1 consists of 32 random bytes encoded as lowercase hexadecimal. Action and BodyType are `mpc.wallet.refresh` and `mpc.wallet.refresh.v1`. The command identifies instance A, environment, pairing ID, wallet and binding version. Its 96-byte payload contains the current generation, the source generation for the cryptographic protocol and the wallet binding hash, in that order. For a normal refresh the first two values match. Recovery from an earlier generation must explicitly identify a confirmed archived generation. The wallet binding hash commits to K1 and both devices.

Compute the draft hash with possession empty. Seal each node’s recovery credential using RefreshInputInfo(draft, role, pin), leaving the plaintext password field empty. The final possession value is SHA256(A ciphertext) || SHA256(B ciphertext). The Owner signs the final command for A’s wallet resource. Use F1 as MessageID, RequestID and idempotency key, with an independent sequence of 1 and a zero previous digest. Both nodes verify the same active Owner and current binding. The command’s validity window must fall within the binding’s validity period and cannot exceed ten minutes. Existing active wallet leases provide online encryption. After a process restart, unlock each node as needed and resubmit the original authorization and original input ciphertext.

A’s task worker reads F1 from local SQLite and initiates the paired mTLS connection. A normal connection carries Open/ACK, the Taurus rounds and the device-signed control exchange of READY_A, READY_B, COMMIT, B’s receipt, A’s acknowledgment and B’s completion acknowledgment. Control frames bind the same descriptor, configuration, package and local candidate ciphertext digests. B switches generations and archives the old one in its receipt transaction. A does the same in its acknowledgment transaction. A recovery connection replays the original signed messages for F1. A pending refresh blocks normal signing and derivation. A persisted candidate allows verification to resume. A cryptographic session with an unknown outcome and no candidate remains blocked. After completion, unlock the new generation. Resubmitting the original request returns the receiving node’s status.

The Owner can also query the original F1 using `mpc.refresh.inspect` on the node’s peer-control interface. The target node’s current Owner signs a wallet-scoped command binding the pairing, wallet and binding version. The payload is the 64-byte hexadecimal text of F1. The response contains that node’s actual Active state and persisted signed records. The query needs no recovery credential.

<a id="owner-remote-recovery"></a>

### Replacing a lost Local device via local Admin

This section describes the local Admin protocol. The Owner CLI uses restricted Owner HTTPS to freeze the wallet, establish a separate pairing, replace the device, cancel transactions during recovery and reactivate the wallet. See [Replacing MPC node A](recovery.md#replacing-mpc-node-a) for the sequence.

The Owner initializes a distinct device identity and recipient public key on the new Local node. Submit the canonical Freeze body and SignedRecoveryCommand proof to B at `POST /v1/admin/recovery/local:start` using standard Base64. The signature covers the recovery ID, environment, B, W1/K1, current Config, original wallet binding digest, pairing and version, and the full commitment to the new Local device. B verifies the Owner command chain, locks W1 and revokes the old wallet binding while preserving the ledger. Resolve any uncertainty about a previous refresh commit and identify the current generation first.

The Owner pairs the new Local node with B using the instance pairing flow, then delivers the same Peer Command and Owner proof to `POST /v1/admin/recovery/local:replace` on each node’s local Admin interface. Action and BodyType are mpc.recovery.replace and mpc.recovery.replace.v1. The command format, HPKE info and two ciphertext digests follow Refresh. The payload is the canonical EncodeTransfer body. The signature covers the original Freeze, full source A identity, Package A digest, new wallet binding and B’s backup protection reference. The new binding increments the old version by one, points its previous hash to the old wallet binding and references the new instance pairing. Both nodes retain their original CMP PartyID. Each sealed_input contains that node’s wallet password and recovery key. The new A’s password protects a newly generated WDK. Only the request to the new A carries the package field with the original Package A ciphertext. B obtains Config from its own online generation or an authorized historical generation. Each node re-encrypts its recovery candidate under the new scope. The same recovery session runs Refresh, file verification on both nodes and READY/COMMIT. To resubmit credentials, repeat the original request. Replacement returns DEVICE_REPLACED_RECOVERY_LOCKED. The Owner then reviews outstanding risks, handles cancellations and reactivates the wallet. [Cancellation and completion after replacement](#recovery-cancellation-after-device-replacement)

After freezing, the current Owner can read the recovery inventory from B via `mpc.recovery.risks` on peer-control. The signature covers the wallet resource, old pairing ID, original binding version and recoveryId in the payload. The result includes ledger_version and groups from one SQLite snapshot on B. Each group identifies a chain, canonical sender address and nonce. Its versions list the requests, plans, original sessions, locked amounts, gas budgets and any known TxHash or final winner. B conservatively includes both RESERVED and EXPOSURE_LOCKED. The amounts identify individual versions. Adding them would overstate the total reserved for a series of speedups. B’s reconciliation jobs use trusted RPC to advance settlement. If the outcome is unavailable, only the nonce has changed or evidence is missing, B retains exposure for transactions that may already have been signed.

### Backup node protocol and compatibility

1. S can export its public identity with `owner-pin`. On A and B, the protected configuration field `backup_endpoints` contains an array of Endpoint values. Each includes an HTTPS root URL, the lowercase hexadecimal SHA-256 digest of the DER-encoded TLS leaf certificate, S’s public DeviceIdentity, GrantVersion and LocalAlso. The service certificate must also pass hostname, validity period and serverAuth checks. Each destination ID comes from Endpoint.ID() in the recovery model. A change to the URL, certificate, service identity, version or local copy requirement yields a new ID. An empty destination field in the source node’s authorization retains local file storage.
2. Optional CBOR integer key 12 in the canonical CREATE1 task carries the destination IDs for A and B in that order. Omitting it preserves the original v1 bytes and vectors. The signed Refresh payload can append two 32-byte destination digests for A and B to the original 96 bytes. Both digests must appear together. A zero digest means local storage. Replacement with remote fields uses transfer/v2. Destinations specifies where to store new packages, and SourceProfile specifies the server configuration for fetching the old package. Local transfer/v1 still verifies with its original encoding. Local HD binds the destination of a wallet.backup operation with optional management CBOR key 21.
3. On S, /v1/backup/register accepts Register and /v1/backup/access accepts Request. JSON fields match the types in `internal/domain/recovery/remote.go`. Signatures use the fixed v1 domain-separated digests and canonical CBOR Owner/Peer signature envelopes. Generate a fresh random challenge for each read. Retrying an upload of the same object with the same session, wallet, role, generation and package digest returns the original signed receipt stored by S. S rejects different ciphertext at the same object location. S verifies the current Owner, device registration or time-limited fetch authorization as applicable.
4. The Owner can save the public manifest from a signed :list-backups request separately from the old A. It includes the full source identity, package ID, configured locations, S’s storage receipt, local readback proof, any activation record and the most recent explicit verification. Save the corresponding Endpoint as well and verify the receipt with the pinned service public key. For `:backup-health` and `:mpc-backup-health`, locations gives READABLE or a specific failure for local storage and each service profile. Overall health still requires proof of full decryption.
5. A :replace request to the new A can substitute permit for package. The permit binds the recovery ID, old A’s namespace, original generation, task and package ID, new A’s device identity, validity period and read action. The new A signs fetch with its private key, verifies S’s receipt and downloads the package. It then follows local package recovery and re-encrypts with the target AAD. The new A receives its recovery key through the original sealed_input. B continues to receive only its own inputs. The Owner can sign a fresh permit if the old one expires. Changing the package, device or signed profile requires corresponding new authorization.

S reports that it is unavailable after expiry or sealing. The operator can restart and unseal it using a protected password file descriptor. S independently stores immutable packages, storage receipts, registration version history and read audits. S and the A/B wallet ledgers use separate migration catalogs. Changing the startup role cannot convert one store into the other.

If the current generation requires a remote location, the Owner must sign the next generation’s destinations when initiating Refresh. Returning to local-only storage requires the explicit 160-byte layout with both destinations set to zero. The old 96-byte authorization cannot implicitly remove a required remote location. A replacement authorization that selects remote retrieval must also declare the new package destinations.

Owner HTTPS accepts signed pagination queries at `POST /v1/admin/wallets/{walletId}:list-backups` in the same format as local Admin. MPC entries include the public source identity. The package ID is the SHA-256 digest of the ciphertext bytes.

`POST /v1/admin/wallets/{walletId}:recovery-progress` takes a Management body, action `wallet.recovery-progress` and a wallet-scoped Owner signature using the same name with the `.v1` suffix. Put the query ID in Operation. The read uses sequence 1 and an all-zero previous digest. When querying B before a freeze, leave Creation and VerificationID empty. For an existing recovery, supply the recovery ID in Creation and optionally the original readiness or completion operation ID in VerificationID. In one transaction the node verifies the current Owner, wallet and device role and returns local evidence without consuming a command sequence number. B’s `freeze_proof_hash` identifies the signed body of the original freeze command. For a completed operation, B retrieves the signed record for the policy version in the completion receipt. It checks that the records agree on the pairing, original operation ID and source digest.

Use `POST /v1/admin/agent-bindings:installation` to check the original OwnerCommand for a pairing draft, approval, read, certificate issuance or connection. The current Owner signs the query. The node verifies the old command signature and target instance, then reports whether it committed or has yet to observe the command, whether the original command expired and the current sequence. For an accepted connection, verify the distributed outcome through the original pairing.

### Endpoint changes and migration checkpoints for the same instance

The Owner calls `POST /v1/admin/wallets/{walletId}:endpoint-check` over restricted HTTPS. The management body uses `wallet.endpoint-check` and commits to the original X25519 recipient key ID in the package digest field. Use a fresh request ID for the signed read. The service verifies the current Owner, recipient key and authoritative local state. It returns `facts` and `device_proof`. The device envelope’s request ID commits to the challenge, its idempotency key commits to the management body digest and its body hash commits to the facts bytes. Before publishing the new endpoint, the Owner must verify the originally registered device, role, version, Owner command head and W1’s ledger, audit and active generation.

### Recovery cancellation after device replacement

Recovery cancellations use the fee contract and native currency unit of the original transaction’s chain. On networks with additional fees, B queries a trusted RPC endpoint for the self-transfer plan. The batch commits to the quote and budget, reserving the execution fee ceiling, L1 data fee and operator fee. B checks pricing again at first confirmation. Additional fees above the approved quote or an insufficient budget require a new quote. The final receipt settles fees using the chain’s fee evidence. Fee adjustments for recovery cancellations reference the Owner’s batch budget.

The new A’s Admin interface accepts Owner-signed `mpc.recovery.cancel.payload`. The original recovery ID and each request ID identify the Type-2 transaction stored under WDK encryption and the expected TxHash. After broadcasting, the Owner client signs `mpc.recovery.cancel.report` to record submission, failure or timeout and the corresponding hash. B’s `mpc.recovery.cancel.reconcile` queries trusted RPC using the wallet, chain, sender address and nonce for that transaction. It returns `RECOVERY_PENDING` or `FINALIZED`. The latter includes the actual winner’s request ID and finality evidence. A broadcast report leaves quota unchanged.

To complete replacement, the Owner uses the same new Agent policy Manifest, proof of possession and new A’s result encryption public key ID across three submissions. First send `mpc.recovery.complete.ready` to A. Next send `mpc.recovery.complete` to B with A’s receipt. Finally deliver B’s completion receipt to A with A’s completion command. Each submission binds its target instance and command sequence. A and B verify the committed generation, their own actual backups and the peer’s signed evidence. In one transaction B rechecks the old quota ledger, registers the new binding and policy and activates W1. After receiving B’s receipt, A activates its local binding and synchronizes with B’s policy history up to the specified new version before accepting the new Agent. After a disconnect, resending an identical command within its validity window retrieves the stored receipt.

The recovery manifest and proof of possession use the source A, W1 and KeyRef in the replacement record. The new A’s claim challenge and ordinary Agent requests after recovery use the new A instance. At first acceptance B checks that the manifest and proof of possession are currently valid. If B has already completed the operation, a progress query for the original operation returns the device-signed completion receipt and `policy_evidence`. If the proof expires while the manifest is valid, the new Agent produces a fresh proof for the original manifest. If the manifest has also expired, the final command to the new A carries the original proof and B’s `Peer` and `PolicyEvidence`. A checks B’s original verification time against the same operation, version, binding and signed bytes. Ordinary transactions still require a currently valid policy. [Recovery completion implementation](../walletd/internal/application/pairing/recovery_complete.go) · [Owner recovery binding](../cli/owner/src/wallets/recovery-binding.ts)

The cancellation batch also binds the new A’s X25519 recipient public key for results and its version. B can store the result encrypted exclusively for that recipient. If A initially fails to persist it, A fetches the ciphertext using the original request ID and signing session, verifies the signature, plan and TxHash, and stores the raw transaction under its own WDK before acknowledging receipt. If only the final Gate record exists and no result can be retrieved, treat the transaction as potentially signed. A quote can request paginated Groups by nonce, up to 16 groups per batch. The total budget includes gas already spent in the same recovery and gas for transactions that could still execute.

### Delivered signed events

The Owner uses a wallet-scoped OwnerCommand with action `mpc.audit.delivery.read` on restricted Admin peer-control. The body binds the current instance, wallet and requested Outbox Ref (original chain, event ID and destination). A `DELIVERED` response includes the original signed event, audit public key and source sequence. CLI local projections use the destination `local-events` or `policy-events`. The peer originals reside in `peer-audit`. Agent Wait/Events retain their existing filters and cursors.

If the Owner lacks the event references for W1, it signs `mpc.audit.delivery.list` with its current management identity to page through delivered references by wallet. The Owner tracks progress separately for each node and verifies the originals by reference. Task event queries use two cursors. [Node pagination](../walletd/internal/application/pairing/audit_delivery_list.go) · [Owner notifications](../cli/owner/src/wallets/notifications.ts)

`audit.exchange` and `audit.ack` are device-signed Peer control messages bound to the current wallet version. A initiates the mTLS connection. Before responding, B commits the incoming A events and a lease on its own outbound events. A verifies B’s signed response and persists it before acknowledging B’s lease. If delivery or acknowledgment is interrupted, retry with the same Event ID. Inbox records confer no quota or signing authority.

### Operational probes and wallet signing prerequisites

The Agent socket exposes GET /live, which returns only a boolean. The Admin socket also exposes /ready, /version, /metrics, /operations/storage-health and /operations/key-protector-health. On Policy, /operations/peer-health checks the configured MPC listener. An unavailable readiness probe returns 503. Metrics are aggregate counts served as text/plain and omit wallet lists and associated addresses.

For a specific wallet, use POST /v1/admin/wallets/{wallet}:readiness with a wallet-scoped OwnerCommand body and proof for wallet.readiness. Success returns a wallet state such as READY, WALLET_LOCKED, PEER_UNAVAILABLE or PEER_NOT_READY. For MPC, READY means A and B have a usable chain and Profile in common under the policy. B’s instance-level /ready still checks all configured RPC endpoints. During a rolling upgrade B can be upgraded first. If an older B sends a READY receipt without chain information, a newer A reports PEER_NOT_READY for the wallet. Readiness is a point-in-time observation and grants no signing authority. If confirmation encounters RESOURCE_LIMITED, it returns HTTP 429 and Retry-After. Retry the original request later with its original credentials. The original operation’s outcome still governs how to handle the on-chain nonce, balance and locked exposure.


<a id="owner-cancel-grant"></a>

### Owner API for ordinary cancellation grants

A’s Owner HTTPS supports wallet-scoped `transaction.owner.read.v1` and `transaction.nonce-repair.grant.v1`. Read the original plan and the Grant via `GET /v1/admin/transactions/{requestId}`. Reading the plan with the existing transaction query body uses the instance command sequence. A response with `source_can_cancel: true` means the source binding remains valid and has permission to prepare and confirm cancellation for that transaction. A’s original command evidence query also verifies the original signatures and positions in the command chain for wallet-scoped `transaction.owner.read.v1` and `transaction.nonce-repair.grant.v1`. To query the original Grant independently, append CBOR fields 13 (Grant ID text) and 14 (32-byte digest) to the body. The fresh read proof uses sequence 1 and an all-zero previous digest. Both read paths verify the current Owner. The independent Grant query consumes neither a command sequence number nor a Grant use. [Grant encoding and signature vectors](../protocol/testdata/replacement-v1/README.md) · [Issuing a Grant and checking status](../cli/owner/README.md#authorize-cancellation-of-a-pending-transaction)

<a id="owner-wallet-password-change"></a>

### Changing a wallet password on each node

The local Admin socket and restricted Owner HTTPS share POST `/v1/admin/wallets/{walletId}:change-protector`. Submit the strict remote management v1 JSON object (body, proof, sealed_input) with a canonical management body. The action is `wallet.change-protector`, BodyType is `wallet.change-protector.sealed.v1` and key 10 holds the target node’s current WDK wrapping version. The two HPKE plaintext slots hold the old and new passwords respectively, each 1–1024 bytes. The envelope binds the role, node recipient fingerprint, wallet, operation and expected version. Key 9 commits to the entire envelope. A supports both wallet types. MPC also supports B. The command uses that node’s Owner sequence and previous hash and remains valid for at most five minutes.

Read the wrapping version with POST `/v1/admin/wallets/{walletId}:protector-status` and management action `wallet.protector-status`. Put a fresh query ID in key 7, leave key 9 empty, set key 10 to zero and omit or zero the other optional fields according to the management body rules. The Owner signs with `wallet.protector-status.v1`, sequence 1 and an all-zero previous hash. A successful response contains environment, instance_id, role, wallet_id, query_id and current_version. Encode the version as a decimal string without leading zeros.

Submission receipts and independent POST `/v1/admin/operations:read` queries follow remote management v1. The completed result includes wallet_id, applied_version, current_version and cleanup. The applied_version is the original expected version plus one. The current_version is the wrapping version at the time of verification. Both are decimal strings. The cleanup field reports PENDING or COMPLETE for the cleanup work associated with this password change. Keep the original operation after a single UNOBSERVED result. If the authorization expires, first check the node’s clock and command chain. If the original completion receipt arrives late, use that password only if applied_version still equals current_version. [Public vectors](../protocol/testdata/owner-remote-management-v1/vectors.json)

### Read-only command progress during Owner handover

POST `/v1/admin/owner:command-progress` accepts body and proof. The management body specifies owner.command-progress, instance scope and the query ID. The current Owner signs a read proof using owner.command-progress.v1, sequence 1 and an all-zero previous hash, valid for at most five minutes. In one transaction the node verifies the current credential and persisted command chain and returns environment, role, instance_id, query_id, owner_version, head_sequence and head_hash. Versions and sequences are decimal strings. The `observed_at_ms` field gives the node’s verification time in Unix milliseconds so the Owner can check whether the original authorization has expired. The query consumes no sequence number.

A read-only query for an individual ordinary payment can return A’s `confirmed_at_ms`, `signed_payload_at_ms`, `confirmation_to_payload_ms` and `local_mpc_signing_ms`. Signing time runs from RUNNING to COMPLETED on the same node in the same session. Fields without timing evidence are omitted. An explicit 0 means both observations fell within the same millisecond. After final settlement, `receipt_block` and `finality_anchor` identify the receipt block and finality anchor verified by the wallet. With the original Agent data directory, `wallet-cli tx status --business-key KEY` also provides a read-only lookup for a payment whose preparation receipt was saved. The transaction view takes `from` from the nonce account bound to the original request. After reading a receipt, the Agent CLI’s `tx status` queries quota once under the current authorization and records available slots, the limit and the verification time for the original chain in `quota_observation`. If it cannot verify quota at that time, it marks the entry `UNVERIFIED`. The receipt and transaction status remain available.
