# Shared canonical v1 vectors

Go and TypeScript use the same public test inputs and expected results in this directory. The six original JSON files retain their SHA-256 fingerprints. The adapters and application layer read them here instead of keeping copies. Go tests read the source tree and cross-check the results with an independent Go codec and Python/OpenSSL. The walletd binary excludes the public test seeds. See the [Agent identity tests](../../../cli/agent/tests/identity.test.mjs) and [Owner bootstrap tests](../../../cli/owner/tests/bootstrap.test.mjs) for client examples.

## Datasets and relationships

| File | Contents and purpose |
| --- | --- |
| [canonical_messages_v1.json](./canonical_messages_v1.json) | 14 Agent, Owner, Recovery and Peer inputs with Message CBOR, Signed CBOR and SigningHash, plus 6 domain sentinels |
| [ed25519_v1.json](./ed25519_v1.json) | 3 public RFC 8032 cases with seed, public key, KeyID and original signature, plus 14 real message signatures from Python/OpenSSL |
| [instance_init_v1.json](./instance_init_v1.json) | 4 initialization body encodings and hashes covering local and policy roles in test and production environments |
| [credential_rotation_v1.json](./credential_rotation_v1.json) | 5 body encodings and hashes for Owner, Agent, Device, Statement and Resolve. Statement includes signatures from both the old and new Device keys. |
| [authenticated_proofs_v1.json](./authenticated_proofs_v1.json) | 14 complete ProofHash values matched to ed25519.messages by name and kind |
| [replay_bindings_v1.json](./replay_bindings_v1.json) | 6 replay CallerID and stable RequestHash pairs |
| [body_inputs_v1.json](./body_inputs_v1.json) | 9 explicit body inputs linked to the initialization and rotation answers by expectedFile and expectedIndex. SDKs can load these without copying constants from Go tests. |
| [rejection_vectors_v1.json](./rejection_vectors_v1.json) | 104 invalid cases grouped by the required rejection stage of decode, verify or key |
| [manifest_v1.json](./manifest_v1.json) | SHA-256 digests of the eight data files, flags for historical files, message families, and hash and signature modes. The manifest omits its own checksum. |

The Signature in canonical_messages consists of public synthetic bytes `00..3f` used only to test envelope encoding. The ed25519 file contains the real signatures for inputs with the same names. It replaces Header.KeyID with the actual KeyID of the corresponding RFC public key, so both CBOR and SigningHash differ. Agent uses RFC TEST 1, Owner and Recovery use TEST 2, and Device uses TEST 3. Always calculate ProofHash from the real ed25519 envelope. The synthetic envelope with the same name is unsuitable.

The sample BodyHash values are public synthetic commitments. These vectors establish neither the validity of a real business body nor current authorization or freshness. Message timestamps are fixed. When testing encoding and mathematical signature verification, skip live expiry checks. Audit and Policy have domain sentinels only. The sentinel `{1:0}` is invalid as an application message and defines no Audit or Manifest schema.

## Binary and integer rules

```text
SigningHash = SHA-256(ASCII(domain) || CanonicalCBOR(Message))
BodyHash    = SHA-256(ASCII(typedBodyDomain) || CanonicalCBOR(Body))
ProofHash   = SHA-256(ASCII("agent-wallet/authenticated-proof/v1") || NUL
                     || ASCII(messageDomain) || NUL || CanonicalCBOR(SignedEnvelope))
KeyID       = SHA-256(ASCII("agent-wallet/ed25519-key-id/v1") || NUL || publicKeyBytes)
```

Message and Body hash prefixes omit NUL. ProofHash and KeyID include the explicit NUL bytes shown above. Hash raw bytes directly. Hashing hexadecimal text produces a different result. Sign the 32-byte SigningHash with ordinary Ed25519. Ed25519ph and Ed25519ctx are unsupported. Exclude the signature from its own SigningHash and include it in the full ProofHash.

CBOR uses fixed integer map keys, RFC 8949 length-first ordering, shortest integer and length encodings, and explicit empty fields. Reject floats, tags, duplicate or unknown fields, invalid UTF-8, noncanonical ordering and trailing objects. Encoding, decoding and re-encoding a valid input must preserve every byte. Enforce message counter bounds independently of the uint64 limit. Credential versions accept only a subset of uint64 values.

The protocol integers in canonical_messages and the generation, CAS version, binding version and expectedIndex in body_inputs are decimal strings. Load them directly as uint64 or BigInt. Avoid JavaScript Number. Cases include `9007199254740993` and the maximum allowed counter. Historical files retain small JSON integers for formatVersion/version, keyIndex and replay_bindings.credential (only 1 or 2). Preserve these encodings. Metadata numbers do not specify the HTTP or CBOR wire format. Decode lowercase hexadecimal strings back to bytes before use.

For example, TypeScript can load a sequence number and the original bytes as follows.

```ts
const sequence = BigInt(vector.input.replay.sequence);
const wire = Buffer.from(vector.signedCborHex, "hex");
// Encode sequence as a CBOR unsigned integer and treat wire as raw bytes.
// Compare all bytes, SigningHash, the real Signature and ProofHash.
```

## Body input contract

Each input contains name, kind, expectedFile, expectedIndex and input. The expectedIndex selects an entry in the answer file’s vectors array. For initialization the file itself is the array. For rotation, kind must match the answer’s name. Each answer has exactly one incoming reference.

- **init** includes instanceId, operationId, nodeRole, environment and ownerPublicKeyHex. The initial Owner generation is always 1.
- **owner** includes instanceId, operationId, expectedCredentialVersion, expectedRecordVersion and publicKeyHex.
- **agent** adds walletId, agentId, expectedBindingVersion and scopes to the owner fields. Sort scopes lexicographically. Increment both credential generation and binding version by 1.
- **device** includes instanceId, operationId, deviceId, expectedCredentialVersion and expectedRecordVersion.
- **statement** adds previousPublicKeyHex, publicKeyHex and ownerCommandHashHex to the device fields.
- **resolution** includes instanceId, operationId, targetWalletId, targetOperationId, principalKind and bodyHashHex.

Only the listed fields are allowed for each kind. These fixtures specify existing body encoding and hash functions. The production interfaces accept neither arbitrary objects nor arbitrary domains.

## Rejection stages

| Stage | Cases | Required behavior |
| --- | --- | --- |
| decode | 84 | The appropriate one of the four public decoders rejects the input and returns a zero-value message. Even a canonical=true case that uses the allowed CBOR subset can violate the message schema. |
| verify | 16 | CBOR and message structure decode successfully. Verification must reject tampered signatures or BodyHash values, noncanonical S values and wrong public keys. |
| key | 4 | Strict public key validation rejects short keys, the all-zero encoding, the identity element and noncanonical point encodings. |

The canonical=false cases cover duplicate or out-of-order map keys, nonminimal integer keys, indefinite lengths, tags, floats, invalid UTF-8, trailing data and truncation. Decode failures with canonical=true include unknown, missing or null fields, short or all-zero signatures, zero or out-of-range counters, incorrect counter types, wrong domains and wrong algorithms. Implementations may use different error text. Reject each input at the specified stage and never pass partially verified messages to business logic.

## Read-only checks and maintenance

```sh
# From the repository root, use the pinned Go toolchain, Python 3 and OpenSSL with Ed25519.
make vectors-check

# Run the Python/OpenSSL checks alone. An absolute script path works from any directory.
python3 -B protocol/testdata/v1/reference/verify.py
```

`make check` runs all Go checks. CI also runs vectors-check. The test-only reference_cbor_test.go uses the Go standard library to implement the uint, text, bytes, bool, null, array and unsigned-integer-keyed map subset independently. It builds maps from JSON, encodes them to match the fixed bytes and parses those bytes to check every field. It cross-checks production codec round trips, recomputes SigningHash and ProofHash for real envelopes and verifies signatures with the standard library. The codec under test never generates the expected values.

The six original reference scripts in reference/ retain their original calculations using independent Python CBOR, hashlib and OpenSSL. All seeds come from public RFC fixtures. Never use them for real identities. OpenSSL is an offline test dependency only. Temporary PKCS#8 files contain only these public test seeds and disappear with their temporary directory.

Normal verification writes no data. Reserve --write for explicitly reviewed maintenance. Never regenerate fixtures to hide an incompatible change. The shared_reference.py script checks the original fingerprints of the six historical files. Even with --write, it generates only the additional inputs, rejection cases and manifest. Changes to existing v1 fields, domains or algorithms require a new version directory. Go tests rely on the repository layout. When copying a standalone test binary, include the source tree and vector directory.
