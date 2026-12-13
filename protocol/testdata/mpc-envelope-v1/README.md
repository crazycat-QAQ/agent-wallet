# MPC Envelope v1

The [MPC envelope vector tests](../../../walletd/internal/adapters/canonicalcbor/mpc_envelope_test.go) use this public reference format and the strict canonical CBOR profile. Reject unknown, duplicate or missing fields, non-minimal integers, out-of-order map keys, tags, trailing data and oversized inputs. Every field is required. Encode unused strings as `""` and unused hashes as 32 zero bytes. Never omit them or substitute null.

| Header key | Meaning |
| --- | --- |
| 1 / 2 | `agent-wallet/mpc-envelope-header/v1` / format version 1 |
| 3 / 4 | Scope map / Sender map |
| 5 / 6 / 7 / 8 | Round / MessageType / MessageID / Broadcast boolean |
| 9 / 10 | PayloadHash bytes32 / PayloadBytes |
| 11 / 12 | IssuedAt / ExpiresAt in Unix milliseconds, with an exclusive expiry |

Scope map keys 1–10 are ProtocolVersion, ProtocolID, Environment, WalletID, KeyRef, MPCSessionID, WalletBindingHash (bytes32), WalletBindingVersion, exactly two participants in ascending PartyID order, and OperationContext.

Sender map keys 1–6 are InstanceID, DeviceID, PartyID, Role, KeyID (bytes32) and CredentialVersion. Resolve the signing public key only from a current trusted identity lookup. Never trust a key supplied in a request.

OperationContext map keys 1–11 are Kind, RequestID, PlanHash, ActiveConfigID, AuthorizationKind, RequestProofHash, AuthorizationReceiptHash, WalletCreationID, RefreshSessionID, OldActiveConfigID and OwnerCommandHash.

- SIGN uses keys 2–7 and zeroes 8–11. AuthorizationKind must be exactly `agent`, `owner_recovery`, `nonce_repair_agent` or `nonce_repair_owner`. Each value produces a distinct signature binding.
- KEYGEN uses keys 8 and 11 and zeroes the remaining operation fields. There is no active configuration.
- REFRESH uses keys 9, 10 and 11 and zeroes the remaining operation fields. There is no ordinary transaction Plan.

Compute `PayloadHash = SHA256("agent-wallet/mpc-payload/v1" || 0x00 || payload)` and `HeaderHash = SHA256("agent-wallet/mpc-envelope-header/v1" || 0x00 || CanonicalHeader)`. The device uses pure Ed25519 to sign the 32-byte HeaderHash. The complete wire map is `{1: "agent-wallet/mpc-envelope/v1", 2: 1, 3: canonicalHeaderBytes, 4: payloadBytes, 5: signatureBytes64}`. Typed decoding checks PayloadHash. The device signature still requires verification.

The limits are 8192 bytes for the header, 1 MiB for the payload and 1 MiB + 8192 + 256 bytes for the wire envelope. Message lifetime is at most 60 seconds. Round ranges from 0 to 65535. Even an empty payload uses a domain-separated hash. SessionID encodes a nonzero 32-byte value in lowercase hexadecimal. The coordinator and repository must ensure random generation and prevent reuse. Valid ProtocolID syntax does not establish that the algorithm is registered.

The six samples in `vectors.json` cover all four SIGN variants, KEYGEN, REFRESH, both senders and the Broadcast boolean. Seeds come exclusively from the public test material in RFC 8032 section 7.1. Run `python3 -B reference_verify.py` to check the independent Python CBOR and SHA256 results and OpenSSL Ed25519 signatures without regenerating the expected values. Go also checks the bytes, hashes, signatures and responses to field tampering.

The Owner, Agent, Peer and Pairing v1 bytes remain unchanged. These examples grant no session or operation permissions.
