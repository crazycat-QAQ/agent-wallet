# Secret AAD v1 reference vectors

`secret_aad_v1.json` contains fixed hexadecimal bytes and SHA-256 digests generated independently with Python’s `struct` and `hashlib` modules. Go tests embed this file. It contains public test identifiers and no live keys or ciphertext.

This deterministic internal format encodes AEAD associated data and key-wrapping contexts. Signed requests use a separate canonical CBOR format. The builder has no general-purpose serializer or parser.

## Byte rules

- Start each record with the complete ASCII prefix from the table followed by a single `0x00` byte.
- Encode each string as `uint32 big-endian byte length || raw ASCII bytes`. Apply the domain token length and character checks first. Never change case, trim or normalize Unicode.
- Encode `DataKeyVersion` as an 8-byte unsigned big-endian integer and `EnvelopeVersion` as a 4-byte unsigned big-endian integer. The domain enforces the permitted ranges.
- Encode every field in the order shown. Outside MPC, encode `ActiveConfigID` as a zero-length string. Omitting it or encoding null is invalid.
- Hash the complete prefix and encoded fields with SHA-256. A hash alone provides no authentication. AEAD must authenticate the full AAD bytes even if the database contains an AADHash.

| Prefix without the trailing 0x00 | Fields in order |
| --- | --- |
| `walletd/secret-aad/instance/v1` | Environment, InstanceID, NodeRole, SecretType, LogicalKey, fixed Purpose, DataKeyVersion, EnvelopeVersion |
| `walletd/secret-aad/wallet/v1` | Environment, InstanceID, WalletID, KeyRef, NodeRole, SecretType, LogicalKey, ActiveConfigID, fixed Purpose, DataKeyVersion, EnvelopeVersion |
| `walletd/key-wrap/instance/v1` | Environment, InstanceID, NodeRole, DataKeyVersion, ProtectorID |
| `walletd/key-wrap/wallet/v1` | Environment, InstanceID, WalletID, NodeRole, DataKeyVersion, ProtectorID |

The prefixes separate instance and wallet scopes and distinguish secrets from key wrapping. Purpose comes from a fixed mapping of allowed SecretType values. Arbitrary labels are invalid. Secret AAD excludes passwords, salts, KDF parameters, ProtectorID and database CAS versions, so rewrapping a key leaves the secret ciphertext intact. The wrapping context includes ProtectorID separately.

## Vector inputs

All cases use `Environment=test`, `InstanceID=instance-1`, `NodeRole=local` and `DataKeyVersion=1` unless indicated otherwise. Secret records have EnvelopeVersion 1 and LogicalKey `primary`. The wallet is `wallet-1`, its KeyRef is `key-1` and the wrapping ProtectorID is `password`.

- `instance-secret` uses SecretType=device-audit and Purpose=instance/device-audit/v1.
- `wallet-seed` uses SecretType=seed, Purpose=wallet/seed/v1 and an empty ActiveConfigID.
- `wallet-mpc` uses SecretType=mpc-config, Purpose=wallet/mpc-config/v1 and ActiveConfigID=config-1.
- `instance-wrap` and `wallet-wrap` exercise the wrapping contexts for their respective scopes.
- `wallet-max-version` repeats wallet-seed with DataKeyVersion=2^63-1 to check the 64-bit boundary.

The vectors define compatibility. Never regenerate them just to make a test pass. Changes in field order, types or semantics require a new encoding version and new vectors. Unknown ciphertext versions are rejected. The builder never decodes untrusted raw bytes. A zero-value encoding object cannot produce usable Bytes or Hash output.
