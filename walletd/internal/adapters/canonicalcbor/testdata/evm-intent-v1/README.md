# EVM Transaction Intent v1 / transaction.prepare.v1

These fixtures describe the Agent’s v1 Prepare body for three immutable intent types. The body excludes the Nonce, KeyRef, derivation path, root, public key, raw transaction, signing digest and authorization flags. The identity envelope, original Plan v1 bytes and hash format remain unchanged.

```text
BodyHash = SHA-256(ASCII("agent-wallet/evm-transaction-intent/v1") || 0x00 || CanonicalCBOR(Intent))
```

Set the AgentRequest BodyType to `transaction.prepare.v1` and Header.BodyHash to the value above. The envelope signature covers the environment, full resource, Agent, KeyID, credential generation, client RequestID and IdempotencyKey, Session, Sequence, MessageID and timestamps. The body binds the instance, wallet, address and full chain profile. The resource must match the signed target exactly. The client request ID and the server-generated transaction Job RequestID have distinct roles.

Every integer key listed for these v1 maps is mandatory. The decoder rejects unknown, missing and duplicate keys, noncanonical encodings, invalid integers or nulls, unknown operations and unsupported versions. The schema allows no free-form fields or alternative encodings.

| Top-level key | Value |
| --- | --- |
| 1 | text `agent-wallet/evm-transaction-intent/v1` |
| 2 | unsigned integer 1 |
| 3 | text `EVM_NATIVE_TRANSFER` / `EVM_ERC20_TRANSFER` / `EVM_TRUSTED_CONTRACT_CALL` |
| 4 | scope map |
| 5 | fee ceilings map |
| 6 | 20-byte To, Recipient or Contract |
| 7 | 32-byte big-endian Amount or outer NativeValue |
| 8 | 20-byte Token Contract for ERC-20, null otherwise |
| 9 | Calldata byte string for a trusted call, null otherwise |

The scope map uses 1 Namespace, 2 canonical decimal Chain ID, 3 Profile ID, 4 RulesVersion, 5 InstanceID, 6 WalletID and 7 AddressID. All are text except RulesVersion, which is an unsigned integer. The EVM profile fixes the namespace to `eip155`, the profile ID to `evm/eip1559/v1` and RulesVersion to 1.

The fee ceilings map uses 1 MaxGasLimit (positive uint64), 2 MaxFeePerGas (32-byte big-endian uint256) and 3 MaxPriorityFeePerGas (32-byte big-endian uint256). Keep amounts and fees in integer form. Zero is valid only where the model explicitly allows it. The intent carries no Nonce.

- For a native transfer, key 6 is To and key 7 is the amount to transfer.
- For ERC-20, key 6 is the recipient and key 7 is the amount in the token’s smallest units.
- For a trusted call, key 6 is the contract and key 7 is the outer native value. An explicit empty byte string at key 9 represents receive/fallback. Never omit it or substitute null. The Trusted operation type still requires an Owner allowlist check.

Calldata is limited to 65,536 bytes and the encoded body to 71,680 bytes. A field change must change BodyHash and requires the Agent to sign the Prepare request again. The server determines the final Nonce, fees and complete PlanHash during Prepare. The Agent signs the final Plan through a [confirmation request](../../evm_confirmation.go).

The independent `reference_verify.py` uses the Python standard library for CBOR and SHA-256. By default it verifies `vectors.json` without writing. The four cases cover all three operations, explicitly empty Data, gas above 2^53 and a token amount above 2^255. Go tests use the same answers and also cover maximum Calldata, field commitments, missing, duplicate and unknown keys, and fuzzing. See the [request body and fee version tests](../../evm_intent_test.go).

These v1 vectors cover persisted requests and retain their original fee-bound semantics. New requests use version 2 in field 2. Field 5 is mandatory and contains either CBOR null for automatic pricing or the complete three-field map for exact pricing. Both the selection and the values are committed by the intent hash. The [intent codec](../../evm_intent.go) also defines keys 10 and 11 for explicit fee terms and asset units when present.
