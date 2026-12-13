# EVM TransactionPlan v1 encoding and reference vectors

These fixtures document the TransactionPlan v1 fields and byte layout as of 2026-10-26. Compare the [plan model](../../../../domain/evm/plan.go) and the [encoding and hash tests](../../evm_plan_test.go) to verify the commitment to the complete plan. Computing PlanHash neither signs nor authorizes a transaction.

## Encoding and hash

- The domain is ASCII `walletd/evm-transaction-plan/v1`.
- `PlanHash = SHA-256(ASCII(Domain) || 0x00 || canonicalPlanCBOR)` returns 32 raw bytes. The domain must also appear in CBOR field 1. Keep the zero separator even though identity message preimages omit it. The EVM signing digest and the on-chain TxHash are separate values.
- CBOR uses length-first canonical ordering, the shortest integer and length encodings, and definite-length containers. All numbered keys are unsigned integers. Every field listed for these fixtures is required. Reject unknown, duplicate or out-of-order fields, nonminimal encodings, tags, bignums, floating point, trailing items and implicit type conversions. Never silently normalize decoded input.
- Addresses are bstr20. Uint256 is a fixed-width big-endian bstr32, including leading zeros. Nonce, gas and versions are unsigned CBOR integers. Chain ID is canonical decimal text. Floating point and CBOR bignum tags are forbidden.
- Data is a bstr. Empty Data must use the empty byte string `0x40`. AccessList in v1 must be the empty array `0x80`. Neither field may be null. Only transaction Type=2 is supported. Contract creation, legacy, blob, 7702 and other transaction types are excluded.
- The encoded plan may occupy up to **96 KiB**, including up to **64 KiB** of Data. This local limit leaves space for bounded IDs and paths with maximum-size Data. Identity messages retain their own 64 KiB limit, rules and vectors. HTTP request bodies also have endpoint-specific limits.

## Root map (8 fields in the fixtures)

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | Domain | Fixed text above |
| 2 | PlanVersion | uint, fixed at 1 |
| 3 | ParserVersion | uint, fixed at 1 |
| 4 | Binding | Map below |
| 5 | OperationKind | One of the three defined EVM operation strings |
| 6 | AccountingMode | transfer or outer_transaction_only, fixed by operation |
| 7 | Transaction | Map below |
| 8 | Details | Accounting fields for the selected operation, as shown below |

The [current wire format](../../evm_plan_wire.go) also defines keys 9, 10 and 11 for explicit fee terms, asset units and the fee quote when present. The original vectors keep their eight-field encoding.

ParserVersion identifies the semantic parsing rules committed to by the plan. The adapters check [native transfers](../../../chain/evm/native_transfer.go), [ERC-20 transfers](../../../chain/evm/erc20_transfer.go) and [trusted contract calls](../../../chain/evm/trusted_contract_call.go) separately. Unknown versions fail parsing.

## Binding map (12 fields)

| Key | Field | Type |
| --- | --- | --- |
| 1 | Namespace | Text, fixed at eip155 |
| 2 | ChainID | Canonical decimal text for a positive uint256 |
| 3 | ProfileID | Text, fixed at evm/eip1559/v1 |
| 4 | RulesVersion | uint, fixed at 1 |
| 5 | InstanceID | Bounded project identifier text |
| 6 | WalletID | Bounded project identifier text |
| 7 | AddressID | Bounded project identifier text |
| 8 | KeyRef | Bounded project identifier text |
| 9 | BackendID | Bounded protocol identifier text |
| 10 | DerivationScheme | Text, fixed at bip32/secp256k1/v1 |
| 11 | DerivationPath | Canonical absolute BIP-32 path below the root |
| 12 | RootIdentityHash | Nonzero bstr32 binding the full public root identity resolved by the server |

Local HD computes RootIdentityHash with LocalHDRootIdentity.Hash over the curve, public key and chain code. A short fingerprint is insufficient. Structural checks alone cannot establish whether a record exists, belongs to the caller or links From to the claimed root and path. Address and signing workflows must independently resolve and compare the current record and the actual derived public key.

## Transaction map (10 fields)

| Key | Field | Type and constraints |
| --- | --- | --- |
| 1 | Type | uint, fixed at 2 |
| 2 | From | bstr20 |
| 3 | To | bstr20, with no empty destination or contract creation |
| 4 | Nonce | uint, 0 through 2^64-2. An explicit zero is required for nonce zero. |
| 5 | Value | bstr32, outer native amount |
| 6 | Data | Bounded bstr, may be explicitly empty |
| 7 | GasLimit | Positive uint64 |
| 8 | MaxFeePerGas | bstr32 |
| 9 | MaxPriorityFeePerGas | bstr32, at most MaxFeePerGas |
| 10 | AccessList | Fixed empty array |

This map records the final selected parameters. The intent’s fee ceilings apply earlier. Check GasLimit × MaxFeePerGas and Value plus the maximum gas cost for uint256 overflow. Keep token amounts separate from native gas fees. The Nonce upper bound follows [EIP-2681](https://eips.ethereum.org/EIPS/eip-2681) and transaction fields follow [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559). The codec neither allocates a Nonce nor checks RPC, balances, intrinsic gas or live base fees.

## Details map (4 required fields)

| Key | Native Transfer | ERC20 Transfer | Trusted Contract Call |
| --- | --- | --- | --- |
| 1 AssetKind | text native | text erc20 | text not_applicable |
| 2 TokenContract | null | bstr20 equal to Transaction.To | null |
| 3 Recipient | bstr20 equal to Transaction.To | bstr20 | null |
| 4 Amount | bstr32 equal to Transaction.Value | bstr32 | null |

Native transfers require empty Data. ERC-20 transfers require Value 0 and exactly 68 bytes of Data. Both use AccountingMode transfer. Trusted calls retain the full Data and Value and use AccountingMode outer_transaction_only. Never fill unused token, recipient or amount fields with zeros. Reject inconsistent fields or operation variants instead of inferring a type from defaults.

**Check ABI and operation semantics independently.** A length of 68 bytes alone cannot establish that the ERC-20 selector and arguments match Details. The hash covers the full Data and every declaration. The chain adapter must still compare them. Policy checks and signing authorization are separate steps.

## Fixed vectors and independent verification

`vectors.json` contains six public synthetic cases with complete CBOR hex and SHA-256 digests. They cover native and ERC-20 transfers, trusted calls, empty and short trusted-call Data, and uint256 and Nonce boundaries. The fixtures contain no live keys or wallet data. They test the plan commitment and do not exercise transaction signing or on-chain execution.

`reference_verify.py` builds and checks plans independently from the field tables above using the Python standard library and the shared CBOR reference primitives. It calls neither Go, fxamacker nor production DTOs. Go also checks the full byte sequence with the independent reference Reader and Writer. Verification is read-only by default. Run the same command as the Makefile’s vectors-check target from walletd.

```sh
python3 -B internal/adapters/canonicalcbor/testdata/evm-plan-v1/reference_verify.py
```

Reserve `--write` for establishing reviewed answers for the first time. Never update them automatically to make a test pass. A change in field meaning or accepted values requires a new version. Keep the v1 answers intact.
