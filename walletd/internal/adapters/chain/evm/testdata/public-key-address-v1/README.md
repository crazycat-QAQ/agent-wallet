# secp256k1 Public Key → EVM Address v1

These fixed public test vectors were recorded on 2026-10-27 and contain no real wallet material. Production conversion uses the pinned Geth v1.17.7. Tests verify the address rules independently. The reference math in this directory stays outside the walletd binary.

## Input and output rules

- Accept only SEC1 compressed public keys of 33 bytes (prefix 02/03) or uncompressed keys of 65 bytes (prefix 04). Both encodings of the same point must yield the same address.
- Reject 32-byte x-only keys, raw 64-byte XY, hybrid 06/07, DER/PEM, hexadecimal text, private keys and other lengths. Never pad, truncate or guess an encoding.
- Verify that the input represents a secp256k1 point. Re-encode in the original format and compare. Reject noncanonical encodings, coordinates outside the field, x coordinates with no valid square root for y, the point at infinity and uncompressed points off the curve.
- Use `X[32] || Y[32]` from the canonical uncompressed point, excluding the 04 prefix. Take the last 20 bytes of the legacy Keccak-256 hash. Production uses the pinned Geth public key parser, serializer and PubkeyToAddress implementation for all curve and Keccak operations.
- The result is the project’s Address type. Its text representation is 0x followed by 40 lowercase hexadecimal digits. Conversion takes no RPC, derivation path, Chain ID, Wallet, lease or authorization parameters. For EVM-compatible address rules, the network name has no effect on the address of a given public point. Subsequent records must bind the complete chain identity separately.

A mathematically valid point alone cannot establish that a trusted backend or wallet produced it. Compressed bytes carry no indication of the originating algorithm. Callers must verify the curve and encoding against trusted capability information. This codec interprets input only as secp256k1 and cannot detect every possible alternative origin.

## Eight cases and their sources

| Case | Source and purpose |
| --- | --- |
| geth-v1.17.7 | Public scalar and address from the [pinned Geth crypto tests](https://github.com/ethereum/go-ethereum/blob/v1.17.7/crypto/crypto_test.go). The independent reference calculates the public key. |
| ethereum-tests-cow / horse | Two public scalar and address pairs from [Ethereum BasicTests/keyaddrtest.json](https://github.com/ethereum/tests/blob/develop/BasicTests/keyaddrtest.json), retrieved on 2026-10-27. The reference script and local fixtures pin the values, so tests never fetch the branch at runtime. |
| generator / negated-generator | Synthetic inputs G and -G check that conversion preserves Y parity and distinguishes a point from its negation. |
| Three BIP-32 seed and path cases | The 64-byte seed from the pinned BIP-32 vector 2 with paths `m/0`, `m/0/2147483647'/1` and `m/44'/60'/0'/0/0`. The final example does not prescribe the production default path. |

Only public test data is referenced. No upstream implementation is copied. All BIP-32 inputs come from the existing [HD corpus](../../../../../../tests/hdvectors/README.md), whose snapshots and checksums remain unchanged. The JSON records independently calculated compressed and uncompressed points, addresses, and the public root and ChainCode for the three HD cases. Go integration tests use the real LocalHD RootDeriver and BIP32Deriver to reconstruct and compare the results, then pass DerivedPublicKey to this codec. These tests use a test Guard. Real leases, database operations and signing authorization have separate checks.

`reference_verify.py` is a read-only Python standard library reference. It reuses the independent secp256k1 and BIP-32 test math, then calculates addresses using a standard Keccak-f[1600] reference implementation. Cross-checks cover the known Keccak digests of empty input and abc, the three upstream addresses and the difference from SHA3. See the [Keccak Team specification summary](https://keccak.team/keccak_specs_summary.html). The reference is slow, has variable timing and is intended only for public fixtures. Never use it with real keys or in production services.

```sh
python3 -B internal/adapters/chain/evm/testdata/public-key-address-v1/reference_verify.py
```

The default check reads and verifies all fixed results. Reserve `--write` for the initial creation of a reviewed fixture. Never rewrite results automatically to make tests pass. Go fuzz tests also use an independent finite-field point check to compare acceptance, rejection and the resulting address for arbitrary input, so Geth is never the sole source of expected results. See [address conversion and public vector tests](../../public_key_address_test.go).
