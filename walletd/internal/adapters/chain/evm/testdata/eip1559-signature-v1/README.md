# Public EIP-1559 signature vectors v1

All keys and signatures here are public test data. Never use them for funds. Initial verification used Go 1.26.10 and Geth v1.17.7. The read-only reference script runs offline without Go, Geth or third-party Python libraries. The SHA-256 digest of vectors.json is in manifest.json. Verification never rewrites the expected results.

The first 14 cases reference [unsigned vectors](../eip1559-unsigned-v1/README.md). They independently calculate the RLP and Keccak digest and sign it with public scalars 1–14 using the existing [Python secp256k1 and RFC6979 reference](../../../../localhd/testdata/secp256k1/README.md). The EVM signing preimage omits From. Go tests substitute the address of the corresponding public key for the original Plan.From and recompute the full application PlanHash. The original Plan and unsigned transaction fixtures stay unchanged.

The other two cases use explicitly recorded public test nonces. They select public test scalars using the ECDSA equation to produce valid boundary signatures with leading zeros in R and S and with S=1 or S=floor(n/2). These nonces serve only the test calculations and say nothing about production nonce generation. Each case records the public point, address, signing digest, R, S, yParity and fixed 65-byte signature. Cases cover yParity 0 and 1, all three operation types, empty, short and maximum-length Data, and the original boundaries including maximum Chain ID and nonce.

reference_verify.py uses existing independent implementations of point arithmetic, RFC6979, public key recovery, Keccak and RLP to verify all 16 signatures and senders. Go checks the same fixed results through the production adapter and also compares Geth’s deterministic signature output for the first 14 cases. The two cases with chosen test nonces check only verification and recovery. RFC6979 need not reproduce their signatures.

[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) defines the Type-2 R, S, yParity and signing preimage. [EIP-2](https://eips.ethereum.org/EIPS/eip-2) requires low-S transaction signatures. The fixed layout is `R[32] || S[32] || recoveryID[1]`. The adapter rejects legacy 27/28 and EIP-155 chain-encoded V, never guesses their meaning and never silently rewrites high-S signatures.

```sh
python3 -B reference_verify.py
```

[Signature adapter tests](../../signature_test.go) check offline consistency. Network behavior, fork rules, gas, policy, quota, payment confirmation and final signing conditions require separate verification.
