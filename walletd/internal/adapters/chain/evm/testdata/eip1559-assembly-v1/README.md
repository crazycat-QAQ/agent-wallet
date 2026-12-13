# EIP-1559 transaction assembly vectors v1

The 16 independent, read-only reference results were first checked with Go 1.26.10 and Geth v1.17.7. The SHA-256 digest of vectors.json is in manifest.json. Verification runs offline and leaves the expected results unchanged. All referenced keys are public test keys. Never use them for funds.

Each case references an existing [signature vector](../eip1559-signature-v1/README.md) and its [unsigned input](../eip1559-unsigned-v1/README.md). The verifier uses the Python standard library and existing independent implementations of point arithmetic, RFC6979, public key recovery, Keccak and RLP. It verifies the signature again and independently encodes the complete Type-2 transaction. Generation used no Go or Geth and left the original signature, Plan and unsigned transaction fixtures intact.

Cases cover native transfers, ERC20 transfers and trusted calls, empty, short and maximum-length Data, explicit zero, full-width uint256 Chain ID and Value, nonce and gas boundaries, leading zeros in R and S, S=1 and S=floor(n/2). The internal signature stores R and S as 32-byte big-endian values. RLP must encode them as canonical integers, dropping leading zeros.

The first case also supplies a valid alternative low-S signature and encoding for the same public key and digest, using a different public test nonce. Independent verification confirms both signatures. Assembly must succeed for each one. Pairing the original signature snapshot with the alternative signature bytes must fail. This tests that Verify checks the exact R, S and yParity in addition to the transaction fields and sender.

[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) defines the twelve-field Type-2 encoding and signing preimage. [EIP-2718](https://eips.ethereum.org/EIPS/eip-2718) defines the type prefix. The v1 wallet accepts only Type=2, an empty AccessList and a non-nil To, even where the SDK supports more types.

```sh
python3 -B reference_verify.py
```

[Assembly and decoding tests](../../signature_assembler_test.go) check encoding consistency only. Network execution, permissions and final signing conditions require separate checks. For the expected TxHash and the SignedPayload returned to callers, see the [signed payload vectors](../eip1559-payload-v1/README.md).
