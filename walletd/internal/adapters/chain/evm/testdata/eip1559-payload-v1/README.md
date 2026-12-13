# EIP-1559 SignedPayload hash vectors v1

First checked on 2026-10-28 with Go 1.26.10 and Geth v1.17.7. The 16 TxHash results reference existing [assembly vectors](../eip1559-assembly-v1/README.md) without copying or modifying the original Plans, signatures or transaction encodings. The first case also includes the TxHash of another valid signature for the same public key and digest. All keys are public test data. Never use them for funds.

reference_verify.py independently verifies the signatures and RLP from the assembly corpus, then uses the existing pure Python Keccak reference to hash all signed bytes, including the 0x02 prefix and the signature. It runs offline without Go, Geth or third-party Python libraries. The manifest pins the SHA-256 digest of vectors.json in this directory. The verifier leaves the expected results unchanged.

Every case checks that the result differs from SHA-256, standard SHA3-256 and Keccak without the type prefix. Go also checks the exact raw signed bytes and hex representation and distinguishes the TxHash from the PlanHash and signing digest. The two signatures over the same digest with the same public key must have distinct transaction hashes. The original hash must fail verification against the alternative signature bytes.

The rules follow the [EIP-2718](https://eips.ethereum.org/EIPS/eip-2718) typed envelope and the pinned Geth core/types.Transaction.Hash implementation for the complete transaction. See [Ethereum JSON-RPC](https://ethereum.org/developers/docs/apis/json-rpc/#eth_sendrawtransaction) for broadcast and returned hash semantics. These checks make no RPC calls and broadcast nothing. An expected TxHash provides no evidence of acceptance, execution or finality.

```sh
python3 -B reference_verify.py
```

See [signed payload creation and verification](../../signed_payload.go) and [raw transaction byte and hash tests](../../signed_payload_test.go).
