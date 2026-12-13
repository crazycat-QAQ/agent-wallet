# Independent EIP-1559 unsigned bytes and signing digests v1

This directory contains public synthetic inputs and 14 read-only results recorded on 2026-10-27. Unsigned transaction data cannot serve as a SignedPayload for broadcast. The specification comes from [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559#specification) and [EIP-2718](https://eips.ethereum.org/EIPS/eip-2718#transactions). SDK behavior was also checked against core/types/tx_dynamic_fee.go and transaction_signing.go in the pinned Geth v1.17.7.

Six cases use planVector to reference the existing Plan v1 corpus without copying its inputs, CBOR or hashes. Eight additional cases cover explicit zero, large Chain ID and nonce values, fee product boundaries, the 55/56-byte RLP boundary for Data, single-byte 01/80 and the maximum 64 KiB of Data. Deterministic repeating patterns represent large inputs.

signingDigestHex is the legacy Keccak-256 hash of the EIP-1559 Type=2 prefix followed by the RLP encoding of nine unsigned fields. The SDK’s unsignedHex serialization uses Type=2 followed by twelve fields with V, R and S all zero. Hashing unsignedHex directly does not give the signing digest. Neither value represents the expected TxHash. The EVM digest omits application details such as From, Wallet, KeyRef, Path and operation type, so the full PlanHash must still bind them.

reference_verify.py uses only the Python standard library for the test RLP layout and reuses the Keccak implementation from the public address reference without copying it. It calls no Geth, Go or production code and never rewrites the results. Production uses the explicit London Signer and SDK codecs from Geth core/types. CI runs `make vectors-check` in read-only mode. These results cover no private key signing, on-chain execution or authorization.

See [unsigned transaction encoding](../../unsigned_transaction.go) and [signing preimage and digest tests](../../unsigned_transaction_test.go).
