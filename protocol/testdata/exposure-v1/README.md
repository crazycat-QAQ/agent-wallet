# Exposure and finalized settlement v1

The exposure receipt uses its own canonical CBOR format with 11 required numbered keys. It binds the original `RESERVED` snapshot, hash of the complete signed authorization, signing attempt, wallet mode, an explicit null or a strictly defined MPC checkpoint, quota sequence, job version, actual issuing device and LockedAt. The Local HD cases here require a null checkpoint and cannot supply a synthetic MPC session. The size limit is 8192 bytes. The decoder re-encodes and compares all fields and zeroes its output on failure.

The exposure digest is `SHA256(domain + NUL + body)` with domain `agent-wallet/exposure-receipt/v1`. The Ed25519 envelope is `{1: body bstr, 2: signature bstr64}`. Its full hash uses `agent-wallet/signed-exposure-receipt/v1`. This signature records locked exposure and cannot sign a transaction.

Settlement uses the separate domain `agent-wallet/finalized-settlement/v1` with 11 fixed top-level keys. The record includes full Request, Plan and Exposure references, an explicit EVM variant (TxHash, receipt block, finality anchor, success, actual gas, outer value and token proof status), the sequence and the time of first acceptance of trusted finality. The signed audit event and device journal bind its hash in the same transaction. An external claim of finality is insufficient.

Four reference cases cover native transfers, ERC20 transfers, trusted calls, reverts and integer boundaries. They reference existing independent authorization results and use independent Python CBOR encoding, decoding and hashing with OpenSSL and the public RFC 8032 test seed. Verification is read-only by default and leaves the identity, Policy, Plan, Confirm and Audit protocols unchanged.
