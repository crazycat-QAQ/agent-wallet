# Signed payload read v1

Canonical CBOR map keys 1..8 are respectively domain
`agent-wallet/signed-payload-read-body/v1`, unsigned version 1, environment,
instance, wallet, original server request ID, query operation ID and PlanHash
bstr(32). Every field is mandatory. Digest is SHA256(UTF8(domain) || 0x00 ||
canonical bytes), bound by the unchanged transaction.signed-payload.v1 Agent
Request. Input bound 4096 bytes; exact canonical re-encoding rejects missing,
unknown, tagged/nonminimal forms and trailers.

This is a read proof, never signing authority. URL request ID and body must
match; the current active Agent/generation/binding must own the original Job.
GET uses public X-Wallet-Body/X-Wallet-Proof Base64 headers, no request body/query.
A successful response explicitly releases raw_signed_transaction as Type-2 hex
and transaction_hash, with no-store. Replay stores only request/hash metadata.
No read invokes a Gate, signature, nonce allocator, RPC or quota release.

Independent Python stdlib CBOR/SHA256 answers are checked read-only by
reference_verify.py and compared byte-for-byte in Go tests.

Internal encrypted artifact v1 is byte 0x01, compressed public key[33], compact
R/S/yParity signature[65], then original raw Type-2 bytes. It uses the existing
SecretRawTransaction purpose/AAD and is never an unauthenticated upload format.
AAD logical key is raw-hex(SHA256(UTF8("agent-wallet/raw-artifact/v1") || NUL
|| UTF8(requestID) || NUL || UTF8(attemptID) || NUL || UTF8(hex(PlanHash)))).
Wallet/instance/environment,
KeyRef and DataKeyVersion are separately bound by the existing wallet AAD.
Job.Result.Hash is SHA256(raw bytes), while the returned EVM TxHash is Keccak of
that same canonical transaction; they are different commitments.

A separate signed SIGNED_PAYLOAD_STORED audit fact anchors the public Keccak
TxHash in the same commit as ciphertext/Job/raw-SHA audit. This permits later
chain reconciliation without decrypting payload or requiring a wallet lease.
The authorized reader compares that anchor with the fully reverified raw bytes.
