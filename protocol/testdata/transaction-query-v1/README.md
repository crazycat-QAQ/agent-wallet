# Transaction query v1

Canonical map keys 1..12: domain `agent-wallet/transaction-query-body/v1`, uint
version 1, action, environment, instance, wallet, optional request ID, query
operation ID, unsigned audit cursor, list after-ID, unsigned limit and wait
seconds. Every field present with explicit empty/zero values. Digest is
SHA256(UTF8(domain) || NUL || canonical bytes), in the unchanged action-specific
Agent Request header. Maximum body 4096 bytes; unknown/alias/trailer forms fail.

transaction.read permits a single request or a list page (1..100), transaction.wait
binds one original request/cursor and 1..20 seconds, events.read binds a wallet
cursor/page. Unused fields must be zero/empty. Public GETs carry canonical CBOR
Base64 in X-Wallet-Body/X-Wallet-Proof, no URL query or GET body. Every snapshot
revalidates current Agent/generation/Binding; no secret, raw transaction,
signer invocation, lease renewal, nonce allocation or implicit RPC is involved.

Cursor denotes the scanned durable wallet audit position, including skipped
private/other-generation events. Public version belongs to each fact kind, not
necessarily the current Job version. Caller cannot change page/wait scope without
new proof. Independent reference_verify.py uses only Python stdlib.
