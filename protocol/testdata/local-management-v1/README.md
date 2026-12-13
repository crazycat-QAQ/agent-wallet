# Local management body v1

Separate public canonical CBOR body; existing Owner/Agent message/proof formats
remain unchanged. Hash is SHA-256(UTF8(domain) || 0x00 || canonical_body), with
domain `agent-wallet/local-management-body/v1`. Fixed root map keys:

| Key | Value |
| --- | --- |
| 1 | domain text |
| 2 | unsigned version 1 |
| 3–9 | action, environment, instance, wallet, operation, creation, input_id text |
| 10–11 | unsigned expected wallet version and duration seconds |
| 12–14 | root curve text, compressed public point bstr(33), chain code bstr(32) |
| 15–16 | initial policy hash and encrypted package hash, each bstr(32) |
| 17 | verification operation ID text |
| 18–19 | optional Owner list cursor text and limit uint (1..100) |

Keys 1–17 are always present, with explicit empty text/zero integers/fixed zero
byte strings for fields unused by the trusted action. Keys 18/19 are omitted
when zero; only wallet.admin.list permits them and its limit is required. Exact
canonical re-encoding rejects aliases, extra fields, missing fixed keys, tags,
indefinite/nonminimal encodings, null, trailers and malformed root/hash lengths.
The body bound is 8192 bytes. No default scopes or actions are accepted.

input_id is an opaque Owner interaction reference (32..128 token characters),
not secret bytes or a bare password/mnemonic/recovery-key hash. Secret inputs
are bounded Admin-only transient values. Import additionally signs the expected
complete PUBLIC root; activation binds original CreationID, checkpoint, package
hash, initial Manifest hash and current WalletVersion. Listing binds its cursor.

BodyType follows the closed action permission catalogue (for example
wallet.import.v1). Owner proofs retain their original instance command chain;
Agent wallet.read uses the original session proof and only its bound Wallet.
A successful management ACK records acceptance, not completion of subsequent
cryptographic/material stages. Exact checkpoints and public current state must
be queried/retried under the original operation/creation IDs.

Runtime Policy writes and Agent enrollment/revocation route views continue to
use the pre-existing policy activation body, full Owner-signed Manifest and
policy.write.v1 Proof; they do not use this management body or rewrite signatures.

`reference_verify.py` uses only Python stdlib and its own small CBOR encoder.
Run without arguments to verify `create.json` and `list.json` read-only. The Go
independent-vector tests compare exact CBOR and digest bytes. No secrets, private
keys or real wallet material occur in these vectors.

OperationIDs retain the existing instance-wide uniqueness rule even when the
signed resource/operation ref is wallet-scoped. Management Audit IDs additionally
bind instance/wallet/operation with a domain-separated hash, remain bounded for
128-byte creation IDs, and support verified reads of legacy v27 short event IDs.
