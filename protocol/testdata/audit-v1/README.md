# Signed audit events v1

The audit body uses the fixed domain `agent-wallet/audit-event/v1`. All integer keys 1–17 are mandatory. In order, they encode the domain, version, environment, instance, wallet, actor, EventID, sequence, previous hash, related hash, kind, subject, state version, state hash, audit key ID, key version and UTC timestamp in nanoseconds. The kind, subject, state version and state hash follow a closed schema.

Ed25519 signs the digest `SHA-256(domain + NUL + canonical body)`. The signed envelope stores the canonical body bytes at key 1 and the 64-byte signature at key 2. The complete envelope hash uses the separate domain `agent-wallet/signed-audit-event/v1`. Each event links to the complete signed hash of the previous event. The size limit is 4096 bytes. KeyVersion starts at 1. Decoders reject unknown versions, unknown fields and noncanonical input.

By default, `reference_verify.py` checks three fixed results using the independent CBOR implementation, OpenSSL and a public RFC test seed. It reads no real keys and leaves the vectors unchanged.
