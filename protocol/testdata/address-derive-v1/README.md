# Address derivation body v1

Public Canonical CBOR map: keys 1..10 are respectively domain
`agent-wallet/address-derive-body/v1`, unsigned version 1, environment,
instance, wallet, operation, chain namespace, chain reference, profile ID and
unsigned profile rules version. All fields are mandatory. Hash is
SHA256(UTF8(domain) || 0x00 || canonical bytes), committed by the existing
address.derive.v1 Agent Request header. Exact re-encoding rejects noncanonical,
missing, unknown, tagged and trailing forms; maximum encoded body is 4096 bytes.

The server controls the derivation prefix. No caller path, seed, root key,
password, lease or signing digest is admitted. The independent Python stdlib
encoder verifies derive.json read-only; Go tests compare exact bytes and hash.
