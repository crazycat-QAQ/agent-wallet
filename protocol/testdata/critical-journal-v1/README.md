# Critical state records v1

The record domain is `agent-wallet/critical-state-record/v1`. The canonical body has three keys.

| Key | Value |
| --- | --- |
| 1 | Fixed field map using the audit field layout, the critical record domain and an all-zero RelatedHash |
| 2 | Stable DeviceID |
| 3 | Hash of the complete corresponding signed audit event |

The fixed fields include version, environment, instance, wallet, actor, EventID, an independent sequence, previous hash, a Fact from a closed set, device KeyID, credential version and UTC timestamp in nanoseconds. Supported kinds are `POLICY_ACTIVATED`, `AUTHORIZED`, `EXPOSURE_LOCKED`, `SETTLED`, `DEVICE_REVOKED` and `REFRESH_COMMITTED`.

The device signs `SHA-256(domain + NUL + body)` with Ed25519. The envelope contains the body bytes and a 64-byte signature. Its full hash uses the separate domain `agent-wallet/signed-critical-record/v1`. The size limit is 4096 bytes. The record cannot be decoded as an audit event or verified across domains. DeviceID remains stable as the credential version advances. Resolve the public key from the trusted retained credential.

The Python reference is read-only by default. It uses OpenSSL, a public RFC test seed and pinned audit hashes. Three fixed cases include device credential v2. The expected results were generated independently of the Go implementation.
