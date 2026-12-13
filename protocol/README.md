# Protocol fixtures

These fixtures let implementations check canonical encoding, domain-separated hashes, proofs and signatures against independently produced answers. All key material in this directory is **public test data**. Never use it in a wallet.

Run `make vectors-check` from the repository root with Go, Python 3 and OpenSSL installed. The target verifies the committed data without regenerating expected answers.

| Area | Fixtures |
| --- | --- |
| Identity and request signing | [Canonical v1](testdata/v1/) · [Agent challenge](testdata/agent-challenge-v1/) · [Owner commands](testdata/owner-remote-management-v1/) |
| Pairing and provisioning | [Pairing](testdata/pairing-v1/) · [Control](testdata/pairing-control-v1/) · [Owner tasks](testdata/owner-task-v1/) |
| Policy and quotas | [Manifest](testdata/policy-manifest-v1/) · [Authorization](testdata/authorization-v1/) · [Exposure](testdata/exposure-v1/) |
| Transaction lifecycle | [Confirmation](testdata/transaction-confirmation-v1/) · [Broadcast](testdata/broadcast-report-v1/) · [Replacement](testdata/replacement-v1/) · [Finality](testdata/nonce-finality-v1/) |
| MPC | [Session](testdata/mpc-session-v1/) · [Envelope](testdata/mpc-envelope-v1/) · [Peer control](testdata/peer-control-v1/) |
| Evidence | [Audit](testdata/audit-v1/) · [Journal](testdata/critical-journal-v1/) · [Reconciliation](testdata/reconcile-request-v1/) |

A valid signature demonstrates that a message was signed with a given key. Runtime authorization additionally depends on the resource, current credential, policy, lease and replay checks. See the [architecture](../docs/architecture.md), [message reference in Chinese](../docs/walletd-signed-messages.zh-CN.md), [Go codecs](../walletd/internal/adapters/canonicalcbor/) and [reference data](testdata/).
