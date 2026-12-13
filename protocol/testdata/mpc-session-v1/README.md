# MPC Session Descriptor v1

The canonical CBOR map uses integer keys 1 through 8 for the fixed domain, version 1, Envelope v1 Scope, Local Participant, Policy Participant, Coordinator, creation time and deadline, in that order. Both times are in milliseconds. Each Participant uses key 1 for the pairing-v1 Device and key 2 for PartyID.

Compute DescriptorHash as SHA256(UTF-8 bytes of the fixed domain || one zero byte || CanonicalDescriptor). The descriptor is limited to 8192 bytes and contains only the public scope and operation commitment. The digest alone cannot authorize an operation. The read-only reference_verify.py script checks the fixed public fixtures.

## Direct opening handshake

The trusted operation workflow on each node first stores the same Descriptor in its own database. Local sends `GET /peer/v1/mpc/sessions/{sessionID}` over the paired TLS 1.3 connection and explicitly negotiates `agent-wallet.mpc.v1`. A single `X-Wallet-MPC-Open` header carries the canonical SignedPeerEnvelope encoded with standard Base64. Open and ACK use the existing Peer Envelope format with these signed fields.

| Field | Local Open | Policy ACK |
| --- | --- | --- |
| BodyType | `mpc.session.open.v1` | `mpc.session.ack.v1` |
| BodyHash | DescriptorHash | Same DescriptorHash |
| Resource / Sender | Target Policy Wallet / Local Device | Target Local Wallet / Policy Device |
| MessageID / IdempotencyKey | `open-` + SessionID | `ack-` + SessionID |
| SessionID / RequestID | This MPC SessionID | Same ID |
| Sequence / validity window | 1 / Descriptor creation time and deadline | Same sequence and times |

Before returning HTTP 101, Policy checks the existing record, Peer Device signature, both current binding levels, operation approval and compare-and-swap preconditions. The first WebSocket binary message is a canonical SignedPeerEnvelope ACK of at most 8192 bytes. Local verifies the pin, subprotocol, complete ACK and current local approval before handing over the connection. On retry, the application looks up the original ID. A repeated opening never creates a new session. The connection ACK alone does not establish protocol completion.

To retire an opening during initial Keygen, use a SignedPeerEnvelope with BodyType `mpc.opening.stop.v1`. Its BodyHash is SHA256(ASCII("agent-wallet/mpc-control/v1") || 00 || BodyType || 00 || original DescriptorHash || successor DescriptorHash || uint64be(1)). Use the successor descriptor’s validity window and the original session for Replay.SessionID and RequestID. The X-Wallet-MPC-Stop header carries the Device signature. The request body is the designated successor’s canonical Descriptor. Both nodes must permanently retire the original attempt and prove that no start permit was allocated before issuing their receipts.

Each RUNNING execution stays on its original authenticated connection. A disconnect cancels that execution. The old ID remains available only for historical reconciliation. The protocol rejects the legacy `/resume` path and associated control messages. Previously stored opening retirement receipts retain the original encoding and signature checks.

The Owner reauthorization vectors in `keygen-retry.json` cover permanent nomination, the Owner’s time-limited authorization, their separate domain-specific digests, and canonical CBOR and the digest for the outer Peer Command. The independent Python reference verifies all of these. The Device retirement proof uses `mpc.keygen.retired-no-result.v1` to commit to the old S1 and its sole successor S2. The Owner may specify a new execution window after receiving the nomination. See the [management API and byte layout](../../../docs/walletd-signed-messages.md#keygen-owner-api).
