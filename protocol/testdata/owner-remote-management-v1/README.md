# Remote Owner management v1

This protocol defines single-node management commands, queries for the original operation and public receipts. The Owner can create and unlock a Local HD wallet on A. On the relevant node, the Owner can also verify a stored Local HD or MPC recovery package again and check its health and operation history. MPC creation uses [task delivery to both nodes](../../../cli/owner/src/wallets/tasks.ts) (`wallet.task.sealed.v1`). MPC unlock uses [separate commands for each node](../../../cli/owner/src/wallets/mpc-unlock.ts) (`mpc.wallet.unlock`). The recipient public key and version come from the [local node registry](../../../cli/owner/src/nodes/registry.ts).

## 1. Selecting the recipient and signing the request

The Owner verifies TLS for the registered HTTPS endpoint. The node verifies the signature against the current Owner Ed25519 public key and generation in its local registry. Send a POST request with strict JSON. Encode binary fields using standard Base64 with padding. Every request requires `body, proof`. The action table determines when `sealed_input` and `package` may appear. The server checks the node role, URL, wallet mode, action and allowed fields, rejecting extra fields. It reuses the local ManagementCodec and action permissions while preserving the existing encoding and input rules of the local Admin API. [Management body format](../local-management-v1/README.md) · [Local validation](../../../walletd/internal/domain/management/management.go)

All paths below are relative to `/v1/admin/`. A assigns the ID `W1` after successful creation. Every action binds the environment, instance and operation ID. All actions except creation also bind the wallet and expected wallet version. The package digest is SHA-256 of the original encrypted package bytes. Stored MPC package actions also bind the node’s 32-byte Config ID.

| Node, action and path | Additional values in the signed body | HPKE plaintext slots for this node (password, recovery key) |
| --- | --- | --- |
| A · `wallet.create` · `wallets:create` | Instance scope, empty wallet field, distinct CreationID | Password, empty |
| A · `wallet.backup` · `wallets/W1:backup` | Optional registered destination (CBOR key 21) | Password, 32-byte recovery key |
| A · `wallet.verify-backup` · `wallets/W1:verify-backup` | CreationID, VerificationID, package digest. The outer request also carries the original encrypted `package` (up to 16 KiB). | Password, 32-byte recovery key |
| A · `wallet.unlock` · `wallets/W1:unlock` | Lease duration in seconds. Use 0 for the node default. | Password, empty |
| A · `wallet.verify-stored` · `wallets/W1:verify-stored-backup` | Package digest | Empty, 32-byte recovery key |
| A or B · `mpc.verify-stored` · `wallets/W1:mpc-verify-backup` | Package digest, Config ID (key 20) | Empty, 32-byte recovery key |
| A · `wallet.backup-health` · `wallets/W1:backup-health` | Package digest | Omit the envelope |
| A or B · `mpc.backup-health` · `wallets/W1:mpc-backup-health` | Package digest, Config ID | Omit the envelope |

**Sealing the inputs**

1. Encode all public business fields. Temporarily set Management Body key 9 (InputID) to 64 ASCII `0` characters. Define `H(body) = SHA256(ASCII("agent-wallet/local-management-body/v1") || 00 || canonical_body)`.
2. Construct HPKE info as a canonical CBOR integer-keyed map. Keys 1 through 6 hold the text `agent-wallet/owner-management-input/v1`, unsigned integer 1, role text `local` or `policy`, H of the temporary body (bstr32), recipient version and recipient fingerprint (bstr32), respectively. This binds the purpose, environment, receiving instance, wallet or creation ID, operation ID and package digest.
3. Preserve the exact password bytes. A supplied password must be 1–1024 bytes. For each of the two plaintext slots, write a big-endian u16 length followed by that slot’s bytes. The node’s instance password and any newly generated mnemonic stay on the node.
4. Perform one HPKE Base Seal using the X25519 public key verified against the node’s pin. Use X25519/HKDF-SHA256, HKDF-SHA256 and ChaCha20-Poly1305 with empty AAD. The envelope layout is `recipient version u32be || fingerprint 32B || enc 32B || ciphertext`.
5. Set the final InputID to the lowercase hexadecimal SHA-256 digest of the entire envelope. Compute H on this final body. For health queries, use empty text for InputID.

The node verifies the Owner signature, permissions, request and resource scope, and ciphertext commitment before rebuilding info from the local pin and the same temporary body and opening the envelope. Reject any substitution of package, node or purpose. Initial verification also requires checking `SHA256(package)` and running the node’s actual package recovery checks.

**Signing**

Use SignedOwnerCommand. For actions with an envelope, the BodyType is the action name from the table followed by `.sealed.v1`, for example `wallet.unlock.sealed.v1`. Both health reads use the action name followed by `.v1`. BodyHash equals the final H. The message contains the target instance or wallet, current Owner generation, MessageID, RequestID, IdempotencyKey, Sequence, PreviousCommandHash, start time and expiry. The client sets the three IDs to the operation ID and signs `SHA256(ASCII("agent-wallet/owner-command/v1") || canonical_message)` with ordinary Ed25519. The validity window is at most 5 minutes.

Write commands use the next sequence number and committed predecessor hash for the target instance. Before contacting the node, the Owner should persist the operation ID, CreationID, final body, original proof, original envelope and pending sequence number together. Health queries use a separate short-lived read proof with sequence 1 and an all-zero predecessor. The server checks authorization again and leaves the write chain unchanged.

The node enforces the Owner-only sealed permission for each action together with the target, role, wallet mode and business checks. The trusted endpoint selects the expected BodyType, verifies the supplied signature and uses the same original signing digest to advance the command chain. Plaintext Admin endpoints retain their own BodyTypes. Both paths must reject signatures intended for the other path.

**Direct submission receipts**

Writes return the JSON receipt described in section 2 with query_id set to the write operation ID. HTTP 202 / ACCEPTED indicates acknowledgment only. HTTP 200 / COMPLETED requires evidence of completion. Synchronous rejections use walletd’s HTTP errors and stable error codes. Reconcile the result over trusted HTTPS using the original operation ID, final body digest and action result fields.

Health reads use the local management HTTP 200 / `management.Result` response. Check the health operation ID before displaying the current state, checked_at, verification_operation and backup locations. See the [health query implementation](../../../walletd/internal/application/recovery/health.go).

## 2. Independent queries after a lost reply

The read-only `POST /v1/admin/operations:read` endpoint accepts only `body, proof`. The Owner retrieves the original public body from its local pending record and signs a read proof with a **new query ID**. The canonical query map requires keys 1–5 and allows key 6 for a progress check.

| Key | Value |
| --- | --- |
| 1, 2 | Text `agent-wallet/owner-operation-read/v1`, unsigned integer 1 |
| 3, 4 | Target role text, new query ID |
| 5 | The original write’s **complete final public body** (bstr, up to 8192 bytes, including the original InputID) |
| 6 (optional) | `true` to have A also check Owner command progress. Omit this key for ordinary queries. |

If the original command has expired and the Owner still has no receipt, the CLI signs key 6 into the same read proof. In one transaction A confirms that the original operation is `UNOBSERVED` and includes `progress` in the receipt, with node time `observed_at_ms`, command sequence `head_sequence` and digest `head_hash`. The Owner releases its local pending sequence slot only when A’s clock has reached the original command’s expiry and the command chain still points to that command’s predecessor. Re-enter the password to retry with a new operation ID. For an accepted or completed operation, continue querying its original ID.

For the query BodyHash, compute SHA-256 over the query domain followed by one zero byte and the canonical body. Use the dedicated BodyType `owner.operation.read.v1`. The instance and wallet must match the original body. Set all three message IDs to the query ID, sequence to 1, predecessor to all zeros and the validity window to at most 5 minutes.

The endpoint uses separate read-only authorization. It checks the current Owner, validity window, signature, target, allowlist for the original action and permissions for its resource. It rechecks the current identity before returning. Reading consumes no pending command sequence number, bypasses the write replay path and never opens the envelope, creates a wallet or issues a lease.

The node looks up the persisted record by original instance, resource and operation ID. It compares the original body byte for byte or by H. The same ID with a different body returns a conflict. Invalidated credentials and Agent signatures are rejected. The authenticated Owner HTTPS connection establishes trust in the reply. The query ID associates it with this read.

Successful JSON responses always include `version=1, environment, instance_id, role, query_id, operation_id, body_hash, phase, result`. The operation_id and lowercase hexadecimal body_hash refer to the original write. The node determines the phase from its durable records for the original request.

| phase | result and next step |
| --- | --- |
| UNOBSERVED | null. The node is reachable and found no record. A delayed original request may still commit. Keep the pending record. |
| ACCEPTED | null. Acceptance is durable. Completion evidence is still missing. Continue querying the original ID. |
| COMPLETED | The result matches the original action as shown below. A repeat verification returns the actual finding for that operation. |
| FAILED | Return a stable error code, for example `{"code":"INVALID_TRANSITION"}`, only when a terminal error for the original operation is stored. |

Network timeouts, authorization failures and unreadable storage produce separate errors. If the result is unknown and the original authorization is still valid, resend the exact body, signature, ciphertext and package. The node resumes from the original checkpoint or returns the saved result if the action completed.

After authorization expires, query the original result first. Before signing a replacement write, verify the current node progress, rule out a delayed commit of the original command and check the action’s requirements for resuming. The query itself is read-only. A single missing record cannot establish failure, and current backup health cannot establish that an earlier operation succeeded.

| Original action | COMPLETED result fields and required evidence |
| --- | --- |
| Creation | `wallet_id, creation_id`. Look up the committed wallet candidate and actual W1 ID by CreationID. Check initial verification and activation separately. |
| Backup | `wallet_id, package_hash, package`. Return the encrypted package produced by the original operation and its SHA-256. Required destinations must have publication and readback records. |
| Initial verification | `wallet_id, creation_id, verification_id, package_hash`. Verify the initial readiness checkpoint for that exact package. |
| Unlock | `wallet_id, lease_issued=true`. Require proof of actual lease issuance. An Admin ACK alone gives ACCEPTED. The record persists across restarts and lease expiry. Query the current unlock state separately. |
| Repeat verification of a stored package | `wallet_id, package_hash, config_id, state, checked_at`. Use the verification record for the original operation. For Local HD, config_id is an empty string. For MPC, it is the matching Config ID in lowercase hexadecimal. checked_at is in Unix milliseconds. state is VERIFIED, MISSING, VERIFY_FAILED or UNAVAILABLE. |

A stores completion records for Local HD initial verification and unlock in SQLite for Owner queries by original operation ID. A and B each provide local verification history and current health queries. Original package delivery, historical verification and current health use independent data sources. For MPC CREATE1, use the original task ID to retrieve each node’s signed commit receipt.

**Reading the current wallet version**

A offers read-only POST `/v1/admin/wallets/W1:inspect` with only `body, proof`. Use the `wallet.admin.read` Management Body and dedicated BodyType `wallet.admin.snapshot.v1`. The Owner binds the same instance, wallet and query ID. Set all three IDs to the query ID, sequence to 1, predecessor to all zeros and the validity window to at most 5 minutes. The node verifies the current Owner and Local HD scope. It returns a `management.Result` containing that query ID, the current KeyRef, wallet version, state and lease. Use the returned version as the expected version for the next step. This read consumes no write sequence number.

## 3. Interoperability checks

[vectors.json](vectors.json) contains public test material only. The Ed25519 Owner seed is 32 bytes of 0x07 (generation 2). The test Agent seed is 32 bytes of 0x2c. The raw X25519 private keys for A and B are 32 bytes of 0x1f and 0x20 respectively, at recipient version 2. Ten cases cover the eight actions in the table and both MPC nodes. Additional fixtures cover independent queries for creation and B’s repeat verification, plus all four receipt phases. Fixed envelopes test interoperability. Encrypt new requests with fresh randomness and use the stored envelope for an exact replay.

From `cli/` with Node 24, run `npm run build -w wallet-owner` and `node --test owner/tests/remote-management.test.mjs`. From `walletd/`, run `go test ./internal/adapters/canonicalcbor -run TestOwnerRemoteManagementVectors -count=1`. TypeScript recomputes the fixed signatures and verifies receipts and new envelopes. Go uses the node’s canonical decoding, action permissions and Ed25519 verification, then opens the fixed envelopes independently with standard-library HPKE. Negative cases include delivery to the wrong node, cross-purpose use, package substitution, Agent credentials and receipts for the wrong generation.

A and B each have a W1 password change vector, an independent read and a historical version receipt using the same test identities. For a password change, the second secret slot holds the new password. Each slot is limited to 1024 bytes. See the [password change commands, queries and receipts](../../../docs/walletd-signed-messages.md#owner-wallet-password-change) and [version checks](../../../cli/owner/tests/password-version.test.mjs).
