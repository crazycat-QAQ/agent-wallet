# EVM Final Plan confirmation v1

`transaction.confirm.v1` uses the existing signed Agent request envelope and exact `transaction.confirm` API scope. It is a second identity signature over the prepared final transaction, not a chain transaction signature or signing capability.

Body is a canonical CBOR map with every integer key required:

| Key | Value |
| --- | --- |
| 1 | `agent-wallet/evm-final-plan-confirmation/v1` |
| 2–5 | Environment, instance ID, wallet ID, original server Job RequestID |
| 6 | Byte string containing the **complete canonical EVM TransactionPlan v1**, including all bindings, operation/accounting details, nonce, gas, fees, value and calldata |
| 7 | Current nonce allocation generation, positive bounded state version |
| 8 | Original PREPARED Job version, exactly 2 |
| 9 | Persisted business deadline as UTC `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`, or explicit CBOR null for a migrated Prepare without a business deadline |

BodyHash is SHA-256(domain ASCII + NUL + canonical Body), stored in the existing Agent header. No Plan revision is accepted: body must match the original stored Plan, Job identity, generation and deadline byte for byte. Both outer body and embedded Plan must be canonical. Maximum body size is 72 KiB; proof envelope is separate and bounded. Old Plan/Intent and identity envelope formats remain unchanged.

Confirm has its own client RequestID/IdempotencyKey, separate from the server Job ID in Body. Exact and fresh valid proof retries preserve the first confirmation record/proof hash/event. Existing Replay namespace remains unchanged: reusing a Prepare idempotency key for a different Confirm body is a conflict. A new idempotency key confirming the same exact original Job returns its existing confirmation instead of creating a new Job/event/allocation.

Fixed vectors reuse the existing Plan corpus. `reference_verify.py` independently rebuilds those Plans and the confirmation Body with the existing offline Python reference, then checks CBOR and SHA-256. It is read only; Go never generates expected answers. Inputs cover three operation types, nanosecond deadline precision, maximum generation, legacy null deadline and existing uint256/nonce boundary Plan values.

A valid proof still needs live identity/API permission, current Job/lifetime and nonce-slot checks. This codec grants no Policy approval, quota reservation, signing Gate or broadcast permission.
