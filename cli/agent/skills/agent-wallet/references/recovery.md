# Transaction status, recovery, and same-nonce replacements

Keep the original local profile with the payment record. For a payment initiated with `business`, prefix every example here with `wallet-cli --profile business` in place of `wallet-cli`. If the profile is unknown, ask before continuing. Do not search other profiles for a matching business key.

For W1's payment on Base, save the business key R9, the `REQUEST_ID` returned by the plan, and the `PLAN_HASH` used for confirmation. Once the transaction is signed, also save its public `transaction_hash`. To resume, use the original environment, instance, wallet, chain, Agent identity, credential version, and local request records.

## The user asks only for a status update

```sh
wallet-cli tx status "$REQUEST_ID" --wallet "$WALLET" --chain base --chain-evidence --json
```

For a one-time check, run only `tx status`, report the evidence and stop. If the user gives only R9, use `tx status --business-key R9` with the original Agent journal, wallet and network. If the journal is missing, match a known plan hash or transaction hash against visible records. A similar amount or timestamp is insufficient to identify a payment.

## The user asks to monitor progress

Use `tx wait` for updates until the requested milestone. Each call accepts 1 through 20 seconds. Pass the top-level `cursor` from the response on the next wait. `timed_out=true` means this wait ended without a new update.

```sh
wallet-cli tx wait "$REQUEST_ID" --wallet "$WALLET" --chain base --cursor 0 --seconds 10 --json
```

To locate the relevant request or review past events, use the following reads.

```sh
wallet-cli tx list --wallet "$WALLET" --limit 20 --json
wallet-cli events --wallet "$WALLET" --cursor "$CURSOR" --limit 20 --json
```

For the next page of transactions, pass `next_id` unchanged as `--after-id`. For wallet events, start with `CURSOR=0` and use the returned `cursor` for each subsequent page. `--limit` accepts 1 through 100. The current identity sees only events it may read, so the cursor can advance even on an empty page. Report `SIGNED` as “the node has signed the transaction” and `client_broadcast=SUBMITTED` as “the RPC endpoint has received it.” These queries do not broadcast.

## The user asks to continue the original payment

Check how far the original request progressed and whether the user's current authorization covers continuing it. If a confirmation or broadcast reply was lost, resume from the original record. This command continues R9 when the user has authorized that action.

```sh
wallet-cli tx resume --wallet "$WALLET" --chain base --business-key R9 --json
```

You can also identify the payment by its original request ID with `wallet-cli tx resume "$REQUEST_ID" --wallet "$WALLET" --chain base --json`. Supply exactly one identifier, either the positional request ID or `--business-key` and its value.

- If the payment was only prepared and confirmation never started, resume can resubmit the original prepare request or retrieve its plan. If the plan is still valid and `PREPARED`, show it and wait for payment authorization. If the original request was stopped before signing, the response retains its terminal state.
- If confirmation started or the original send used `--auto-confirm`, resume can submit the original confirmation or retrieve its result. When the signature is ready, the CLI can retrieve the same signed transaction, broadcast it, and report the outcome. While MPC signing is in progress, check `view.state` or use `tx wait`. Resume again only if the user still wants to complete this payment.
- If the local record is missing, the identity has changed, or the original payment cannot be identified, keep R9 and any known request ID and public transaction hash. Tell the user the original outcome is still unverified. Stop before creating another payment under a new business key or using a new Agent to retrieve the old signature.

## Interpret a successful CLI exit

In a confirm or resume response, `view` is the node's state when the CLI read it. `observation` describes what the CLI observed during broadcast. They can reflect different stages. Check `ok` and `stage`, then use the fields below to decide what to report.

| Response field | What to tell the user | Next action |
| --- | --- | --- |
| `state=PREPARED` | The plan is ready for review. | Wait for payment authorization. |
| MPC confirmation accepted, with no `observation` yet | The request has been accepted and signing is in progress. | Check the original request. |
| `observation.outcome=SUBMITTED` | The RPC endpoint accepted the transaction or returned a match for the same hash. The on-chain outcome is pending. | Save `observation.transaction_hash` and check the original request with `tx status --chain-evidence`. |
| `observation.outcome=TIMED_OUT` or `UNKNOWN` | The send timed out or its outcome is unknown. Exit code 0 leaves both payment success and failure unverified. | Keep `report_id` and the transaction hash. Use `status` for a progress check. Use reconciliation below when the user wants the node to verify the on-chain result. |
| `observation.outcome=FAILED` | The RPC endpoint explicitly rejected this broadcast attempt. The signed transaction and nonce still need to be checked. | Keep the hash, report, and original request. Verify the chain outcome before considering any separate payment. |

**Default stopping point.** Match the request, chain and saved transaction hash before interpreting `agent_rpc_observation`. On `EXECUTION_SUCCEEDED` or `EXECUTION_FAILED`, report the observed result and stop. For ERC-20, check `token_transfer_observed=true` before reporting delivery. If the event is absent or unverified, say so. For `AWAITING_RECEIPT`, report submission after a brief check. For `UNVERIFIED` or missing evidence, report what remains unknown. Never substitute a fee cap or estimate for the actual fee.

When `transaction.nonce_finalized=false`, the wallet can still be holding quota. For example, “The receipt shows 0.05 ETH executed in block 123. Wallet settlement is pending.” A handles background settlement for Local HD and B for MPC. End the turn without polling for finality, calling `tx reconcile` or promising further updates unless the user explicitly asks for follow-up.

**Reconcile with the chain on request.** This command asks the node to check on-chain evidence. The node updates the ledger when the evidence meets its settlement criteria.

```sh
wallet-cli tx reconcile "$REQUEST_ID" --wallet "$WALLET" --chain base --json
```

Reconciliation does not send a new transaction. Read `transaction` in the response and check the fields in order.

1. If `recovery_required=true`, the Owner needs to review the chain evidence. Keep the hash and report the discrepancy.
2. If `nonce_finalized=false`, the nonce has no final settlement yet. Report the actual `state`, for example awaiting confirmation, signed and awaiting settlement, or stopped before signing.
3. If `nonce_finalized=true`, compare `winner_hash` with the saved public hash for this transaction. Report final success only if the hashes match and `receipt_success=true`. For ERC-20, also check `token_transfer_proven` before reporting a settled token transfer. If the hashes match and `receipt_success=false`, execution reverted on-chain. The nonce was consumed and gas may have been charged.
4. If the original request is `SUPERSEDED`, check the winning replacement's receipt. If the status is `EXTERNAL_UNACCOUNTED` or the winning receipt is missing, report the known nonce, hash, and state. Ask the Owner to verify which transaction consumed the nonce.

**Rebroadcast on explicit request.** When the payment has been confirmed and the user wants the same signed bytes sent to the RPC endpoint again, choose a stable label for this rebroadcast, for example `RETRY_LABEL=retry-R9-1`. The caller supplies this label. The CLI returns its own observation record ID in `report_id`.

```sh
wallet-cli tx rebroadcast "$REQUEST_ID" --wallet "$WALLET" --chain base --observation "$RETRY_LABEL" --json
```

If this rebroadcast is interrupted, reuse the same label. A new label designates another broadcast attempt. Keep the original transaction hash. Rebroadcast before confirmation returns `CONFIRMATION_REQUIRED`.

## Handle an unsuccessful CLI exit

Read `error.code`, the optional `error.walletd_code` and `error.next_action`, and the top-level `request_id` when present. Choose the next step based on the operation that failed.

| Exit code or condition | How to handle it |
| --- | --- |
| 2. Invalid syntax, configuration, or chain for the original request | For `USAGE`, `GAS_FIELDS_INCOMPLETE`, or `REQUEST_CHAIN_MISMATCH`, check the command, all three gas fields, or the original chain as applicable. Correct the mismatch before proceeding. |
| 1. Identity or node authorization | For `UNLOCK_REQUIRED` / `unlock_agent`, have the user unlock the Agent on the machine running wallet-cli and retry. For `OWNER_REQUIRED` with `WALLET_LOCKED`, `INVALID_LEASE`, or `AUTHORIZATION_DENIED`, give the Owner the public request details to check the lease or policy. Stop the binding attempt on `BINDING_CONFLICT`. For insufficient quota or fees over the cap, report the specific rejection reason. |
| 1. Wallet discovery temporarily unavailable | For `POLICY_SYNC_PENDING` / `retry_discovery`, wait for A to sync and retry discovery with the original identity. If it continues to fail, report the current state. |
| 1. Scope, intent, or evidence mismatch | For `RPC_CHAIN_MISMATCH`, `WALLET_MISMATCH`, `ADDRESS_MISMATCH`, or `PLAN_HASH_MISMATCH`, identify the mismatched field and stop. `IDEMPOTENCY_CONFLICT` means the business key is already bound to a different intent. Check the original amount and recipient. For `REQUEST_EVIDENCE_MISSING` or `REQUEST_IDENTITY_CHANGED`, check the original identity and local records. Avoid reconstructing a payment from guesses. |
| 1. Expired plan | On `PLAN_EXPIRED`, check the original request first. If confirmation never took effect and the original plan can no longer execute, prepare a new plan within the user's current authorization and review its fees and new hash. If confirmation is in flight or a signature already exists, keep tracking the original request. |
| 1. Connection failure, or 3 with `RESULT_UNKNOWN` | For `NODE_UNAVAILABLE` or `RPC_UNAVAILABLE` during an ordinary read, retry the same read. After a write or a lost confirmation reply, preserve the original evidence. Use a status query if the user asks for progress. Resume with the original key only if the user asks to continue. Exit code 3 means the node's commit or signing outcome is uncertain. Interpret `next_action=resume` in light of the user's current request. |

If you cannot establish whether the original payment was submitted, give the user the wallet, chain, original request ID or business key, public hash if known, and the redacted error. The Owner uses the management interface for wallet unlocking, issuing authorizations, and disaster recovery.

## Stop before signing, speed up, or cancel on-chain

- **Stop before signing.** If the user wants to abandon an unsigned plan, run `wallet-cli tx cancel "$REQUEST_ID" --wallet "$WALLET" --chain base --json`. Report it as stopped only after reading `CANCELLED` or `ABORTED`. Confirmation and cancellation can race. If confirmation happened first, check the original state and explain the outcome.
- **Speed up.** If the user accepts the higher fee, use `wallet-cli tx speedup "$REQUEST_ID" --wallet "$WALLET" --chain base --idempotency-key faster-R9 --json`. Check the original request ID, the same nonce, the original recipient and amount, and the new fee.
- **Cancel on-chain.** If the original transaction has been signed and its nonce is still unsettled, use `wallet-cli tx cancel "$REQUEST_ID" --on-chain --wallet "$WALLET" --chain base --idempotency-key cancel-R9 --json`. This prepares a replacement with the same nonce that sends zero back to the original sender with empty calldata. On `OWNER_REQUIRED` / `request_cancel_grant`, ask the Owner to issue and register a Grant for this specific original request. Once you have the public Grant reference, run the command below. Use the returned `GRANT_HASH` as 64 lowercase hexadecimal digits without a `0x` prefix.

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --wallet "$WALLET" --chain base --idempotency-key cancel-R9 \
  --grant-id "$GRANT_ID" --grant-hash "$GRANT_HASH" --json
```

Give the speedup and the on-chain cancellation their own stable business keys. A replacement plan has a **new** `request_id` and `plan_hash`, plus a `source_request_id` that points to the original. Check the replacement against the user's authorization and use the two new values with `tx confirm`. A registered Grant authorizes the cancellation. The replacement still needs confirmation and a winning receipt. Save the request ID and transaction hash for each transaction. If the original shows `SUPERSEDED`, use `tx status` with the saved replacement request ID. If that ID is missing, look through the visible `tx list` records for an exact `transaction_hash == winner_hash` match and use that row's `request_id`. If the winning record cannot be found, report only that the original was superseded. If the original payment wins first, the cancellation cannot undo it.

During disaster recovery that replaces A, the Owner and B handle the cancellation budget, broadcast, and settlement for the old nonce through the recovery workflow. K2 on the new A can make new W1 payments once recovery is activated and policy has synced.

For a progress question, use `wallet-cli tx status --business-key R9 --wallet W1 --chain sepolia --chain-evidence --json`. A shared Agent data directory lets a new terminal resolve the original business key. Read `agent_rpc_observation` for the Agent's receipt and block heights. For an ERC-20 payment, `token_transfer_observed` checks the original plan against the contract, sender, recipient and amount in the receipt event. Read `transaction.finality_rule`, `quota_state`, `actual_fee_wei` and `token_transfer_proven` for wallet settlement. Missing observations mean the corresponding evidence is unavailable. Compare `confirmation_to_payload_ms` with each node's `local_mpc_signing_ms` and `policy_mpc_signing_ms`; each node measures its own interval.

For a status lookup by request ID or business key, report the full sender in `transaction.from` when provided. When a receipt is observed, read `quota_observation` in the same result for the current ledger time and available slots. Report an unverified count if the ledger could not be read. A receipt and a quota snapshot can have different observation times.
