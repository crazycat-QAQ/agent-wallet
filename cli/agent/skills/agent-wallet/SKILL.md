---
name: agent-wallet
description: Use wallet-cli with the requested Agent profile to check wallets, balances, spending limits and fees, simulate or prepare EVM payments and contract calls, and confirm authorized plans. Track, resume, speed up, or cancel transactions and identify when the Owner must act.
---

# Operate a wallet with `wallet-cli`

**Keep the selected Agent profile throughout the task.** If the user names a profile such as `business`, run `wallet-cli --profile business wallet list --json` to discover its wallet when needed. Include that same `--profile business` immediately after `wallet-cli` for every operational command below and in the references, including checks, retries and recovery. Verify the returned profile, wallet ID, mode and network against the request. Use the actual wallet ID for `--wallet`.

With one identity, plain `wallet-cli` still works. On `PROFILE_REQUIRED`, show the returned `profiles` and ask the user to choose. On `PROFILE_NOT_FOUND` or a mismatch, stop and clarify. Never guess by wallet type, switch identities to retry, or fall back to another data directory. Profile names select local credentials. They grant no new permissions.

Choose the command that matches what the user authorized in this request. In the examples, `WALLET=W1` and the network is Base (chain ID 8453). Set `ADDRESS_ID` from W1's address records and `RECIPIENT` to the address the user specified and verified. R9 is the business key for one payment of 0.05 ETH. Keep that key for the payment's entire lifetime.

| User request | Where to start |
| --- | --- |
| Set up an Agent, check balances or limits, estimate gas, send tokens, or call a contract | For first use, register and unlock the Agent on the machine running wallet-cli. See [Identity, balances, fees, and contracts](references/operations.md). |
| “Simulate it,” “Prepare it for review,” or “Confirm the payment” | Use the corresponding step below. Preparing a plan reserves a nonce. |
| Check progress, resume after a disconnect, speed up, cancel, or handle an error or unknown outcome | `tx status` is read-only. `tx resume` can broadcast. See [Transaction status, recovery, and replacements](references/recovery.md). |

## Send 0.05 ETH from W1 on Base

**Verify the wallet and network.** In the Agent terminal, run `wallet-cli status --json`, `wallet-cli config check --chain base --json`, and `wallet-cli wallet show --wallet "$WALLET" --json`. Check that A is unsealed (`state=UNSEALED`). Verify the chain ID, `wallet.wallet_id`, signing mode, permitted assets, and allowed actions. Check `wallet.leases.local.wallet_state` and, for MPC, `wallet.leases.policy.wallet_state`. Ask the Owner to unlock each side marked `LOCKED`. Check the node connection for `UNKNOWN`. Match the source address to its wallet record and balance. Use the recipient and budget from the user's authorization.

**Simulate only.** If the user asks, “Would this transfer work? Just simulate it,” run the command below. When it returns `state=SIMULATED`, report the chain, block, and call result, then stop. The RPC executes `eth_call` without reserving a nonce, signing, or broadcasting. Policy approval, available quota, and the eventual on-chain outcome must each be checked at the appropriate stage.

```sh
wallet-cli send native --wallet "$WALLET" --chain base --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.05 --dry-run --json
```

**Prepare a plan for review.** Preparation is the default. When the CLI returns `PREPARED`, save the wallet, chain, business key R9, and the top-level `request_id` and `plan_hash` from that response in the task record. Use those last two values as `REQUEST_ID` and `PLAN_HASH`. If the user later gives only R9, this record identifies the node's `tx-…` request ID.

```sh
wallet-cli send native --wallet "$WALLET" --chain base --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.05 --business-key R9 --prepare-only --json
```

Review the fields from the actual response with the user. The excerpt below shows nonce 9 and the amount in wei from one plan. Also check `transaction.from`, `transaction.to`, `intent.recipient`, the estimated `fee_quote.total_fee`, `transaction.gas_limit`, the maximum fee and priority fee per gas, and `deadline`. Handle amounts and fees as integers or decimal strings.

```json
{"state":"PREPARED","nonce":"9","intent":{"kind":"native","amount_base_units":"50000000000000000"},"transaction":{"chain_id":"8453","value_wei":"50000000000000000","calldata":"0x"}}
```

**Confirm the reviewed plan.** Run the command below only when the user has authorized payment, the plan is still valid, and the recipient, amount, and fees match that authorization. Copy the full plan hash from the same response as the request ID. Use `--auto-confirm` on the initial send only if the user explicitly authorizes direct payment, including its fees. It can prepare, confirm, and broadcast in one call. `--dry-run`, `--prepare-only`, and `--auto-confirm` are mutually exclusive.

```sh
wallet-cli tx confirm "$REQUEST_ID" --wallet "$WALLET" --chain base --plan-hash "$PLAN_HASH" --json
```

The Agent signs requests with its local identity. For Local HD, A signs the transaction. For MPC, A and the Policy node B sign together. A can acknowledge an asynchronous confirmation while signing is still in progress. Once the signature is ready and the payment authorization still applies, the Agent CLI retrieves and verifies the signed bytes, broadcasts them through the RPC endpoint, and reports the outcome to A. Keep the original business key, request ID, plan hash, and public transaction hash.

When an accepted payment stalls, run `wallet-cli tx status REQUEST_ID --json`. Follow `transaction.next_action` when `should_wait` is false. After unlocking, resume the original request. For an expired plan, use `tx cancel REQUEST_ID` when directed and check that the old request is terminal before preparing a new payment.

## When to finish a payment

**By default, report the matching execution receipt and stop.** After `observation.outcome=SUBMITTED`, use read-only `tx status` with `--chain-evidence` on the original request and network. Check that `transaction.transaction_hash` matches the saved hash. If a receipt is slow to arrive, report the hash and pending status after a brief check. Never resend to check progress.

- For `agent_rpc_observation.state=EXECUTION_SUCCEEDED`, report the transaction hash, block, recipient, amount and actual fee when verified. For ERC-20, require a matching Transfer event (`token_transfer_observed=true`) before saying tokens were transferred. For `EXECUTION_FAILED`, report the observed failure.
- If wallet settlement is pending, say so and end the turn, even when `should_wait=true`. The nodes settle in the background. Do not keep polling for `finalized`, quota release or a free slot unless the user explicitly requests that follow-up.
- For a status-only question, read once and report. For final settlement, check `transaction.nonce_finalized=true`, the winning hash and its receipt as described in the recovery guide. A successful receipt alone does not establish finality.
