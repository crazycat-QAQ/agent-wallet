# Identity, balances, fees, and contracts

## Choose an existing profile

Use `wallet-cli profile list --json` to list names and `wallet-cli profile show business --json` to inspect a local registration if needed. For a request to use `business`, use `wallet-cli --profile business agent status --json` and `wallet-cli --profile business wallet show --json`. Keep the same prefix for all operations, including `quota` and `address list`. If the signer is locked, ask the operator to run `wallet-cli --profile business agent unlock` in their own terminal. Leave passwords out of chat.

Profile registration is a separate operator action. Only when asked to set up profiles, name the original identity with `wallet-cli profile add personal`. For a second existing identity use `wallet-cli profile add business --data-home /absolute/path/to/data`. That directory must already contain `agent-wallet/identity.json`. For a new identity, omit `--data-home` and follow the initialization and binding steps with the new profile selected. The connection settings are shared unless a separate `--config-home` was supplied at registration.

## Connect to A and register the Agent

1. Check the installed version with `wallet-cli --version --json` and list the commands with `wallet-cli --help --json`. The configuration lives at `$XDG_CONFIG_HOME/agent-wallet/config.json`, or `~/.config/agent-wallet/config.json` when `XDG_CONFIG_HOME` is unset. Verify that `agentSocket` points to A's accessible Agent socket or `agentHttps` selects A's authenticated Agent endpoint and that `expectedWalletId`, the chain alias, `chainId`, and the RPC endpoint match the deployment. Restrict the configuration directory and file to the current user.
2. For a new Agent identity, run `wallet-cli agent init --json` on the machine running wallet-cli. For an existing identity, use `wallet-cli agent public --json` to read the `public_key` and `key_id`. Give those public values to the Owner to draft the binding. The user enters the Agent passphrase in the Agent machine’s terminal. If the host supplies a dedicated passphrase pipe on inherited file descriptor 3, pass `--passphrase-fd 3`. Keep passphrases out of chat and command-line arguments.
3. Check `wallet-cli agent status --json` on the machine running wallet-cli. If locked, have the operator run `wallet-cli agent unlock --json`. The signer stays active until explicitly locked or the signing process exits. To prove possession of the key, use the application ID, environment, instance, and wallet supplied by the Owner. This example uses W1 on A in the test environment.

```sh
wallet-cli agent prove-binding --application APP1 --environment test --instance A --wallet "$WALLET" --json
```

4. After `state=PROVED`, wait for the Owner to verify the proof and install the manifest. Discover the binding with `wallet-cli wallet list --json`. Then run `wallet-cli wallet show --wallet "$WALLET" --json` and check `wallet.mode`, `actions`, `chains`, and the credential and policy versions. If the wallet list is empty or registration is denied, ask the Owner to check the key fingerprint and installation status. End the Agent session with `wallet-cli agent lock --json`. The Owner separately unlocks the wallet on the relevant nodes to obtain the transaction-signing leases.
5. When replacing A, use the new Agent identity K2 to prove possession on the new node. The example below uses recovery ID REC1, source A, and replacement A2. Supply the actual key reference from the Owner as `KEY_REF`. Discover W1 after recovery completes and policy has synced. Keep the original request so the Owner can verify it.

```sh
wallet-cli agent prove-binding --application "$APPLICATION" --environment test --instance A2 --wallet "$WALLET" \
  --recovery REC1 --source-instance A --key-ref "$KEY_REF" --json
```

Use `wallet read-known` only when all values from the original registration are available. For example, run `wallet-cli wallet read-known --environment test --instance A --wallet "$WALLET" --agent "$AGENT_ID" --credential "$VERSION" --business-key read-W1 --json`. Add `--resume` to retry that same read after submission. Ask the Owner to verify any missing registration values.

## Check balances, spending limits, and gas

To find existing addresses from a fresh session, run `wallet-cli address list --wallet W1 --chain sepolia --json`. A returns the address ID, public address and chain for each allocation in the current binding. Use `--address-id ID` or `--address ADDRESS` for an exact lookup. If `next_after` is present and non-null, pass it as `--after` to read the next page. The lookup is read-only and can be repeated with a fresh signed challenge. For a token payment, check both the token and native gas balance on the same funding address. Use the recipient for the destination and the token contract for `--token`.

For an existing payment address, use its `address_id` as `ADDRESS_ID`. When the user asks for a new address, run `wallet-cli address derive --wallet "$WALLET" --chain base --business-key D1 --json` and save both `address_id` and the public `address`. Repeating D1 in the same scope returns the original allocation. To check the token balance of a public address, supply `ADDRESS` and the token contract `TOKEN` directly.

```sh
wallet-cli balance --wallet "$WALLET" --chain base --address-id "$ADDRESS_ID" --json
wallet-cli balance --chain base --address "$ADDRESS" --token "$TOKEN" --json
wallet-cli quota --wallet "$WALLET" --json
wallet-cli gas --chain base --json
wallet-cli gas estimate native --wallet "$WALLET" --chain base --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.05 --json
```

- `balance` is the balance in base units at the returned block. For a token verified to have six decimal places, `balance="2000000"` means two tokens. In the `quota` response, find the row with `chain_id="8453"`. Check `native_remaining`, `tokens_remaining`, `gas_remaining`, the remaining transaction count, and the slots available for pending transactions. Even if the account holds enough funds, the policy can reject the payment because of its limits or the destination.
- `gas` returns market prices. `gas estimate` estimates the cost of the specific call. On Base, `fee_quote.total_fee` includes the execution fee, L1 data fee, and any applicable operator fee. `native_outlay` also includes the native currency sent with the transaction. Tell the user the amount is an estimate and check both the per-transaction and per-window gas budgets.
- When the user specifies exact gas parameters, pass `--gas-limit`, `--max-fee-per-gas-wei`, and `--max-priority-fee-per-gas-wei` together as integers on the payment or `--dry-run` command. For example, `21000 / 2000000000 / 1000000000` means 21,000 gas units, a maximum fee of 2 gwei per gas, and a maximum priority fee of 1 gwei per gas. A partial set returns `GAS_FIELDS_INCOMPLETE`. A priority fee above the maximum fee returns `GAS_FIELDS_INVALID`. `gas estimate` uses market prices. If the budget is insufficient, report the shortfall or the node's rejection reason and wait for the user's decision.

## ERC-20 payments and trusted contracts

Read `wallet show --wallet W1 --json` before answering policy questions. Use the selected chain's `spending_rules`: check `denied` first, then `recipients`, the token contract, its decimals and its per-transaction and per-window amounts. Use `quota` for current availability. A trusted contract grants `all_methods` with `outer_transaction_only` accounting. An ordinary token transfer uses the recipient and token rules. Report zero trusted contracts only when the verified list is empty. If the field is absent, say that this node version does not provide the list. For `POLICY_SYNC_PENDING`, explain the reported `blocked_reason`. If provided, label `last_verified_policy_version` and `last_verified_at_ms` as historical. An offline B can also have a last verified lease time, while its current signing readiness remains unknown. Include `policy_version`, `policy_validity` and `observed_at` when citing a verified answer.

**Token payment.** Check the chain, token contract, and `unit.decimals` in `wallet.chains[].tokens`. The example sends 1.25 tokens with six decimal places to `RECIPIENT`. Enter `1.25` for the human-readable `--amount`. The CLI rejects excess decimal places, negative numbers, and scientific notation. If the amount is invalid, ask the user to verify it before changing it.

```sh
wallet-cli send erc20 --wallet "$WALLET" --chain base --from-address-id "$ADDRESS_ID" \
  --token "$TOKEN" --to "$RECIPIENT" --amount 1.25 --business-key invoice-17 --json
```

In the plan, `intent.token` identifies the token contract, `intent.recipient` identifies the intended recipient, and `intent.amount_base_units` should be `"1250000"`. The outer `transaction.to` points to the token contract and `transaction.value_wei` is `"0"`. The `transfer` calldata encodes the recipient and quantity. Review those fields against the payment authorization before confirming. For a simulation, replace `--business-key invoice-17` in the example with `--dry-run`.

**Read-only contract call.** Set `ABI_FILE` to the verified ABI JSON file and `TOKEN` to the contract address on the same chain. Importing writes to the local ABI cache. Save the returned `digest`. If a different ABI is already cached, verify the file and the deployed contract version before using `--replace` to update it. The public address in the example is an argument to the read-only call.

```sh
wallet-cli abi import --chain base --contract "$TOKEN" --file "$ABI_FILE" --json
wallet-cli contract read --chain base --contract "$TOKEN" --function 'balanceOf(address)' \
  --args '["0x1111111111111111111111111111111111111111"]' --json
```

The response includes `chain_id`, `block_hash`, and the raw ABI return value in `result`. For `balanceOf`, decode the 32-byte return value as the unsigned integer declared by the ABI, then apply the token's decimals.

**Contract write.** Suppose the user authorizes calling `checkpoint(uint256)` on an approved contract with the integer 7. Import the ABI for `CONTRACT`, check that the policy permits the contract and function, and review both the calldata and any native currency attached. Use the function and arguments the user actually authorized.

```sh
wallet-cli contract send --wallet "$WALLET" --chain base --from-address-id "$ADDRESS_ID" \
  --contract "$CONTRACT" --function 'checkpoint(uint256)' --args '["7"]' --amount 0 --business-key call-18 --json
```

`--amount 0` attaches 0 ETH to the call. When using the ABI, supply the full function signature and a JSON array of arguments. If you already have verified raw bytes, pass `--calldata` alone. It is mutually exclusive with `--function` and `--args`. For a fee estimate, use `gas estimate erc20` or `gas estimate contract` with the relevant call arguments and omit the business key. If the user proceeds to execution after an estimate or simulation, review the actual plan.

For a slow preparation, keep the same chain, identity and business key. If the response is lost, use `wallet-cli tx resume --business-key KEY --chain CHAIN --json` and verify the returned request ID and plan hash. A prepare-only payment still needs separate confirmation. If preparing on A reports RPC failure, check A's configured EVM endpoint, chain ID and `evm_preparation` settings. Agent-side balance reads use the CLI endpoint. MPC authorization and settlement use B's independent endpoint.

`TOKEN_AMOUNT_LIMIT` reports the requested and allowed token base units. `GAS_LIMIT_ABOVE_POLICY` concerns the signed gas ceiling. `GAS_LIMIT_TOO_LOW` means the explicitly supplied gas could not run this call. When the node establishes a higher requirement, compare `required` and `limit` in gas units. `GAS_ESTIMATE_FAILED` means the simulation failed without establishing a higher gas requirement.

With `locked=false` and `lifetime=until_locked_or_exit`, the local signer stays unlocked across terminals. A running legacy session may still report `expires_at`. Programs with access to the same user’s signing socket can use the identity. End access with `wallet-cli agent lock`. Restarting the machine requires a new unlock. All payment requests still require the active wallet policy and the applicable wallet leases.

For a read-only report use `tx status REQUEST` or `tx status --business-key KEY` with the original journal. Add `--chain-evidence --chain sepolia` to compare the Agent RPC receipt, latest block and finalized block with the wallet's settlement and quota state. A successful execution receipt alone does not prove a token transfer. Missing timing fields mean the duration could not be verified.
