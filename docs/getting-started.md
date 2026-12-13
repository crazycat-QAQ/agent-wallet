# Your first payment on Ethereum Sepolia

[Project overview](../README.md) · [简体中文](getting-started.zh-CN.md) · [Deployment options and cleanup](../examples/docker-sepolia/README.md)

This walkthrough creates a test wallet, simulates a payment of **0.0001 Sepolia ETH**, then lets you decide whether to send it. **Use test assets only.** For a simulation, stop after step 5 and lock the Agent in step 8.

## 1. Prepare one machine

Use a trusted macOS or Linux account and an interactive Bash or Zsh terminal. Install Git, Python 3.8+, OpenSSL, Node.js **24** with npm, and a running local Docker engine with Linux containers and BuildKit. The project pins Node 24.22.3 and npm 10.5.0 for development. Docker builds walletd using Go 1.26.12. You can leave Go off the host.

Have a trusted Sepolia HTTPS RPC endpoint reachable from the host and containers, a separate recipient address you control, and a source of test ETH. Choose an RPC service that supports block hashes for `eth_getBalance` and `eth_call` (EIP-1898). The nodes accept provider keys in the URL path but reject usernames, passwords and query strings. Treat the URL and saved configuration as secrets.

This guide uses version `0.1.1` of `wallet-cli`, `wallet-owner` and `walletd`. Use a Git checkout of Agent Wallet. The installer reads the commit ID to decide when to rebuild the clients.

```sh
git clone https://github.com/crazycat-QAQ/agent-wallet.git
cd agent-wallet
git rev-parse HEAD
node --version
npm --version
python3 --version
openssl version
docker version
```

Run the remaining commands from the repository root. Replace quoted `<...>` values with the fields you verified. Stop on errors.

## 2. Choose a wallet and run the wizard

Choose **one** mode for this fresh deployment. Use the example unchanged for Local HD or change `MODE=local-hd` to `MODE=local-mpc` before running it.

| Mode | Where signing happens | Wallet ID |
| --- | --- | --- |
| Local HD | A holds the wallet and checks policy. | Assigned by A |
| 2-of-2 MPC | A and policy node B each hold a share. Both must sign. | `W1` for the first wallet |

Use an unused directory. The XDG settings below keep this demo's identities separate from existing ones. In MPC mode both nodes run on this machine, so losing it could affect both shares.

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-demo"
export XDG_CONFIG_HOME="$LAB/config"
export XDG_DATA_HOME="$LAB/data"
MODE=local-hd
python3 -B examples/docker-sepolia/setup.py "$MODE" --dir "$LAB" --profile demo
```

The wizard builds the Docker images, builds both CLI packages from the checkout and installs them in `$LAB/clients/node_modules/.bin`. It may also link the Agent launcher at `~/.local/bin/wallet-cli`. No global npm install is needed.

1. **Owner** — Create the local management identity. Leave the loopback ports at their defaults if free (A uses 9444 and 9445, B uses 9447 and 9446). Supply the RPC URL for each node and set each instance passphrase. MPC starts B first.
2. **Agent connection** — Select `https` to reach A from this host. The wizard prepares client TLS credentials. Enter the Agent's Sepolia RPC URL when asked.
3. **Wallet and Agent** — Set the wallet password for A and, for MPC, the share password for B. Local HD asks again for A's wallet password during backup and verification. Set the separate Agent passphrase. The wizard unlocks the local Agent.
4. **Owner approval** — Select `eth-only`, allow the full recipient address and review the validity period, fees and spending caps. Type `INSTALL` only if correct. The wizard runs the Agent proof and Owner installation in this terminal. It checks that the Agent can see the wallet through A.

Use distinct passphrases for each purpose. Enter each twice at its hidden prompt. Enter RPC URLs once. Keep secrets out of commands, chat and logs. If setup pauses, restore connectivity and rerun the same setup command with the original mode, directory and profile. Keep the original Docker volumes and checkpoints. If you pause after the Agent unlocks, lock it as shown in step 8.

## 3. Check the identity and back up recovery keys

Load the environment created by your own wizard now and in each new terminal. Use `wallet-owner` for management and `wallet-cli --profile demo` for Agent actions. One operator can follow both roles in one terminal.

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-demo"
source "$LAB/env.sh"
wallet-owner --version
wallet-cli --version
wallet-cli --profile demo config check --chain sepolia --json
wallet-cli --profile demo agent status --json
wallet-cli --profile demo wallet list --json
```

Expect chain ID `11155111`. If the Agent is locked, run `wallet-cli --profile demo agent unlock` and retry the wallet listing. Take `wallet_id` from the matching entry in `wallets`.

```sh
WALLET='<wallet_id>'
wallet-cli --profile demo wallet show --wallet "$WALLET" --json
wallet-cli --profile demo quota --wallet "$WALLET" --json
```

**Owner** — Export to a new filename with a passphrase different from the Owner passphrase. Check that `not_in_archive` and `missing_locally` are both zero.

```sh
wallet-owner recovery-keys export --archive "$HOME/sepolia-demo-keys-01.bin"
wallet-owner recovery-keys check --archive "$HOME/sepolia-demo-keys-01.bin" --json
```

Move the verified archive to protected offline storage. Keep its passphrase separately. The archive contains recovery keys only. Preserve your encrypted backup packages, Owner data, node data and passwords too.

## 4. Unlock the wallet for 30 minutes

Check `wallet.leases` in the `wallet show` output. Each required instance should be `UNSEALED`. If a state is `UNKNOWN`, check the connection first. Use the Owner commands below only for wallets or shares marked `LOCKED`.

**Local HD only** — Read the current version.

```sh
wallet-owner local show Q-demo-1 --local A --wallet "$WALLET" --json
```

Copy the nested `wallet.version` value into this command.

```sh
WALLET_VERSION='<wallet.version>'
wallet-owner local unlock U-demo-1 --local A --wallet "$WALLET" \
  --wallet-version "$WALLET_VERSION" --seconds 1800
```

**MPC only** — Run the line for each locked share.

```sh
wallet-owner wallet unlock "$WALLET" --node A --operation U-demo-1-A --seconds 1800
wallet-owner wallet unlock "$WALLET" --node B --operation U-demo-1-B --seconds 1800
```

Repeat `wallet show` to verify `UNLOCKED`. Reuse the same operation ID after an interrupted unlock. For a new lease after expiry, use fresh operation IDs, including a fresh query ID to read the Local HD wallet version again.

## 5. Fund the sender and simulate

**Agent** — Derive a payment address. Reusing business key `D1` retrieves that same allocation.

```sh
wallet-cli --profile demo address derive --chain sepolia --wallet "$WALLET" \
  --business-key D1 --json
```

Send enough **Sepolia test ETH** to the returned `address` for the amount and gas. Copy its `address_id` below. Set `RECIPIENT` to the different address approved in step 2.

```sh
ADDRESS_ID='<address_id>'
RECIPIENT='<0x...>'
wallet-cli --profile demo balance --chain sepolia --wallet "$WALLET" \
  --address-id "$ADDRESS_ID" --json
```

The balance is in wei. The payment alone needs 100,000,000,000,000 wei. Allow extra for gas. If the lease expired while you waited for funds, revisit step 4.

```sh
wallet-cli --profile demo send native --chain sepolia --wallet "$WALLET" \
  --from-address-id "$ADDRESS_ID" --to "$RECIPIENT" --amount 0.0001 --dry-run --json
```

`SIMULATED` means the RPC simulation succeeded. Policy and fee checks can still prevent payment. This step reserves no nonce and broadcasts nothing.

## 6. Review, then optionally send

Run this only when ready to reserve a nonce. `R9` identifies this payment in your local journal. Use a unique business key for each distinct payment.

```sh
wallet-cli --profile demo send native --chain sepolia --wallet "$WALLET" \
  --from-address-id "$ADDRESS_ID" --to "$RECIPIENT" --amount 0.0001 \
  --business-key R9 --json
```

Require `PREPARED`. Check the chain, sender, recipient, value, nonce, fee caps and deadline. Copy both fields below from that same response. Stop if anything differs.

**The following command authorizes signing and can broadcast a public Sepolia transaction.**

```sh
REQUEST_ID='<request_id>'
PLAN_HASH='<plan_hash>'
wallet-cli --profile demo tx confirm "$REQUEST_ID" --plan-hash "$PLAN_HASH" \
  --wallet "$WALLET" --chain sepolia --json
```

## 7. Check status and recover an interrupted request

Start with this read-only query.

```sh
wallet-cli --profile demo tx status "$REQUEST_ID" --wallet "$WALLET" \
  --chain sepolia --chain-evidence --json
```

- `SIGNED` indicates a signature. `SUBMITTED` means the RPC received the transaction. Neither establishes payment success.
- Read `agent_rpc_observation.state`. `EXECUTION_SUCCEEDED` means the Agent observed successful execution. `EXECUTION_FAILED` means execution failed. For `AWAITING_RECEIPT` or `UNVERIFIED`, check again later.
- For wallet settlement, look inside `transaction`. Verify that `execution_status` is `EXECUTED`, `finalized`, `nonce_finalized` and `receipt_success` are true, `recovery_required` is false and `winner_hash` matches `transaction_hash`. The templates count the inclusion block plus two more blocks. A reorganization is still possible.

If you lost the request ID, look it up in the original journal. A timeout or missing receipt leaves the outcome uncertain.

```sh
wallet-cli --profile demo tx status --business-key R9 --wallet "$WALLET" \
  --chain sepolia --chain-evidence --json
```

If the preparation reply was lost (`REQUEST_EVIDENCE_MISSING` during lookup), or MPC is still signing after confirmation, **continue only the original payment**. This command retrieves the original plan before confirmation. Once confirmation has started it can complete signing and broadcast. Use it only if you still intend to pay.

```sh
wallet-cli --profile demo tx resume --business-key R9 \
  --wallet "$WALLET" --chain sepolia --json
```

If the result is `PREPARED`, review that same plan as in step 6. Otherwise recheck status with the original request ID. Never submit a fresh business key to resolve an unknown outcome.

## 8. Lock and preview cleanup

Closing the terminal can leave the Agent signer active. Other programs running as the same user may use it. Lock it when finished. The cleanup commands below only preview changes. For MPC, add `b` to the role list.

```sh
wallet-cli --profile demo agent lock
python3 -B examples/docker-sepolia/cleanup.py list --dir "$LAB"
python3 -B examples/docker-sepolia/cleanup.py uninstall --dir "$LAB" --roles a agent owner
```

Before applying any changes, check outstanding payments, backups and the displayed paths. Uninstall preserves persistent volumes. Purge can permanently destroy wallet data. See [cleanup and backup options](../examples/docker-sepolia/README.md) for the separate confirmation steps.
