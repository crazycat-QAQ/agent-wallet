# Agent and Owner CLIs

[Chinese guide](../docs/cli.zh-CN.md) · [First payment](../docs/getting-started.md) · [Owner commands](owner/README.md) · [Architecture](../docs/architecture.md) · [Security](../SECURITY.md)

Use [`wallet-owner`](owner/) to register nodes, manage wallets and set spending rules. Use [`wallet-cli`](agent/) to prove the Agent's identity, check its budget and request payments. The Owner and Agent exchange a binding application through the Local node (A). They never need to share a private key.

**Test assets only.** For a working deployment, follow the [Sepolia walkthrough](../docs/getting-started.md). The steps below build the clients independently. Skip the installation and identity creation steps if the wizard already ran them.

## Build and install

Use Node.js 24 (see [.nvmrc](.nvmrc)) and npm (the workspace pins 10.5.0). From the repository root, build and test both clients. This example installs the Agent package in a separate directory.

```sh
cd cli
npm ci
npm test
npm pack --workspace wallet-cli
npm install --prefix /path/to/consumer ./wallet-cli-0.1.1-testnet.1.tgz
/path/to/consumer/node_modules/.bin/wallet-cli --version
```

Replace `/path/to/consumer` with the chosen installation directory. Use the full executable path or add its `node_modules/.bin` to `PATH`. See the [Owner installation instructions](owner/README.md) for the management computer.

Each package bundles the EVM functions it needs from ethers. `dist/ethers-notices.json` lists the included components, versions and license texts. Each client uses its own HTTP transport for RPC.

## Connect to the wallet

The Owner verifies the public `walletd owner-pin` fingerprint of each node through an independent channel, registers the nodes and sends pairing authorizations to A and B for MPC. Owner commands use the local Admin socket or an enabled Owner HTTPS route. Check the progress of signed commands on all registered nodes before rotating the Owner key.

The Agent connects to A over a local Unix socket or [mutual TLS](#use-mutual-tls). Put its configuration in `$XDG_CONFIG_HOME/agent-wallet/config.json` (default `~/.config/agent-wallet/config.json`). Use mode `0700` for the directory and `0600` for the file. On WSL2 use paths inside the Linux distribution.

```json
{
  "version": 1,
  "agentSocket": "/run/walletd-a/agent.sock",
  "chains": {
    "sepolia": {
      "chainId": "11155111",
      "rpcUrl": "https://sepolia-rpc.example.invalid"
    }
  },
  "defaults": { "chain": "sepolia" }
}
```

Replace the socket path and RPC URL. Set `expectedWalletId` at the top level to pin a wallet and `defaultAddressId` inside a chain to choose its default address. `wallet-cli status` probes A. `wallet-cli config check --chain sepolia` checks the RPC chain ID.

### Use mutual TLS

On A configure `agent_https_listen_address`, `agent_https_certificate_file`, `agent_https_private_key_file` and the required `agent_https_client_ca_file`. In the Agent configuration replace `agentSocket` with the `agentHttps` object in the [example configuration](../examples/docker-sepolia/wallet-cli.example.json). Restrict the private key file to `0600`.

The CLI verifies the server hostname and CA. A verifies the client certificate. Use the same client certificate throughout each binding or discovery challenge. The Agent signs its requests locally and broadcasts through the selected chain's `rpcUrl`.

## Create and unlock an Agent identity

Run `wallet-cli agent init --json` in a terminal. Enter the same passphrase twice. Repeating the command opens the existing identity. Use `wallet-cli agent public --json` with the original passphrase to retrieve the public identity. Give the Owner only the hex-encoded 32-byte `public_key` and `key_id` for [binding](owner/README.md#bind-k1-to-w1).

Terminal prompts hide input. Mismatched entries prompt again. If you see `IDENTITY_UNLOCK_FAILED`, check the profile and original passphrase. Automation can use `--passphrase-fd 3` with a dedicated inherited pipe. The CLI reads one UTF-8 passphrase of 1–4096 bytes terminated by a newline or EOF.

```sh
wallet-cli agent unlock
wallet-cli agent status --json
wallet-cli wallet list --json
wallet-cli wallet show --wallet W1 --json
```

Replace `W1` with your wallet ID. With multiple profiles, prefix every operation with `wallet-cli --profile NAME` as described [below](#select-an-agent-profile). The two wallet queries each request a fresh challenge from A. A trusted but inactive draft can produce an empty wallet list. An unregistered key fails authentication. `POLICY_SYNC_PENDING` means A still needs to verify B's current policy.

**Closing the terminal leaves the Agent unlocked.** The local signing process reports `locked=false` and `lifetime=until_locked_or_exit`. Anyone with access to its socket can use the identity. Run `wallet-cli agent lock` when done. After the signer exits or the machine restarts, unlock again. Wallet leases, policy expiry and payment deadlines apply independently. The CLI does not accept `--ttl` or `--unattended`.

<details>
<summary>Identity file and encryption</summary>

The file is `$XDG_DATA_HOME/agent-wallet/identity.json`, defaulting to `~/.local/share/agent-wallet/identity.json`. The directory uses `0700` and the file uses `0600`. Version 1 uses scrypt (`N=131072`, `r=8`, `p=1`) with a random 16-byte salt and AES-256-GCM with a fresh 12-byte IV and a 16-byte tag. The authenticated data is a compact UTF-8 JSON array containing `agent-wallet/agent-identity`, version 1, the KDF name and N/r/p, salt, cipher name, IV, public key and Key ID in that order. Binary fields use lowercase hex.

The CLI checks the 4096-byte file limit and fixed parameters before decrypting PKCS#8 and recomputing the public key and protocol Key ID. Creation syncs a private temporary file before publishing it exclusively. The passphrase protects data on disk. A process able to read the unlocked signer's memory may obtain the Agent key. Wallet nodes still enforce Owner policy.

</details>

## Select an Agent profile

The first profile names your original data directory. To register a second **existing** identity, use its XDG data root, which must contain `agent-wallet/identity.json`. Registration preserves its keys, signer and journal. It does not bind an identity or send a payment.

```sh
wallet-cli profile add personal
wallet-cli profile add business --data-home "$HOME/second-agent/data"
wallet-cli profile list
wallet-cli profile show business
wallet-cli --profile personal wallet list --json
wallet-cli --profile business wallet list --json
```

For a **new** identity, use `wallet-cli profile add business` instead of the second line. Then run `wallet-cli --profile business agent init` and bind it separately. Profiles share the node and chain configuration by default. Add `--config-home /absolute/path` at registration to load a separate `agent-wallet/config.json`.

Names are 1–48 lowercase letters, digits, hyphens or underscores and start with a letter or digit. With multiple profiles, put `--profile NAME` **before the command** on every operation, including `agent unlock`, `agent status` and `agent lock`. Omitting the name returns `PROFILE_REQUIRED` with the available `profiles`. Unknown names return `PROFILE_NOT_FOUND`. There is no global switch. Profiles under one OS account share that account's access rights.

## Prepare and review a payment

The following examples assume a single profile. For multiple profiles use the same `--profile NAME` throughout. The Owner must bind Agent K1, install a policy and unlock the required nodes for W1. Start with an approved recipient and test ETH on Sepolia. Run the commands one at a time.

```sh
wallet-cli agent unlock
wallet-cli address derive --wallet W1 --chain sepolia --business-key D1 --json
# Fund the derived address with test ETH for the amount and gas.
# Use the returned address_id and a recipient approved by the Owner.
ADDRESS_ID='<address_id>'
RECIPIENT='<recipient_address>'
wallet-cli balance --wallet W1 --chain sepolia --address-id "$ADDRESS_ID" --json
wallet-cli send native --wallet W1 --chain sepolia --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.0001 --business-key R9 --json
```

By default `send` returns a `PREPARED` plan. A has allocated a nonce. **R9 is the business key you chose.** A returns a separate `request_id` such as `tx-…`. Review the recipient, amount, chain, fees and deadline. For simulation only, add `--dry-run` to the initial send.

**Confirmation can sign and broadcast.** Only after approval, take the request ID and the 64-character lowercase hex `plan_hash` from the same plan.

```sh
REQUEST_ID='<request_id>'
PLAN_HASH='<plan_hash>'
wallet-cli tx confirm "$REQUEST_ID" --plan-hash "$PLAN_HASH" --wallet W1 --chain sepolia --json
```

### Check status or recover a lost reply

```sh
wallet-cli tx status "$REQUEST_ID" --wallet W1 --chain sepolia --chain-evidence --json
```

`tx status` is read-only. `SUBMITTED` means the RPC has received the transaction. Check the receipt for execution and the matching transfer event for ERC-20. If no receipt arrives, report the payment as pending. A settles Local HD payments and B settles MPC payments in the background. To verify final settlement, check `nonce_finalized`, `winner_hash` and `receipt_success`.

For an interrupted payment, keep the original profile, journal and business key. With default settings, `tx resume` retrieves the plan until confirmation starts. Once confirmation has started, or after `--auto-confirm`, **resume may sign, broadcast and report the transaction**. Use it only if the payment is authorized.

```sh
wallet-cli tx resume --wallet W1 --chain sepolia --business-key R9 --json
```

## Check fees and budgets

```sh
wallet-cli gas --chain sepolia --json
wallet-cli quota --wallet W1 --json
wallet-cli gas estimate native --wallet W1 --chain sepolia --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.0001 --json
```

`gas` queries the configured RPC. `gas estimate native|erc20|contract` estimates the actual request using its sender, amount and calldata. It reports a block, suggested gas settings and a cost breakdown in wei. On Base, total fees include execution, L1 data and any operator fee. `native_outlay` also includes the native value sent. Neither gas query reserves a nonce. `quota` queries A for the limits and available budget on each chain, including gas budgets per transaction and per window.

Omit all fee flags for automatic pricing. To specify exact fees, supply all three together, for example `--gas-limit 30000 --max-fee-per-gas-wei 2000000000 --max-priority-fee-per-gas-wei 1000000000`. A checks these against policy and chain conditions. Resume an existing plan using its original business key or request ID.

- Use `send erc20 --token …` with the token precision in policy.
- Use `contract send --contract … --amount 0 --calldata 0x…` for an approved contract. The same sender, business key and fee options apply.
- All three send forms support `--dry-run` for RPC simulation. `--prepare-only` matches the default. Use `--auto-confirm` on the initial send only if signing and broadcasting are already authorized.

## Stop, speed up or cancel

Before signing, use `wallet-cli tx cancel "$REQUEST_ID" --json`. After signing, a speedup or on-chain cancellation requires a **new plan for the original nonce**. New payment bindings with prepare and confirm rights allow K1 to cancel its own transactions within the gas budget by default. To require an [Owner grant per cancellation](owner/README.md#authorize-cancellation-of-a-pending-transaction), the Owner can compile the policy with the following option before signing and installing it.

```sh
wallet-owner policy compile W1 --local A --spec POLICY.json --manifest W1.b64 --require-cancel-grant
```

Choose **one** action. To speed up, use the original request ID.

```sh
wallet-cli tx speedup "$REQUEST_ID" --idempotency-key faster-R9 --json
```

To cancel under the default payment binding, use the following command instead.

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --idempotency-key cancel-R9 --json
```

If the binding requires a grant, use the ID and hash supplied by the Owner.

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --grant-id "$GRANT_ID" --grant-hash "$GRANT_HASH" --idempotency-key cancel-R9 --json
```

Review the replacement and confirm with its **new** ID and hash using `wallet-cli tx confirm "$NEW_REQUEST_ID" --plan-hash "$NEW_PLAN_HASH" --json`. If the preparation reply was lost, use `tx resume --business-key` with the replacement's idempotency key. After broadcast, use `tx reconcile` to check which transaction won. See [transaction recovery](agent/skills/agent-wallet/references/recovery.md).

## Use the packaged Agent Skill

After a [wizard installation](../docs/getting-started.md), run `wallet-cli profile list` in a new session. The launcher selects Node 24 and the deployment's configuration and data paths. Use its absolute path if another executable has the same name. The wizard's [add-hd and add-mpc commands](../examples/docker-sepolia/README.md#add-wallets-to-existing-nodes) create additional wallets and identities without a prior `profile add`.

The package includes [SKILL.md](agent/skills/agent-wallet/SKILL.md), the [command reference](agent/skills/agent-wallet/references/operations.md) and recovery instructions. To make them available to Codex in a project on macOS, Linux or WSL, run the following from the target project root after checking for an existing skill of the same name.

```sh
pkg=/path/to/consumer/node_modules/wallet-cli
mkdir -p .agents/skills
ln -s "$pkg/skills/agent-wallet" .agents/skills/agent-wallet
```

For a global npm install, use `pkg="$(npm root -g)/wallet-cli"`. For a user-wide skill, link the directory to `~/.codex/skills/agent-wallet`. Open a new session and invoke `$agent-wallet`. Other hosts can load the entire directory from their own discovery path. The skill updates with the package. Loading it does not switch profiles. The Agent key stays on the CLI machine.

## Read output in scripts

Without `--json` both clients show English summaries with local timestamps and a time zone. With `--json`, the terminal displays formatted JSON and a pipe receives a single line. Read stdout for results and stderr for diagnostics, including binding progress and early Node 24 SQLite warnings. The Agent CLI loads `node:sqlite` when it opens the journal. `--help` and `--version` need no database.

Agent commands return a versioned result. Check `stage` or `error.code` and, when present, `error.walletd_code` and `error.next_action`. Exit codes are `0` for success or acceptance, `1` for failure, `2` for usage or configuration errors and `3` for an uncertain submission. Before taking further action, check the original request.

## Back up recovery keys offline

On the Owner computer, load the deployment environment and choose an unused file name. Export the archive and verify it before transferring it to offline storage. Export leaves the Owner active and never prints the keys or sends them to the backup node.

```sh
wallet-owner recovery-keys export --archive "$HOME/wallet-recovery-01.bin"
wallet-owner recovery-keys check --archive "$HOME/wallet-recovery-01.bin"
```

**Use a different passphrase from the Owner passphrase.** Keep it separate from the archive. Interactive export retries mismatched or identical passphrases before writing. For automation, use separate `--archive-fd` and `--passphrase-fd` descriptors. Identical passphrases return `SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED`.

The archive covers all MPC and Local HD recovery keys saved in the Owner vault. Export a fresh file for each new wallet or key. The check reports missing keys on either side. Use SHA-256 to verify copies.

Before moving the Owner, export and verify the recovery keys separately. The [handover](owner/README.md#move-the-owner-to-another-computer) disables the old Owner and excludes recovery keys. After restoring the same Owner identity, import the archive. Repeated imports add missing records only. A conflict rolls back the entire import. Export and check again after rotating the Owner key.

```sh
wallet-owner recovery-keys import --archive "$HOME/wallet-recovery-01.bin"
wallet-owner recovery-keys check --archive "$HOME/wallet-recovery-01.bin"
```

**The recovery archive alone cannot rebuild an Owner.** Keep the Owner vault and passphrase, node registrations, wallet passwords, task records and encrypted wallet or share backups separately. See [backup and recovery](../docs/recovery.md).
