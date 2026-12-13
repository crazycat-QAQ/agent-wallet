# Agent Wallet

[Simplified Chinese](docs/overview.zh-CN.md) · [First payment](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md)

Agent Wallet is a self-hosted EVM wallet for AI agents. An owner decides **where an agent can pay, which assets it can use and how much it can spend**. The agent uses its own identity to request a transaction. The wallet checks the policy and signs on the owner's infrastructure.

> **Experimental · Test assets only.** This release includes no independent security audit report and supports fresh installations only. Start with an empty data directory and a new wallet. Do not import a funded seed, attach an existing database or use mainnet funds.
>
> **Keys in memory.** While a wallet is unlocked, a process that can read node memory may obtain plaintext key material. Keep unlock periods short and run MPC nodes A and B on separately administered hosts. [Security architecture](docs/security-architecture.md#runtime-memory)

## What a payment looks like

Suppose an agent can send up to **0.001 Sepolia ETH per payment** and **0.005 ETH in a rolling 24 hours** to approved recipients. The [Sepolia templates](examples/docker-sepolia/) let you try this with a 0.0001 ETH payment.

1. **Owner** registers the agent, approves the recipients and spending limits, and unlocks the wallet for a limited time.
2. **Agent** prepares a payment. It gets a specific plan with a recipient, amount, nonce, fee limits, deadline and plan hash.
3. **Wallet** checks authorization, reserves the budget and signs the confirmed plan. With two nodes, the policy node must independently approve its part.
4. **Agent CLI** verifies the signed transaction and broadcasts it. The wallet checks chain evidence before settling the budget.

If a response is lost, query the original request. A new business key can create a second payment. [Handling missing replies](docs/architecture.md#when-a-reply-is-missing)

## Choose a signing model

| | Local HD | 2-of-2 MPC |
| --- | --- | --- |
| Nodes | Local node A | Local node A and policy node B |
| Signing material | A stores the encrypted seed | Each node stores its own encrypted share |
| Policy and spending ledger | A | B |
| Operational trade-off | One node to run and protect | Both nodes must participate. Separate hosts provide stronger isolation. |

An optional backup node S stores encrypted recovery packages. It cannot sign payments. [Backup and recovery](docs/recovery.md)

## Get started

For a local Sepolia installation, use a **Git checkout** on macOS or Linux with Git, Python 3.8+, OpenSSL, Node.js 24, npm and Docker. The wizard builds the daemon and installs both CLIs. Review the [walkthrough](docs/getting-started.md) before entering any credentials.

```sh
git clone https://github.com/crazycat-QAQ/agent-wallet.git
cd agent-wallet
python3 -B examples/docker-sepolia/setup.py --help
```

**[Create a wallet and simulate your first payment →](docs/getting-started.md)**

The walkthrough uses a separate demo profile. You can stop after simulation. Confirming a payment authorizes signing and can also broadcast it.

Already set up the demo? These commands only read state.

```sh
wallet-cli --profile demo wallet list --json
WALLET='<wallet_id>'
wallet-cli --profile demo quota --wallet "$WALLET" --json
```

Set `WALLET` to the returned wallet ID before the quota query. The CLI also supports ERC-20 transfers, approved contract calls, transaction status, fee replacement and cancellation. Each action depends on the installed policy and wallet state.

## Integrate an agent

Use `wallet-cli` with `--json` for structured results. Keep the original profile, journal and business key across retries. Use `tx status` to inspect a request. **`tx resume` can broadcast** after confirmation has begun.

The [bundled agent skill](cli/agent/skills/agent-wallet/SKILL.md) includes [command examples](cli/agent/skills/agent-wallet/references/operations.md) and [recovery instructions](cli/agent/skills/agent-wallet/references/recovery.md). An unlocked Agent identity survives terminal closure. Run `wallet-cli --profile demo agent lock` when finished.

## Build from source

For a source-only check, use Go 1.26.12, Node.js 24 and npm. No wallet, RPC credentials or test funds are needed.

```sh
make build
./walletd/bin/walletd version
(cd cli && npm ci && npm test)
```

| Path | Contents |
| --- | --- |
| [walletd](walletd/) | Go daemon, policy engine, signing, persistence and recovery |
| [cli](cli/) | TypeScript clients for the Agent and Owner |
| [protocol](protocol/) | Signed message formats and public interoperability vectors |
| [examples/docker-sepolia](examples/docker-sepolia/) | Deployment wizard, policy templates and cleanup |
| [docs](docs/) | User guides and technical references |

Read the [development guide](CONTRIBUTING.md) for reproducible tests and the [security policy](SECURITY.md) before reporting a vulnerability.

## License

Original code and documentation are licensed under [Apache-2.0](LICENSE). See [third-party notices](walletd/THIRD_PARTY_NOTICES.md) and [dependency notes](walletd/DEPENDENCIES.md) for bundled components.
