# How Agent Wallet signs a payment

[Project overview](../README.md) · [Security architecture](security-architecture.md) · [简体中文](architecture.zh-CN.md)

The **Owner** decides what an Agent may spend. The **Agent** signs requests with its own identity. The **wallet nodes** enforce policy and produce a transaction signature. The **Agent CLI** checks the signed transaction and broadcasts it.

## Where authority lives

```mermaid
flowchart LR
    O["Owner · wallet-owner"]
    C["Agent · wallet-cli"]
    A["A · Local walletd"]
    B["B · Policy walletd"]
    S["S · Optional backup walletd"]
    R["EVM RPC"]
    O -->|Signed administration| A
    O -->|MPC administration| B
    C -->|Signed requests| A
    A -->|Plan, status, signed payload| C
    A <-->|MPC over mutual TLS| B
    A -->|Chain reads| R
    B -->|Chain reads| R
    C -->|Broadcast and lookup| R
    A -.->|Encrypted backup| S
    B -.->|Encrypted backup| S
```

Version 1 assumes a fresh installation. Initialize a new data directory for each node. Each node has its own SQLite database. The CLI and nodes can use different RPC endpoints for the same chain. A exposes separate Agent and Owner interfaces through local sockets or explicitly configured HTTPS routes. A remote Agent also needs a client certificate.

| | Local HD | MPC 2-of-2 |
| --- | --- | --- |
| Signing material | A holds the encrypted seed and derives the signing key locally. | A and B jointly generate a key. Each stores its own encrypted CMP share and protocol data. Both must participate. |
| Spending authority | A checks the Owner policy and keeps the quota ledger. | B holds the authoritative policy and ledger. A verifies a signed policy copy and records B’s receipts. |
| Recovery | The Owner protects the seed backup and any required passphrase. | Each node backs up its own share. Keep the recovery keys separate. A matching pair of decrypted backups can sign together. |

The optional **S** stores encrypted recovery packages and issues receipts. It has no signing role. The Agent CLI keeps a local [request journal](../cli/agent/src/state/requests.ts) for intents, signed requests, replies and broadcast attempts. Protect that journal and restrict access to the unlocked Agent’s signing socket.

## One payment on Base

This is an offline example. Use a test network and your original Agent profile for any live commands.

Assume the Owner has bound the Agent to **W1**, allowed the recipient and unlocked the required nodes. The Agent wants to send **0.05 ETH**. **R9** is the CLI’s business key for this payment. A returns a separate `request_id`. In this example A allocates **nonce 9**.

1. **Prepare.** The CLI sends the signed intent to A. A checks the wallet, network and fee rules, allocates the nonce and persists the plan. The default send returns `PREPARED`. Review the recipient, amount, chain, fees and deadline before confirming.
2. **Confirm.** The CLI checks the supplied `plan_hash` against the saved plan, then signs the confirmation. For a regular MPC payment, A commits the confirmation and queues signing. HTTP 202 acknowledges that step only.
3. **Reserve and sign.** For Local HD, A reserves quota and records the potential spend against the wallet’s limits before signing. For MPC, B independently verifies both Agent proofs, the policy, plan and fees. B reserves quota and returns a signed receipt to A. During joint signing B records the potential spend against the wallet’s limits before releasing its final contribution. A verifies the result and stores the protected signing material needed to reproduce the same signed transaction.
4. **Broadcast.** Once the job is `SIGNED`, the authorized CLI fetches the signed payload from A, verifies the sender, transaction fields and hash, then calls `eth_sendRawTransaction` and reports the outcome to A. Anyone holding those bytes can submit them.
5. **Settle.** `SUBMITTED` records an RPC observation. A for Local HD, or B for MPC, checks chain evidence before settling quota. For a final outcome, check `nonce_finalized`, `winner_hash` and `receipt_success`. A replacement can win nonce 9.

## When a reply is missing

| Situation | What to do |
| --- | --- |
| The plan or confirmation reply was lost | Use `wallet-cli --profile NAME tx resume --wallet "$WALLET" --chain "$CHAIN" --business-key R9` with the original profile, journal, wallet, chain and business key. With default settings, resume shows the plan until confirmation starts. After confirmation starts, or with prior `--auto-confirm`, it can advance signing and broadcast. Use `tx status` for a read-only check. |
| A and B disconnected during signing | A checks the original request and session for B’s receipt or a recoverable result. If exposure is possible and the result is uncertain, quota stays locked. Keep the original request ID. A timeout alone never justifies a second payment. |
| The RPC response was lost | Check the transaction hash first. An explicit `tx rebroadcast` uses the same signed bytes. Speedup and on-chain cancellation require a separate authorized plan using the same nonce. |
| A node refused to sign | If the policy excludes the recipient or the payment exceeds the available budget, the nodes refuse to sign. Check the reason and job state. An expired wallet lease requires an Owner unlock. A policy change requires Owner approval. A dropped reply by itself requires neither. |

## Follow the code

- [Agent payment journal and workflow](../cli/agent/src/commands/payment.ts) · [Payload verification and broadcast](../cli/agent/src/commands/broadcast.ts) · [Owner CLI](../cli/owner/src/) · [Protocol vectors](../protocol/)
- [Transaction routes](../walletd/internal/adapters/api/local/transactions.go) · [Prepare and confirm](../walletd/internal/application/management/transactions.go) · [Local HD signer](../walletd/internal/application/signing/local_hd.go)
- [B’s reservation](../walletd/internal/application/pairing/signing_reserve.go) · [Final signing gate](../walletd/internal/application/pairing/signing_gate.go) · [A’s result recovery](../walletd/internal/application/pairing/sign_result_recovery.go) · [Chain reconciliation](../walletd/internal/application/reconciliation/)

This flow covers EVM type-2 native transfers, ERC-20 transfers and policy-approved contract calls. The available operations depend on the configured [network and fee rules](../walletd/internal/domain/evm/network.go), RPC capabilities and Owner policy. Base is a worked example.
