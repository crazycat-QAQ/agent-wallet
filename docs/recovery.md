# Back up a wallet and recover access

[Project overview](../README.md) · [Architecture](architecture.md) · [简体中文](recovery.zh-CN.md)

This guide covers fresh v1 installations. Load your deployment’s [Owner environment](getting-started.md). Replace example aliases, wallet IDs, tasks and shell variables with your own records. Use a new operation ID for each new action and the original ID when retrying it. The examples use `KEYS` and `MOVE` as paths to two different encrypted files.

## Keep three things safe

| Material | What it recovers |
| --- | --- |
| Owner vault, passphrase and node registrations | Management identity, task history and command progress. Protect this vault even after exporting recovery keys. |
| Encrypted wallet packages | Local HD seed material or one MPC node’s share. Keep package IDs, configuration IDs and independent copies away from the source disk. |
| Recovery keys | Access to the corresponding encrypted packages. An export can contain keys for **both MPC nodes**. Keep the archive offline, separate from its passphrase and the packages. |

Keep wallet passwords and any seed passphrase separately. An optional **S** stores encrypted packages and issues receipts. S cannot sign payments. Registering S alone copies nothing. Verify actual readback from each selected destination. With `--local-copy no`, S holds the only configured package copy.

## Verify the packages

**Local HD.** For initial setup, use A’s returned wallet ID and current wallet version. Here `creation-w1` is the original creation ID. Skip these steps if the wizard already ran them. For S, add `--destination "$PROFILE"` to `local backup` using A’s approved profile.

```sh
wallet-owner local show READ1 --local A --wallet "$HD" --json
wallet-owner local backup P1 --local A --wallet "$HD" --wallet-version "$VERSION"
wallet-owner local verify V1 --local A --wallet "$HD" --wallet-version "$VERSION" \
  --creation creation-w1 --verification first-verify --backup-operation P1
```

For a later check, use the real backup operation and current version. Inspect the node result for `VERIFIED` and health for `HEALTHY`. After creating a backup, check the wallet’s unlock status before resuming payments.

```sh
wallet-owner wallet verify-backup "$HD" --node A --wallet-version "$VERSION" --backup-operation P1 --operation CHECK1 --json
wallet-owner wallet backup-health "$HD" --node A --wallet-version "$VERSION" --backup-operation P1 --json
```

**MPC.** For S, register each source node and select the returned profiles with `--backup-a` and `--backup-b` at creation. Capture the catalog while both nodes are reachable. Run the last two commands separately for A and B, setting `NODE` and `VERSION` for that node. Use each source node’s current wallet metadata version (`wallet_metadata.state_version`). This can differ between nodes. If you only know the policy, binding or ledger version, verify the wallet version with the node operator before proceeding. Repeat after a refresh or replacement.

```sh
wallet-owner task status CREATE1 --json
wallet-owner recovery catalog W1 --task CREATE1 --json
wallet-owner wallet verify-backup W1 --task CREATE1 --node "$NODE" --wallet-version "$VERSION" --operation CHECK2 --json
wallet-owner wallet backup-health W1 --task CREATE1 --node "$NODE" --wallet-version "$VERSION" --json
```

Check each node’s result. Treat `UNCONFIRMED` or an unreadable copy as unresolved. Without S, preserve A’s encrypted package file off-device alongside its catalog entry. A catalog entry alone cannot restore a share.

## Export recovery keys before moving the Owner

Choose an unused filename in a protected directory and an archive passphrase different from the Owner passphrase. Repeat after adding keys or rotating the Owner. Check the offline copy’s digest. Both `missing_locally` and `not_in_archive` should be zero for a complete match.

```sh
wallet-owner recovery-keys export --archive "$KEYS"
wallet-owner recovery-keys check --archive "$KEYS" --json
```

**Only for a planned Owner move.** Stop other Owner processes. On the old computer, run `wallet-owner handover export --archive "$MOVE"` with a separate migration passphrase. This stops the old Owner from issuing commands. The handover includes the Owner identity and excludes recovery keys. A recovery-key archive can only be imported by the same Owner identity.

Transfer both encrypted files securely. On the new computer, start with an empty Owner data directory, restore node connectivity and run the following in order.

```sh
wallet-owner handover import --archive "$MOVE"
wallet-owner handover check --json
wallet-owner recovery-keys import --archive "$KEYS"
wallet-owner recovery-keys check --archive "$KEYS" --json
```

Wait for `READY` and every node to report `VERIFIED`. If a former Local cannot be verified, retain the original vault and resolve that node’s status. Avoid running two controllers. [Handover checks](../cli/owner/src/state/handover.ts)

## If a signing node is lost

Pause payment automation and isolate the old node. Preserve journals and request IDs. A previously signed payment can still execute. Check its hash, nonce and receipt with `wallet-cli --profile NAME tx status "$REQUEST_ID" --wallet "$WALLET" --chain "$CHAIN" --chain-evidence --json` using the original Agent profile (`NAME`), wallet and chain where available. Never resend a payment solely because its reply was lost.

- **Local HD.** Preserve A’s database, the matching package, recovery key and passwords. The local Admin restore operation stages a candidate for an existing wallet. The v1 Owner CLI has no one-command rebuild of a lost A from a package. [Restore implementation](../walletd/internal/application/management/backups.go)
- **MPC with B intact.** Register a fresh Local node A2. Verify the source against B before freezing W1. For an off-device file, run `wallet-owner recovery source W1 --task CREATE1 --source-file "$PACKET"`. For a registered S source, omit `--source-file`.

### Replacing MPC node A

Proceed only with a verified source, both recovery keys, a new A2 wallet password and the existing B wallet password. These steps interrupt ordinary signing. Keep one recovery ID, for example `REC1`.

1. Use `wallet-owner recovery freeze W1 --task CREATE1 --recovery REC1 --new-local A2`, adding `--source-file "$PACKET"` for a local file. Check for `RECOVERY_LOCKED` before pairing A2 and B with `recovery pair`.
2. Use `recovery replace` with the same file or S’s trusted certificate via `--ca`. Use `recovery replace-status` to check both sides. `DEVICE_REPLACED_RECOVERY_LOCKED` means ordinary signing remains blocked.
3. Use `recovery unlock` on A2 and B for recovery only. Inspect `wallet-owner recovery risks W1 --recovery REC1 --json`. Resolve each outstanding nonce and check the winning transaction, including any authorized cancellation.
4. Use `recovery draft`, have the new Agent prove possession, then use `recovery complete`. Wait for `RECOVERY_COMPLETED` before issuing normal unlocks. [End-to-end recovery example](../cli/tests/integration/recovery_payment.py)

**Before cleanup**, verify the expected wallet and address, backup health and recovery keys, the current Agent binding and every unresolved payment. Keep the original files until these checks pass. Rehearse the procedure with a disposable test wallet first.
