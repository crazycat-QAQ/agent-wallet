# wallet-owner

[Chinese guide](../../docs/owner-cli.zh-CN.md) · [Agent and Owner CLIs](../README.md) · [First payment](../../docs/getting-started.md) · [Backup and recovery](../../docs/recovery.md)

Use the Owner CLI on a trusted management computer. It registers nodes, signs management requests, sets Agent permissions and tracks the result at each node. Keep the Owner vault, passwords and recovery keys out of the Agent environment. **Use fresh wallets and test assets only.**

## Install and initialize

From `cli/`, use Node.js 24 and npm to build the Owner package. Install the resulting archive on the management computer.

```sh
npm ci
npm pack --workspace wallet-owner
npm install --prefix /path/to/owner ./wallet-owner-0.1.1-testnet.1.tgz
/path/to/owner/node_modules/.bin/wallet-owner --version
```

Replace the example prefix and put its `node_modules/.bin` on `PATH`. Run `wallet-owner init` to create an Ed25519 management identity. Repeating the command opens the existing identity.

Manual prompts hide input and request each secret twice. This includes the Owner passphrase, MPC share and Local HD passwords, old and new passwords during a change, and archive passphrases. A mismatch repeats that prompt. Automation reads one secret per dedicated file descriptor, such as `--passphrase-fd N`.

Node settings live under `wallet-owner` in the XDG configuration directory. The Owner identity, command sequences and pending deliveries live under `wallet-owner` in the XDG data directory. SQLite transactions allocate commands per instance. The local passphrase derives a key with scrypt. Records use AES-256-GCM with purpose-specific protection.

## Register a node

Use the node's configured environment, instance ID and role. In this example, `A` is the local alias and `local-a` is its instance ID. Generate a signed initialization request on the Owner computer.

```sh
wallet-owner node init-request A --instance local-a --role local --environment test > A.init.json
```

Repeating the command returns the same saved request. The node operator verifies the Owner public key, passes the file to `walletd init --config ... --request ... --password-fd 3` on the target host and exports public registration data with `walletd owner-pin`. Enter the node's instance password only on that host.

Transfer the original pin JSON over a trusted channel. Verify its SHA-256 fingerprint independently and set `A_PIN_SHA256` before registration.

```sh
wallet-owner node register A --environment test --instance local-a --role local \
  --pin A.pin.json --fingerprint "$A_PIN_SHA256" --endpoint https://a.example:9444 --ca owner-ca.pem
```

For MPC repeat with B's own alias, instance ID, `policy` role, pin and endpoint. Owner HTTPS verifies the server certificate and hostname. An absolute Admin Unix socket path is also supported on the same machine.

## Create an MPC wallet

Register and unseal A and B on their respective hosts. A needs to reach B's peer endpoint. For remote backups, [register the destination](#register-an-optional-backup-node) **before** creating the wallet. The following example uses local backups, a five-minute start authorization and a 30-day node binding.

```sh
wallet-owner mpc create W1 --local A --policy B --task CREATE1
wallet-owner task status CREATE1
wallet-owner task events CREATE1
```

Enter the Owner passphrase and separate passwords for A/W1 and B/W1. Automation can use `--passphrase-fd`, `--password-a-fd` and `--password-b-fd`. Passwords are used once by default. `--remember-a` and `--remember-b` save the selected passwords encrypted, subject to later verification against each node's password version.

For a new task the CLI generates an independent 32-byte recovery key in memory for each share. To supply your own, pass `--recovery-a FILE` or `--recovery-b FILE` with exactly 32 raw bytes per file. Before delivery the Owner saves both keys separately encrypted in the same transaction as the task, signature and encrypted node inputs. Retries reuse the original authorization and ciphertext.

**Export and verify the [offline recovery keys](../README.md#back-up-recovery-keys-offline) before a handover.** Retain the corresponding encrypted share packages for every generation you may need to recover.

Set `--key-ref` to override the wallet ID as the key reference, `--binding-ttl` to set the binding lifetime in seconds, and `--backup-a` or `--backup-b` to select `local` or a configured backup profile digest. Omitting `--task` generates a task ID. Save it for status checks and retries.

### Register an optional backup node

The wizard handles registration per wallet and source node. For a manual deployment, use the same Owner to sign S's initialization request, run S with the `backup` role, independently verify its public connection file fingerprint and configure the matching S endpoint on A and B. Set `S_FILE` and `S_SHA256` to the verified file and fingerprint.

```sh
wallet-owner backup register W1 --node A --server "$S_FILE" --fingerprint "$S_SHA256"
wallet-owner backup register W1 --node B --server "$S_FILE" --fingerprint "$S_SHA256"
```

The default `--local-copy yes` keeps independent packages on the source and S. With `--local-copy no` only S holds a copy. These correspond to `LocalAlso` true and false in the source node's `backup_endpoints`. The two profiles have different digests even if S's identity, certificate and address are the same. Enable the selected profile on the source first. Changing the option for a new task leaves earlier authorizations intact.

Pass the returned `profile` values to `mpc create` with `--backup-a` and `--backup-b`. If the KeyRef differs from the wallet ID, use the same `--key-ref` during registration and creation. For Local HD, create the wallet on A first, register using its returned wallet ID and actual KeyRef, then use `--destination PROFILE` with `local backup` on A.

Registration grants upload and readback permissions. Verify that the nodes can actually read the packages. `wallet backup-health` reports checks for each node and local or remote copy. A catalog entry alone says where the package was registered. Terminal summaries show package hashes and omit encrypted payloads.

### Recover a missing task reply

- `create` reports acceptance separately for A and B. If a node is unconfirmed, the CLI exits with code 2. Use `--json` to retain the task ID and both results. Run `wallet-owner task submit CREATE1` to redeliver the saved authorization and ciphertext, then check `task status CREATE1`. `CREATE_COMMITTED` requires verified commit receipts from both nodes with matching session and active configuration.
- If the start authorization expired before both nodes accepted, check the original task and use `wallet-owner task renew CREATE1` when eligible.
- After a lost read reply, repeat `task status` or `task events`. For an expired read command, the Owner signs a read-only progress query for the affected node. The CLI checks the committed command hash or verifies that the original expired while the node was still at the previous sequence. It resumes from the last verified event cursor. A conflicting head leaves the record pending. This process does not reissue creation or renewal authorizations.

To bind the nodes and generate keys separately, run `wallet-owner mpc bind W3 --local A --policy B --task BIND3`. Check both nodes for `BINDING_COMPLETED` with `task status BIND3`, then run `mpc keygen` for W3 with the same node, recovery and password options. This binding selects the two wallet nodes. The Agent still needs an installed policy.

## Bind K1 to W1

Prepare a policy specification as JSON. Start with the first `input` in the [public examples](../../protocol/testdata/policy-manifest-v1/vectors.json). Omit `environment`, `instance`, `wallet`, `policyVersion` and `previousHash`. Add K1's real `agentPublicKey` as 32 bytes of lowercase hex. Use the wallet's actual `keyRef`, Unix milliseconds and decimal strings for numbers. Sort chains, addresses and scopes in protocol order.

Review `recipients`, the per-payment and window limits in `nativeValue` and each token's `amount` in base units, and the fee limits in `gasBudget`. **A trusted contract grants access to all its methods.** Outer transaction limits do not constrain internal token transfers. A bad mixed-case checksum in a recipient, deny list, token or trusted contract address returns `INVALID_POLICY_ADDRESS_CHECKSUM`. Recheck the original address against a trusted source.

On the Owner computer, compile the manifest to a new Base64 file. Check the displayed digest, Agent key, status, limits and contracts before proceeding.

```sh
wallet-owner policy compile W1 --local A --spec W1.json --manifest W1.b64
wallet-owner binding draft APP1 --local A --policy B --wallet W1 --manifest W1.b64 --wait-install
```

Pass `APP1` to the Agent. Run the following **in a separate Agent terminal** with the real environment and instance ID of A. Add `--profile NAME` before `agent` if multiple profiles exist.

```sh
wallet-cli agent prove-binding --application APP1 --environment test --instance local-a --wallet W1
```

The waiting Owner polls every two seconds. The application ID and proof renewal prompts go to stderr. The final installation receipt goes to stdout. For MPC, B installs the policy and A synchronizes it. The Agent can then run `wallet-cli wallet list --json`.

For Local HD use only A, substitute the real wallet ID and add `--creation creation-w1 --verification first-verify --wallet-version "$VERSION" --package-hash "$BACKUP_HASH"` on first activation. These are the creation and verification IDs used [below](#create-and-unlock-a-local-hd-wallet), the current wallet version and the backup package hash.

### Retry or change the binding

Resume with `wallet-owner binding draft APP1 --wait-install`. Include the backup arguments again if first activation still needs preparation. If B has not committed and the proof expired, the Owner first has B reject the late command, then has A release the reservation before asking K1 to sign again. An expired draft requires a new application.

After a lost installation reply, `binding status APP1` signs a new read-only query for the original command. When the node confirms the commit, the Owner saves the receipt and advances the local command sequence atomically. For MPC, check A's reservation and B's installation separately. A newer policy alone cannot establish that the original command committed. Manual steps include `binding read`, `prepare`, `install`, `status` and `retry-proof`. Retries of `binding retry-proof` and `policy renew` can also record a confirmed original operation.

To bind K2, compile with `--previous W1.b64 --manifest W1-v2.b64`, K2's public key and the new generation. Give K2 a new application ID. For a rule change, suspension or revocation, keep the Agent identity and generation. Change the rules or `agentStatus` and install the new policy as Owner. For example, to revoke K1 on Local HD, use the following commands with the real wallet ID.

```sh
wallet-owner policy compile W1 --local A --spec revoke.json --previous W1.b64 --manifest revoked.b64
wallet-owner policy apply REVOKE1 --wallet W1 --local A --manifest revoked.b64
```

For MPC, specify `--policy B` on `binding draft` and `policy apply`. The CLI looks up the environment and pair in the Owner vault. `wallet-owner task status CREATE1` shows `pair_id` and `key_ref`. Without a local creation record, pass the independently verified `--pair "$PAIR_ID"`.

### Unlock the MPC wallet

After verifying both CREATE1 commit receipts, request a two-minute lease on the active configuration at each node.

```sh
wallet-owner wallet unlock W1 --node A --operation U1-A --seconds 120
wallet-owner wallet unlock W1 --node B --operation U1-B --seconds 120
```

Each unlock command takes the Owner passphrase and that node's W1 password. For automation use `--passphrase-fd` with `--password-a-fd` or `--password-b-fd`. Specify `--task CREATE1` or run `task status CREATE1` if the CLI needs the creation record. If a reply is lost, rerun with the same operation ID. `LEASE_ISSUED` returns the original expiry. `UNLOCK_AUTHORIZED` only confirms consumption of the authorization. Use a new operation ID for a new lease.

Each node enforces its own `wallet_unlock_max_ttl`. The Sepolia example uses 36,000 seconds. If a request exceeds the limit, `NODE_REJECTED_INVALID_ARGUMENT` can include `error.pending_seconds` (requested duration in seconds) and `error.original_expires_at` (Unix milliseconds). The expiry belongs to the signed request. Check the current wallet lock state with `wallet-cli wallet show --wallet W1`.

For example, if A rejects 86,400 seconds, wait until the indicated time and run `wallet-owner wallet unlock W1 --node A --seconds 36000` without `--operation`. The CLI checks the original operation. A valid signature stays pending with a retry time. If the node confirms expiry, no execution and matching command progress, the CLI uses a new ID. A consumed authorization returns `UNLOCK_AUTHORIZED` without renewal. The duration cannot change under the original ID. Handle B separately.

## Create and unlock a Local HD wallet

Initialize and unseal A on its host and register its recipient public key. `C1`, `P1`, `V1` and `U1` identify separate operations. Use the same creation ID from creation through first verification and activation. Run each step separately. Set `W1` to the returned `wallet_id` and `VERSION` to the current wallet version from `local show`.

```sh
wallet-owner local create C1 --local A --creation creation-w1
wallet-owner local status C1 --local A
wallet-owner local show READ1 --local A --wallet "$W1"
wallet-owner local backup P1 --local A --wallet "$W1" --wallet-version "$VERSION"
wallet-owner local verify V1 --local A --wallet "$W1" --wallet-version "$VERSION" \
  --creation creation-w1 --verification first-verify --backup-operation P1
```

`show` returns the current KeyRef, version, state and lease status. Read the version again after verification. Activate with the [first binding](#bind-k1-to-w1) using P1's package hash, `creation-w1` and `first-verify`. After activation, read the latest version before requesting a two-minute lease.

```sh
wallet-owner local show READ2 --local A --wallet "$W1"
wallet-owner local unlock U1 --local A --wallet "$W1" --wallet-version "$VERSION" --seconds 120
wallet-owner local status U1 --local A
```

Commands prompt for a password as needed. Automation can use `--password-a-fd`. When preparing the backup, the Owner generates a separate 32-byte recovery key. The encrypted task store retains the key, original request, ciphertext for the node and encrypted package. First verification refers to P1. To use a configured remote destination, pass `--destination` during backup. For a later check, read the current wallet version and use `wallet-owner wallet verify-backup "$W1" --operation V2 --wallet-version "$VERSION" --node A --backup-operation P1`.

If a write reply is lost, query the original operation ID. The query is read-only.

| Result | Meaning and next step |
| --- | --- |
| `UNOBSERVED` | A has no record yet. While authorization is valid, repeat the same write to reuse its ciphertext and signature. After expiry, retain the record and verify command progress before signing another operation. |
| `ACCEPTED` | The node accepted the request. Check again using the same ID. |
| `COMPLETED` | Read the original result. For U1, `lease_issued` confirms issuance. Check `unlocked` in `show` for current availability. |

## Manage W1 after replacing MPC node A

As soon as the Owner saves W1's freeze request, even before B replies, it stops delivering W1 password and recovery key ciphertext to the old A. This includes retries. Other wallets on A are unaffected. If you see `RETIRED_WALLET_NODE`, check B's freeze and replacement progress with the original recovery ID.

After the new A and B complete recovery, continue using the original creation task ID. The Owner selects the new pair, active configuration and backups from the verified replacement record. Backup checks use the corresponding recovery keys from the original task, sealed for the current recipient keys. Renewals, refreshes, unlocks, backup checks and notifications follow the new pair. Original creation receipts preserve the previous devices and generation.

- For suspension, revocation or policy updates use `--local A2` on both `policy compile` and `policy apply`. Compile with `--previous` pointing to the recovery manifest, then install with `--policy B`. Keep the original instance A and KeyRef in the manifest.
- For a per-payment cancellation grant, use `grant inspect` with `--local A2 --binding APP2`. The Owner checks the completion receipts from B and A2 and the original APP2 manifest before reading the payment.
- To bind another Agent after recovery, send a regular `binding draft` to A2. The Agent adds `--instance A2 --source-instance A --key-ref KEY` to `wallet-cli agent prove-binding` with the application ID, environment and wallet. Supply the actual instance IDs and original KeyRef. Omit the recovery-only `--recovery` flag.

## Authorize cancellation of a pending transaction

New bindings with both `transaction.prepare` and `transaction.confirm` let K1 cancel its own payments within the gas budget by default. To require individual grants use `--require-cancel-grant` with `wallet-owner policy compile`. Renewal with `--previous` preserves the existing choice. Use `--allow-cancel-own` to restore Agent cancellation explicitly. Existing bindings follow the installed manifest.

For an individual grant, the Owner uses its own identity and the registered A endpoint. Use the wallet ID W1, installed application APP1 and **A's original `request_id`** in `REQUEST_ID`. The Agent business key R9 cannot substitute for this ID. Name the grant G1 and reuse that ID for retries.

After an Owner key rotation, renew the policy with the current key and wait for A to synchronize. If the Agent binding is unchanged and APP1's original manifest remains valid, the Owner can still use it to inspect the transaction. The CLI checks the old signer's identity against verified rotation records and signs new requests using the Owner version registered at A. It queries earlier grants under their original registration. Invalidated grants are never reissued automatically.

```sh
wallet-owner grant inspect G1 --local A --wallet W1 --request "$REQUEST_ID" --binding APP1
```

Check the chain, sender, destination, native value in wei, transfer recipient and base-unit amount, calldata, nonce, fees, Agent key and binding version. Use the full returned `plan_hash` including `0x` in `PLAN_HASH`. The following example permits one zero-value, same-nonce self-transfer with 21,000 gas, a 5 gwei fee cap, a 2 gwei priority cap and a total budget of 0.0002 ETH. It gives the Agent 180 seconds to prepare a cancellation. `--max-variants` accepts 1–16. The lifetime cannot exceed 1800 seconds or the selected binding's expiry.

```sh
wallet-owner grant cancel G1 --plan-hash "$PLAN_HASH" \
  --max-fee-per-gas-wei 5000000000 --max-priority-fee-per-gas-wei 2000000000 \
  --gas-budget-wei 200000000000000 --seconds 180
wallet-owner grant status G1
```

All three grant commands support `--json`. After A reports `REGISTERED`, give the Agent the returned `grant_id` (G1) and `grant_hash`. The Agent uses its original profile and request ID. Review the cancellation plan before confirming. Use the cancellation's **new** request ID and plan hash for confirmation, which can broadcast the replacement.

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --grant-id G1 --grant-hash "$GRANT_HASH" --idempotency-key cancel-R9 --json
wallet-cli tx confirm "$CANCEL_REQUEST_ID" --plan-hash "$CANCEL_PLAN_HASH" --json
wallet-cli tx reconcile "$REQUEST_ID" --json
```

The Owner vault retains the original signature, grant conditions, hash and verified receipt. If the reply is lost, repeat the same `grant cancel` or use `grant status G1`. If A never received it, the proof expired and A remains at the previous sequence, the CLI releases the sequence and returns `GRANT_NOT_REGISTERED`. Review again and choose a new grant ID if approval is still needed. See the [cancellation grant protocol](../../docs/walletd-signed-messages.md#owner-cancel-grant).

## Change a wallet password on one node

The following example remembers W1's new password on A. Provide the Owner passphrase, old password and new password on protected descriptors 3, 4 and 5. Use a different operation ID for B. The initial default is one-time use. Select `--once` or `--remember` explicitly to change the preference. Interactive prompts are also supported.

```sh
wallet-owner wallet change-password W1 --node A --operation P1 --remember --passphrase-fd 3 --old-password-fd 4 --new-password-fd 5
wallet-owner wallet password-status W1 --node A --operation P1 --passphrase-fd 3
```

After a disconnect, the second command checks the original receipt. To redeliver a still-valid command, rerun the first command without the old and new password descriptors. If it expired and the node verifiably remains at the previous sequence, the CLI returns `use_new_operation_id`. A remembered password becomes available for ordinary unlocks only after the applied version is verified as current.

## Move the Owner to another computer

Stop other Owner CLI processes that can issue commands. Export and verify the [recovery keys](../README.md#back-up-recovery-keys-offline) separately. Exporting the handover archive disables command issuance in the old vault. Protect it with a separate passphrase. Import on the new machine into an empty Owner data directory. The CLI re-encrypts the vault with the new local passphrase. An existing vault only accepts a repeat import of the same archive.

If W1 moved from A to A2, the old A remains registered and may serve other wallets. Before the first export or key rotation, the CLI checks the old node's identity, credential version and command progress with a short-lived signed query. If verification fails, `REPLACED_LOCAL_UNCONFIRMED` leaves the current Owner able to issue commands. Restore access before retrying. If the old node is permanently lost, keep the current Owner and independent recovery keys. The protocol still requires checking every registered node.

Nodes without a device replacement allow offline export. A disabled vault can export again. Resume a rotation with its original operation ID. Handover archives are limited to 128 MiB and recovery key archives to 16 MiB. Oversized exports fail before disabling the old Owner. Preserve the original vault until the new machine verifies the import. If an earlier archive cannot be decoded, export again to a new file.

```sh
# Old computer
wallet-owner handover export --archive /private/path/owner.migration --migration-fd 4 --passphrase-fd 3
# New computer, after securely transferring the archive
wallet-owner handover import --archive /private/path/owner.migration --migration-fd 4 --passphrase-fd 3
wallet-owner handover check --passphrase-fd 3
```

`check` signs a short-lived read proof to verify each node's command sequence and hash. It checks pending password changes by original operation ID. If B is offline, A's verified result is retained. Run `check` again when B returns. An unexplained chain head leaves local records pending. Issuance resumes after all nodes agree.

## Rotate the Owner key

Stop other Owner processes and resolve pending task authorizations. Run `wallet-owner owner rotate O2` once. It covers all nodes registered on this controller. If the result is `PENDING`, restore the missing nodes and repeat with O2. `VERIFIED` means the current Owner checked that node's original operation and command head. Unseal the nodes locally and unlock W1 on each.

Before restoring Agent access, renew each policy with the current Owner. For MPC use `wallet-owner policy renew W1 --local A --policy B --operation E1 --expires-at UNIX_MS`. Omit `--policy B` for Local HD. Choose an expiry later than both now and the previous expiry. If the reply is lost or says `AWAITING_LOCAL_SYNC`, repeat E1 with the same parameters until `COMPLETE`. An MPC receipt can show installation on B while A is still pending. Verify synchronization by reading A's policy version.
