# Ethereum Sepolia deployment

[Chinese guide](../../docs/docker-sepolia.zh-CN.md) · [First payment](../../docs/getting-started.md) · [Backup and recovery](../../docs/recovery.md) · [Cleanup](#preview-and-clean-up-local-resources)

Use the wizard to run a Local HD wallet on A, or an MPC wallet on A and B. An optional backup node S stores encrypted recovery packages. **Start with empty volumes and test assets.** Run commands from the repository root in a Git checkout. For a single-machine setup through your first payment, follow the [walkthrough](../../docs/getting-started.md).

## Choose a deployment

Use macOS or Linux with Python 3.8+ and OpenSSL. Install Node.js 24 and npm on machines that run the clients and Docker on machines that host nodes. Start the interactive wizard or supply a role from the table.

```sh
python3 examples/docker-sepolia/setup.py
```

| Role | Where to run it and what it does |
| --- | --- |
| `local-hd` | Run A locally. Use the wallet ID assigned by A to back up and verify the wallet, then bind the local Agent. |
| `local-mpc` | Run B and A locally with separate volumes, create W1 together and install both clients. |
| `add-hd` | Use the original management computer and A to add a Local HD wallet and a new Agent. |
| `add-mpc` | Use the original management computer, A and B to add an MPC wallet and a new Agent. |
| `add-backup` | Add S to an existing local installation of A or A and B. Confirm each required restart separately. |
| `node-s` | Deploy S on a separate backup host. Give its public connection file and fingerprint to the Owner and source nodes. |
| `restart-s` | Restart S on its host with the same configuration and volume. Reenter its instance passphrase. |
| `prepare` | On the management computer, prepare signed initialization requests and the Agent's public client certificate. |
| `node-b`, `node-a` | On separate Linux hosts, install B first and give its public connection file to A. Configure trust for the Agent client on A. Give both connection files to the Owner and verify their fingerprints independently. |
| `owner` | Return to the computer and directory from `prepare` with the same Owner identity. Import connection files or enter the HTTPS endpoints, CAs and public identities. After registration and key generation, the local Agent proves possession over mutual TLS. |
| `launcher` | Install or update the Agent launcher in an existing client deployment without starting nodes or creating wallets. |

The default working directory is `~/.local/share/agent-wallet-sepolia-setup`. Use `--dir` to select a different directory with mode `0700`. Below, `LAB` always refers to the directory for the deployment you are working on. Reusing it restores the original Owner and Agent identity paths even if the terminal's XDG variables changed.

**Confirm each passphrase twice.** The wizard hides terminal input and repeats only a mismatched prompt. The Owner, Agent, each node, wallets and offline recovery archives have separate prompts. The wizard can reuse a confirmed Owner passphrase within one run. Enter the hidden RPC URL only once. For additional wallets, keep both clients in the original deployment directory up to date.

The wizard shows each stage and the results of RPC and peer checks. It normally hides npm file lists and Docker build details. Warnings and failed build output remain visible. Add `--verbose` for live build output.

### Review the configuration

- **Nodes.** For manual deployment, copy the [A](walletd-a.example.json) and [B](walletd-b.example.json) templates into separate protected directories. Each container reads `/etc/walletd/config.json` and mounts its own volume at `/var/lib/walletd`. Match instance IDs and `peer_endpoints` keys to the Owner-signed initialization requests. For Local HD, use A alone and remove its `peer_endpoints`. Configure a reachable Sepolia RPC on each node with chain ID `11155111`. A starts with `max_outstanding` set to 1.
- **Settlement.** The templates use three confirmations. The inclusion block counts as the first. After two more blocks, nodes check the receipt and block hashes before settlement. Reorganizations remain possible. To require chain finality, set `finality` to `"finalized"` and `confirmations` to `0` on each node. The wizard reads templates only when it first writes `config.json`. Before restarting a changed node, verify the actual Docker mount sources. Reuse its volume and enter its instance passphrase.
- **Agent.** Use the [client template](wallet-cli.example.json) at `$XDG_CONFIG_HOME/agent-wallet/config.json`, defaulting to `~/.config/agent-wallet/config.json`. Restrict the configuration and private key to `0600`. Set the Agent RPC independently. For HTTPS, provide A's address, trusted CA, client certificate and key. On an existing deployment keep the certificate and key at `$LAB/client-tls/cert.pem` and `$LAB/client-tls/key.pem`. A must trust the issuer. HTTPS is the default from a Mac to A in Docker.
- **Shared socket.** If the Agent can access A's local socket, choose `socket` after registering A and give its absolute local path. The wizard writes the connection settings and runs a CLI check. For manual configuration replace the entire `agentHttps` entry with `"agentSocket": "/absolute/path/agent.sock"`.

### Review the spending policy

The [ETH template](sepolia-eth-only.example.json) permits Sepolia ETH. The [ETH and USDC template](sepolia-eth-usdc.example.json) also permits the test token from [Circle's chain list](https://github.com/circlefin/cctp-go/blob/main/chains.go).

| Asset | Per payment | Rolling 24 hours |
| --- | ---: | ---: |
| Sepolia ETH | 0.001 | 0.005 |
| Test USDC | 2 | 5 |

Supply the actual wallet `keyRef`, Agent public key, recipient allowlist and validity window in Unix milliseconds. Enter asset amounts in base units. The gas limit is 200,000. The wizard compiles with `--require-cancel-grant`. When revising a policy manually, pass the original manifest with `--previous` and write to a new file.

Before typing `INSTALL`, check each recipient, token contract, expiry, concurrency limit, transfer limit and fee cap. The preview shows authorization ceilings. After installation, read the available budget from the live nodes with `wallet-cli --profile personal quota --wallet W1`. Check the matching wallet with `wallet-cli --profile personal wallet list`. Substitute your profile and wallet ID. Add `--json` for all fields.

Fund the same Agent-derived **sender address** with test ETH for gas and any test tokens needed. The allowlist contains the **destination address**. See the [Circle testnet faucet](https://faucet.circle.com) and [Sepolia explorer](https://sepolia.etherscan.io) for test tokens and transaction receipts.

## Add a backup node

S stores encrypted packages and signs receipts. It cannot sign wallet transactions. For MPC, A and B independently upload their encrypted shares, download them and verify decryption. For Local HD, A performs the same checks. Keep the Owner vault, recovery keys and wallet passwords separately. A single host running all three nodes still needs independent media or another host to survive disk loss.

### Existing local deployment

Use the original `LAB`. Check that A and B have no operations in progress. The wizard updates clients and images from the checkout and verifies labels, mounts and configuration. When prompted, type `RESTART B` and `RESTART A` for the corresponding nodes and enter their instance passphrases. Restarts preserve data volumes. Unlock wallets again as needed. If interrupted, repeat the original command.

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-setup"
source "$LAB/env.sh"
python3 -B examples/docker-sepolia/setup.py add-backup --dir "$LAB" \
  --recovery-archive "$HOME/wallet-keys-01.bin"
```

### Choose where each new wallet keeps backups

With S attached, the Owner chooses whether to retain local packages during initial creation, `add-mpc` or `add-hd`. Press Enter for `yes` or pass one of these flags.

| Choice | MPC | Local HD |
| --- | --- | --- |
| `--local-copy yes` | A and B each keep their own package. S stores both. | One copy on A and one on S. |
| `--local-copy no` | Only S stores the two packages. | Only S stores the package. |

With S alone, source nodes retain online working data. If S becomes unavailable, there is no separate local recovery package. Both choices require successful readback from S. Without S, backups are local and the wizard skips the question. Existing wallets and interrupted tasks keep their original locations. A conflicting option is rejected on resume. The wizard leaves earlier backups in place.

If the deployment supports only dual copies, choosing `no` pauses before new Agent creation. Rerun `add-backup` with the original directory and confirm configuration changes and restarts. Then resume the original command. On separate hosts update `node-b`, `node-a` and `owner` in order with `--with-backup` and verify the same S file.

### New local deployment

To avoid a later restart, choose **one** of the following commands. Set `LAB` to a new, dedicated directory for that deployment. Without `--with-backup` the wizard starts with local backups.

```sh
python3 -B examples/docker-sepolia/setup.py local-mpc --with-backup --dir "$LAB" --profile personal
```

For Local HD use the following command instead.

```sh
python3 -B examples/docker-sepolia/setup.py local-hd --with-backup --dir "$LAB" --profile personal
```

### Separate hosts

On each host, run `python3 -B examples/docker-sepolia/setup.py` followed by the arguments in the table. Each host has its own `--dir`. The management computer must keep using the original Owner directory. Verify SHA-256 fingerprints through an independent channel. Transfer only public connection material, never node private keys or passphrases.

| Order | Host and arguments | Action |
| --- | --- | --- |
| 1 | Management computer, `prepare --with-backup` | Sign separate initialization requests for S, B and A. For an expired request, first verify that the target was never initialized. Then use the matching option such as `--renew-uninitialized S`. |
| 2 | Backup host, `node-s` | Use `S.init.json` and an HTTPS address reachable by A, B and the Owner. Distribute `S/connection.json`. |
| 3 | Policy host, `node-b --with-backup` | Verify S's file before configuring B. Skip B for a single-node Local HD setup. |
| 4 | Local host, `node-a --with-backup` | Verify the same S file. Configure the trusted client certificate and B's peer address when applicable. |
| 5 | Management computer, `owner --with-backup` | Verify the same S file and register the source nodes. For each wallet the wizard sends Owner-signed device authorizations to S, then includes the profile digest in the creation or backup request. |

The [S template](walletd-s.example.json) needs no RPC. Locally, Docker publishes port 9448 on `127.0.0.1` only. A and B use `https://walletd-s:9444` on the internal network. Separate hosts default to port 9444. S is unsealed for one hour by default. After expiry run `python3 -B examples/docker-sepolia/setup.py restart-s --dir "$LAB"` on S's host and resume the original operation.

For `BACKUP_SERVER_UNAVAILABLE`, check whether S is unsealed. For `BACKUP_GRANT_CONFLICT`, verify the existing grant on S and the identities of A and B. Restarting does not change a grant. If using an explicit HTTPS port 443, distribute the exact same connection file so each host verifies the same address and profile digest.

### Save offline recovery keys

Use `--recovery-archive FILE` when creating a wallet, adding a wallet or attaching S. Choose a passphrase different from the Owner identity passphrase. The wizard retries only the archive prompt if the entries differ or match the Owner passphrase. After writing the file it asks for the archive passphrase twice again to verify decryption. It only checks an existing file and never overwrites it. Export to a new filename after each new wallet. Store the file and passphrase separately offline. See [export, verification and import](../../cli/README.md#back-up-recovery-keys-offline).

## Add wallets to existing nodes

Complete the first wallet and its binding. Leave the nodes running and use the original wizard directory on the management computer with profile-aware clients. Local HD needs an unsealed A. MPC requires registered, peered nodes A and B. If only A exists, `add-mpc` reports the missing B and does not install one.

Set `LAB` to your original deployment directory. Choose one add command.

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-setup"
source "$LAB/env.sh"

# Local HD uses the wallet ID returned by A.
python3 -B examples/docker-sepolia/setup.py add-hd --dir "$LAB" --profile savings

# For MPC choose an unused wallet ID or omit --wallet for an interactive prompt.
python3 -B examples/docker-sepolia/setup.py add-mpc --dir "$LAB" --profile trading --wallet W2
```

1. Choose an unused profile. If the original identity has no name, name it first. The default is `primary`. From the second identity onward, specify `--profile` on every Agent operation.
2. Set a new Agent passphrase and unlock it. The new identity has its own encrypted private key and request journal and shares the connection to A. Enter the existing Owner passphrase and a password for the new wallet. MPC needs separate passwords on A and B. Existing clients, nodes, Owner identity and other wallets' policies stay in place.
3. Choose assets, recipients and the validity window. Review the policy and type `INSTALL`. The Owner sends a signed draft to A and the new Agent proves possession through A. For Local HD, the Owner activates the wallet on A after backup verification. For MPC, the Owner obtains a reservation from A and sends the policy to B for installation. A then synchronizes it. The wizard checks the wallet and quota visible to the new Agent and prompts the Owner to unlock as needed.
4. If interrupted, repeat the exact command. Each profile keeps requests, key generation progress, policy and binding receipts in `$LAB/wallets/<profile>/`. The wizard reuses operation IDs and valid applications. It retrieves missing receipts for an installed policy. Repeating a completed operation checks the original wallet without recreating it or resending its policy. Preserve these records across retries.

Check the profile you created.

```sh
wallet-cli --profile savings wallet list --json
wallet-cli --profile trading wallet show --wallet W2 --json
```

Added wallets inherit the running nodes' confirmation rules. New policies use the current template, with one outstanding transaction slot by default on Sepolia. Adding a wallet leaves the node configuration and other wallets' quotas unchanged.

## Use multiple Agent identities

On the first `local-mpc`, `local-hd` or `owner` run, use `--profile personal` to name the original identity. With one identity you may omit the option. With multiple identities, specify the original profile to reenter initial setup. The first wallet keeps its original records in the wizard directory. Resume additional wallets with their own profiles.

If you already have two bound identities, register them directly. Replace the second data root with its actual path. The first registration names the original identity. The second points to the other existing identity. Both share A's connection settings by default.

```sh
wallet-cli profile add personal
wallet-cli profile add business --data-home "$LAB/local-hd/data"
wallet-cli profile list
wallet-cli --profile personal wallet list --json
wallet-cli --profile business wallet list --json
```

With multiple identities, include the same `--profile NAME` immediately after `wallet-cli` in every operational command. When starting a new AI session, specify the profile and whether the task is read-only. See [profiles and separate configuration](../../cli/README.md#select-an-agent-profile).

## Use the clients in a new terminal or AI session

`local-hd`, `local-mpc` and `owner` create `$LAB/clients/wallet-cli`. The launcher uses the Node.js 24 installation selected during setup and sets the deployment's XDG configuration and data directories for that command only. The wizard tries to link `~/.local/bin/wallet-cli` without overwriting an existing command or modifying shell startup files.

If that directory is on `PATH`, run `wallet-cli agent status`. For multiple deployments or a different path, select the deployment with `"$LAB/clients/wallet-cli" agent status`. Run `source "$LAB/env.sh"` before using `wallet-owner`. To install or update the launcher separately, activate the desired Node.js 24 installation and run the following in the original environment.

```sh
python3 -B examples/docker-sepolia/setup.py launcher --dir "$LAB"
```

## Resume an interrupted setup

Use the original role and directory. Reenter each node passphrase on that host when restarting its original volume. Use `docker logs CONTAINER` to view the relevant node's logs. From that node, `docker exec CONTAINER walletd config-check --config /etc/walletd/config.json` checks the mounted configuration, RPC chain ID and configured peer TCP ports. Pairing separately verifies peer identity.

### Initialization and key generation

- **Expired initialization request.** Only after the operator confirms A was never initialized, run `python3 examples/docker-sepolia/setup.py prepare --renew-uninitialized A` on the management computer and deliver the new signature for the original intent to A. Initialized nodes keep their existing volume and connection file.
- **Missing receipt.** If only A received `CREATE1`, restore B's connection and reopen the same directory. The wizard delivers the same signed task and checks both receipts. If both nodes already accepted it, the wizard queries the existing task first. On `RECONCILING` it resubmits the original signature and per-node ciphertext once so nodes with saved candidate shares can resume backup verification. Binding starts only after matching commit receipts.
- **Multiple wallets.** The first wallet keeps the original task and operation IDs. Other wallets have their own creation requests and IDs. For MPC, verify both task and wallet IDs. For Local HD, preserve A's wallet ID, the wallet version at backup and the original verification ID. Keep wizard records for each wallet separate.
- **Missing recovery mount.** A transition from `KEYGEN_RUNNING` to `KEYGEN_FAILED` can indicate a missing recovery volume. First verify data and configuration mounts on both nodes and check the containers' writable layers for recovery packages that must be saved. After preserving any such packages, stop the affected wizard container with `docker stop` and rerun the original role with the same `--dir` and volumes. Unseal each node with its own passphrase. Avoid `purge` and keep the original task.

Each node has a `-data` volume and a separate `-recovery` volume. Mount the recovery volume at `/var/lib/walletd.recovery-packages`, owned by `31001:31003` with mode `0700`. The wizard checks mounts and permissions. Manual deployments need this separate mount too. An uninstall preserves the volumes. Confirmed erasure of the corresponding role can remove wizard-managed volumes.

### Agent identity and policy

The wizard creates an identity only after the two passphrase entries match. It immediately unlocks the Agent. To unlock an existing identity, enter its original passphrase twice. For `IDENTITY_UNLOCK_FAILED` check the profile and original passphrase. The wizard reuses an already unlocked local Agent.

**Closing the terminal leaves the signer active.** Run `wallet-cli agent lock` when done. Until locked or stopped, the signer is available to other processes under the same account with socket access. The wallet share leases and Owner policy have their own expiry times.

Check the generated policy before binding. If interrupted while waiting for Agent proof, the wizard reuses a valid draft's application ID. If B installed the policy before the wizard saved the result, the wizard retrieves the receipt for the original application and queries A for W1's policy and quota. Use `wallet-cli agent status --json` and `wallet-cli wallet show --wallet W1 --json` to check the identity and wallet state. For Local HD substitute the wallet ID displayed by the wizard.

### RPC diagnostics

| Result | Where to check |
| --- | --- |
| `RPC_DNS_FAILED` | Check DNS resolution on the A or B host that reported it. |
| `RPC_TLS_FAILED` | Verify the certificate, hostname and trusted CA on that host. |
| `RPC_CHAIN_MISMATCH` | Verify the RPC endpoint and expected chain ID. |

Nodes use their own `evm_rpc_profiles`. The Agent's `wallet-cli config check --chain sepolia --json` checks `chains.sepolia.rpcUrl` on the client machine.

## Preview and clean up local resources

Run from the repository root on the machine that owns the resources. The default is a **read-only preview**. Select `a` or `b` on the corresponding node hosts. Select `owner` and `agent` on their client computers. One machine may have several roles.

The plan counts items to remove, purge or keep, then lists them by role. `./` is relative to the deployment directory shown in the inventory. External paths are absolute. Use `--verbose` for full paths and per-item removal details. `Remove` means scheduled removal, `Keep` means retained and `Purge only` means removed only by a confirmed purge.

```sh
# Inspect a manual installation and its shared mounts.
python3 examples/docker-sepolia/cleanup.py list --manual

# Preview uninstalling A and B with the original wizard directory.
python3 examples/docker-sepolia/cleanup.py uninstall --dir /path/to/deployment --roles a b

# Inspect S, its configuration and recovery volume.
python3 -B examples/docker-sepolia/cleanup.py list --dir "$LAB" --roles s

# Preview removing just a containerized Agent.
python3 examples/docker-sepolia/cleanup.py uninstall --manual --roles agent --docker-only

# Inspect an Owner-only computer without Docker.
python3 examples/docker-sepolia/cleanup.py list --roles owner --host-only
```

| Operation | Effect |
| --- | --- |
| `list` | Inspect the host, Docker endpoint, containers, recognized volumes, client programs and local data. |
| `uninstall` | Stop and remove selected containers and uninstall selected npm packages. Remove the local Agent launcher only if unchanged and remove the user link only if it still points to that launcher. Persistent volumes remain. Unmounted data in a container's writable layer is lost when the container is removed. |
| `purge` | After separate confirmation, erase verified volumes, unused wizard-created networks, known credentials, databases, configuration and checkpoints for the selected roles. |

For `uninstall` or `purge`, review the plan first. To proceed, explicitly specify `--roles`, append `--apply` to the same command and enter the requested confirmation. Before permanent erasure, resolve pending payments, verify recoverability of wallet and identity backups, lock each Agent in its original environment and stop the relevant clients. For investigation, stop the deployment or uninstall while preserving persistent data.

### What the cleanup tool retains

- **Profiles.** Verify each profile and data directory. Run `wallet-cli --profile NAME agent lock` for each one. Uninstall preserves the registry and data. Purging the Agent removes the registry, original identity and wizard-created profile identities and journals. External identities registered through `--data-home` and explicitly supplied configuration directories remain. Arrange independent connectivity first if those identities share this deployment's configuration or certificates.
- **Additional wallets.** The inventory lists recognized creation records, policies and binding receipts under `wallets/<profile>/`. Uninstall retains them. Owner purge handles known files only in directories with matching creation requests. Manual backups, unrelated files and symbolic links remain. Agent purge follows the profile registry. Role selection applies across the deployment's wallets. It cannot erase just one wallet.
- **Backup node.** `--roles a b` preserves S. `uninstall --roles s` retains its volumes for `restart-s`. A confirmed `purge --roles s` can erase S's managed recovery volume, preventing future readback by registered nodes. Owner cleanup lists S's public registration file and wallet backup location records. It does not search for or remove separately exported offline recovery archives.
- **Manual installations.** Default container names are `walletd-a`, `walletd-b`, `walletd-s` and `wallet-agent`. Override a name with `--container s=NAME`. The tool checks mount destinations and reports unknown layouts. A's data volume belongs to A even if the Agent mounts it. Other references, including stopped containers, protect a shared volume. Host bind mounts are listed by default. For manual node configuration and TLS files, `purge --bind-root /path/to/dedicated-node-config` targets only verified files under that root. Custom bind-mounted data directories, source mounts, exported backups, Docker images and unknown files remain.
- **Clients and shared identities.** Use `--docker-only` for containers or `--host-only` for local clients. Wizard installations use their npm prefix and recorded XDG paths, with `env.sh` available for earlier layouts. For manual installations select the original Node/XDG environment. Global npm packages can be removed individually. Use `--npm-prefix /path/to/prefix` for dedicated installs. Purging a shared XDG identity affects all deployments that use it. Unrecognized directory contents remain.
- **Owner registrations.** At creation the wizard records SHA-256, device number, inode and change time. Before removal it checks those records, node identity and the current file. If the original `A.json` was moved and a new registration created with the same parameters, cleanup keeps the new file. It also preserves reused, restored or modified registrations and those without complete creation records.
- **Purging after uninstall.** Before removal the tool records volumes and node mount files under `--dir`. Manual installs default to `~/.local/share/agent-wallet-sepolia-setup`. Reuse the same directory, container mapping and local Docker engine for a later purge. Verify ownership separately for volumes without wizard labels or uninstall records if their containers were already removed. New deployments label their volumes and networks.
