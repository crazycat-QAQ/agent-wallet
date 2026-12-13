# 备份钱包与恢复访问

[项目概览](../README.zh-CN.md) · [架构说明](architecture.zh-CN.md) · [English](recovery.md)

本文适用于 v1 全新安装。先加载部署时生成的 [Owner 环境](getting-started.zh-CN.md)。示例中的节点别名、钱包 ID、任务号和变量应替换为自己的记录。新操作使用新操作号，重试沿用原操作号。`KEYS` 和 `MOVE` 分别指向两个不同的加密文件。

## 分开保管三类资料

| 资料 | 用途 |
| --- | --- |
| Owner 库、口令和节点登记 | 保留管理身份、任务记录和命令进度。导出恢复密钥后仍需妥善保管 Owner 库。 |
| 钱包加密恢复包 | 保存 Local HD 种子材料或 MPC 单个节点的份额。在源盘之外保留独立副本，并记录包 ID 和对应的配置 ID。 |
| 恢复密钥 | 用于解开对应的恢复包。一次导出可能包含 **MPC 两端的恢复密钥**。将导出的密钥存档离线保存，与存档口令及钱包恢复包分开。 |

另行保管钱包密码和助记词附加口令（如有）。可选节点 **S** 保存加密恢复包并签发回执，不参与交易签名。登记 S 不会自动复制已有备份。请检查每个目标位置能否实际回读。选择 `--local-copy no` 后，配置中只有 S 保留恢复包。

## 验证钱包恢复包

**Local HD** 首次备份使用 A 返回的钱包 ID 和当前钱包版本。示例中的 `creation-w1` 是原创建 ID。向导已完成以下步骤时可跳过。要使用 S，在 `local backup` 命令中加上 `--destination "$PROFILE"`，使用 A 已获批准的目标配置。

```sh
wallet-owner local show READ1 --local A --wallet "$HD" --json
wallet-owner local backup P1 --local A --wallet "$HD" --wallet-version "$VERSION"
wallet-owner local verify V1 --local A --wallet "$HD" --wallet-version "$VERSION" \
  --creation creation-w1 --verification first-verify --backup-operation P1
```

日后复验时，使用实际备份操作号和钱包当前版本。检查节点的验证结果是否为 `VERIFIED`，健康状态是否为 `HEALTHY`。创建备份后，恢复付款前先核对钱包解锁状态。

```sh
wallet-owner wallet verify-backup "$HD" --node A --wallet-version "$VERSION" --backup-operation P1 --operation CHECK1 --json
wallet-owner wallet backup-health "$HD" --node A --wallet-version "$VERSION" --backup-operation P1 --json
```

**MPC** 若使用 S，先逐端登记，建钥时通过 `--backup-a` 和 `--backup-b` 分别指定返回的配置。趁两个节点都能连接时保存备份目录。最后两条命令要在 A、B 上各查一次，分别设置 `NODE` 和该节点的 `VERSION`。两端版本可能不同。请使用源节点当前的钱包元数据版本（`wallet_metadata.state_version`）。如果只有策略、绑定或账本版本，请先向节点管理员核实钱包版本。刷新份额或换机后重新检查。

```sh
wallet-owner task status CREATE1 --json
wallet-owner recovery catalog W1 --task CREATE1 --json
wallet-owner wallet verify-backup W1 --task CREATE1 --node "$NODE" --wallet-version "$VERSION" --operation CHECK2 --json
wallet-owner wallet backup-health W1 --task CREATE1 --node "$NODE" --wallet-version "$VERSION" --json
```

逐个查看节点结果。出现 `UNCONFIRMED` 或存在无法回读的副本时，继续排查。未配置 S 时，应在 A 之外另存 A 的加密包文件和对应的目录记录。只有目录记录无法恢复份额。

## 迁移 Owner 前先导出恢复密钥

在受保护的目录中选用新文件名，设置与 Owner 口令不同的存档口令。新增密钥或轮换 Owner 后重新导出。核对离线副本的摘要。若存档与本机完全一致，`missing_locally` 和 `not_in_archive` 均应为零。

```sh
wallet-owner recovery-keys export --archive "$KEYS"
wallet-owner recovery-keys check --archive "$KEYS" --json
```

**仅在计划迁移 Owner 时操作。** 先结束其他 Owner 进程。在旧机执行 `wallet-owner handover export --archive "$MOVE"`，单独设置迁移口令。该操作会让旧 Owner 停止发令。迁移包包含 Owner 身份，不含恢复密钥。恢复密钥存档只能由同一 Owner 身份导入。

安全转移两份加密文件。在新机使用空的 Owner 数据目录，恢复与各节点的连接，依次执行以下命令。

```sh
wallet-owner handover import --archive "$MOVE"
wallet-owner handover check --json
wallet-owner recovery-keys import --archive "$KEYS"
wallet-owner recovery-keys check --archive "$KEYS" --json
```

等到所有节点均为 `VERIFIED`，且交接结果为 `READY`。若无法核实曾经登记的旧 A，保留原 Owner 库，先查明旧节点状态。避免两个主控同时发令。[交接核验代码](../cli/owner/src/state/handover.ts)

## 签名节点丢失时

暂停自动付款，隔离旧节点，保留请求日志和请求号。此前签过的交易仍可能上链。若原身份仍可查询，将 `NAME` 换成原 Agent 配置名，使用原钱包和链执行 `wallet-cli --profile NAME tx status "$REQUEST_ID" --wallet "$WALLET" --chain "$CHAIN" --chain-evidence --json`，核对交易哈希、Nonce 和回执。切勿因回包丢失而另发一笔付款。

- **Local HD** 请保留 A 的数据库、对应恢复包、恢复密钥和密码。本机 Admin 恢复接口会为已有钱包暂存恢复候选。v1 Owner CLI 尚不支持仅凭恢复包一键重建丢失的 A。[恢复实现](../walletd/internal/application/management/backups.go)
- **MPC 且 B 完好** 请登记全新的 Local 节点 A2。冻结 W1 之前，先向 B 核对恢复来源。有离机文件时执行 `wallet-owner recovery source W1 --task CREATE1 --source-file "$PACKET"`。使用已登记的 S 时省略 `--source-file`。

### 更换 MPC 节点 A

确认来源匹配，备齐两端恢复密钥、A2 的新钱包密码和 B 的原钱包密码后再操作。恢复期间暂停普通签名。全程沿用同一个恢复 ID，例如 `REC1`。

1. 执行 `wallet-owner recovery freeze W1 --task CREATE1 --recovery REC1 --new-local A2`。使用离机文件时加上 `--source-file "$PACKET"`。确认状态为 `RECOVERY_LOCKED` 后，通过 `recovery pair` 配对 A2 与 B。
2. 使用 `recovery replace`，传入相同的离机文件，或通过 `--ca` 指定 S 的可信证书。用 `recovery replace-status` 核对两端。状态为 `DEVICE_REPLACED_RECOVERY_LOCKED` 时，普通签名仍然受限。
3. 通过 `recovery unlock` 分别解锁 A2 和 B，仅用于恢复。执行 `wallet-owner recovery risks W1 --recovery REC1 --json`，逐一处理未结算的 Nonce，核实最终上链的交易，包括经授权的取消交易。
4. 使用 `recovery draft` 创建绑定草稿，由新 Agent 证明持钥，再执行 `recovery complete`。等到 `RECOVERY_COMPLETED` 后，才按普通流程解锁。[端到端恢复示例](../cli/tests/integration/recovery_payment.py)

**清理前**，核对预期的钱包和地址、备份健康状态、恢复密钥、当前 Agent 绑定和所有未决交易。确认无误前保留原始资料。建议先用一次性测试钱包演练完整流程。
