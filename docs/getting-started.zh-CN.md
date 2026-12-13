# 在 Ethereum Sepolia 上完成第一笔付款

[项目首页](../README.zh-CN.md) · [English](getting-started.md) · [部署选项与清理](../examples/docker-sepolia/README.md)

本指南带你新建一个测试钱包，模拟支付 **0.0001 Sepolia ETH**，再由你决定是否发送。**只使用测试资产。** 如果只想模拟，完成第 5 步后直接到第 8 步锁定 Agent。

## 1. 准备一台电脑

使用可信的 macOS 或 Linux 账户，在可交互的 Bash 或 Zsh 终端操作。先安装 Git、Python 3.8+、OpenSSL、Node.js **24** 和 npm。启动本机 Docker，启用 Linux 容器和 BuildKit。项目开发环境使用 Node 24.22.3 和 npm 10.5.0。Docker 通过 Go 1.26.12 构建 walletd，宿主机无需安装 Go。

准备一个宿主机和容器都能访问的可信 Sepolia HTTPS RPC 地址、一个你自己控制的独立收款地址，以及一些测试 ETH。RPC 服务需支持在 `eth_getBalance` 和 `eth_call` 中用区块哈希指定区块（EIP-1898）。节点允许服务商把密钥放在 URL 路径中，拒绝包含用户名、密码或查询参数的地址。请妥善保管 RPC 地址及配置文件。

本指南使用 `wallet-cli` 和 `wallet-owner` 版本 `0.1.1-testnet.1`。请用 Git 克隆源码，向导会读取提交号来判断是否需要重新构建客户端。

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

后续命令都在仓库根目录运行。请把引号内的 `<...>` 替换为核对过的实际值。遇到错误先停下排查。

## 2. 选择钱包模式并运行向导

首次部署只选一种模式。使用 Local HD 可直接运行下面的命令。使用 MPC 时，先把 `MODE=local-hd` 改成 `MODE=local-mpc`。

| 模式 | 谁负责签名 | 钱包 ID |
| --- | --- | --- |
| Local HD | A 保存钱包、核对策略并签名 | 由 A 分配 |
| 2-of-2 MPC | A 和策略节点 B 各持一个分片，双方共同签名 | 首个钱包为 `W1` |

请选用尚未使用的目录。下面的 XDG 设置让测试身份与已有身份分开保存。本例的 MPC 两个节点在同一台机器上，整机损坏可能导致两个分片同时丢失。

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-demo"
export XDG_CONFIG_HOME="$LAB/config"
export XDG_DATA_HOME="$LAB/data"
MODE=local-hd
python3 -B examples/docker-sepolia/setup.py "$MODE" --dir "$LAB" --profile demo
```

向导会构建 Docker 镜像，并从同一份源码构建两个 CLI，安装到 `$LAB/clients/node_modules/.bin`。向导还可能在 `~/.local/bin/wallet-cli` 建立 Agent 启动链接，无需全局安装 npm 包。

1. **Owner 初始化**。创建本机管理身份。若端口空闲，沿用默认的回环地址端口，A 用 9444 和 9445，B 用 9447 和 9446。为每个节点填写 RPC 地址并设置独立的实例口令。MPC 模式先启动 B。
2. **连接 Agent**。在本机连接 A 时选 `https`，向导会准备客户端 TLS 凭据。按提示另行填写 Agent 使用的 Sepolia RPC 地址。
3. **钱包和 Agent**。设置 A 的钱包口令。MPC 还要设置 B 的分片口令。Local HD 备份和验证时会再次询问 A 的钱包口令。随后为 Agent 设置单独的身份口令，向导会解锁本机 Agent。
4. **Owner 授权**。选 `eth-only`，填写允许收款的完整地址，逐项核对有效期、手续费和支付额度。确认无误后输入 `INSTALL`。向导在同一终端完成 Agent 持钥证明、Owner 安装授权，并确认 Agent 能通过 A 查到钱包。

各种用途的口令分开设置。每次按隐藏提示连续输入两遍。RPC 地址只填一遍。避免将秘密写入命令、聊天或日志。若安装中断，恢复连接后用相同模式、目录和身份名称重跑原命令。保留原 Docker 数据卷和向导进度文件。若在 Agent 已解锁时暂停操作，请按第 8 步先锁定 Agent。

## 3. 核对身份并备份恢复密钥

现在以及每次打开新终端时，先加载你自己运行向导生成的环境。管理操作使用 `wallet-owner`，Agent 操作使用 `wallet-cli --profile demo`，一个人可以在同一终端分别执行。

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-demo"
source "$LAB/env.sh"
wallet-owner --version
wallet-cli --version
wallet-cli --profile demo config check --chain sepolia --json
wallet-cli --profile demo agent status --json
wallet-cli --profile demo wallet list --json
```

核对链 ID 为 `11155111`。若 Agent 已锁定，执行 `wallet-cli --profile demo agent unlock`，再查询钱包列表。从 `wallets` 中找到目标钱包，复制其 `wallet_id`。

```sh
WALLET='<wallet_id>'
wallet-cli --profile demo wallet show --wallet "$WALLET" --json
wallet-cli --profile demo quota --wallet "$WALLET" --json
```

**Owner** 使用尚未占用的文件名导出恢复密钥，存档口令必须与 Owner 口令不同。核对检查结果里的 `not_in_archive` 和 `missing_locally` 均为零。

```sh
wallet-owner recovery-keys export --archive "$HOME/sepolia-demo-keys-01.bin"
wallet-owner recovery-keys check --archive "$HOME/sepolia-demo-keys-01.bin" --json
```

把验证过的存档移到受保护的离线介质，并将存档口令分开保存。这个存档仅包含恢复密钥，还需妥善保管加密恢复包、Owner 数据、节点数据和各自的口令。

## 4. 解锁钱包 30 分钟

查看 `wallet show` 返回的 `wallet.leases`。所需实例应为 `UNSEALED`。遇到 `UNKNOWN` 时先检查连接。以下命令由 Owner 执行，只解锁状态为 `LOCKED` 的钱包或分片。

**仅 Local HD** 先读取当前版本。

```sh
wallet-owner local show Q-demo-1 --local A --wallet "$WALLET" --json
```

将返回结果中嵌套的 `wallet.version` 填入下面的命令。

```sh
WALLET_VERSION='<wallet.version>'
wallet-owner local unlock U-demo-1 --local A --wallet "$WALLET" \
  --wallet-version "$WALLET_VERSION" --seconds 1800
```

**仅 MPC** 按分片锁定情况执行对应的命令。

```sh
wallet-owner wallet unlock "$WALLET" --node A --operation U-demo-1-A --seconds 1800
wallet-owner wallet unlock "$WALLET" --node B --operation U-demo-1-B --seconds 1800
```

再次运行 `wallet show`，确认所需钱包或分片均为 `UNLOCKED`。解锁中断后用原操作号重试。到期后再次解锁需使用新的操作号，Local HD 也要用新查询号重新读取钱包版本。

## 5. 给付款地址转入测试币并模拟

**Agent** 派生付款地址。再次使用业务键 `D1` 会取回同一次分配的地址。

```sh
wallet-cli --profile demo address derive --chain sepolia --wallet "$WALLET" \
  --business-key D1 --json
```

向返回的 `address` 转入足够支付金额和手续费的 **Sepolia 测试 ETH**。将对应的 `address_id` 填在下方。把 `RECIPIENT` 设置为第 2 步授权的另一个收款地址。

```sh
ADDRESS_ID='<address_id>'
RECIPIENT='<0x...>'
wallet-cli --profile demo balance --chain sepolia --wallet "$WALLET" \
  --address-id "$ADDRESS_ID" --json
```

余额以 wei 表示。转账金额为 100,000,000,000,000 wei，另需预留手续费。等待到账期间如果钱包解锁到期，请回到第 4 步。

```sh
wallet-cli --profile demo send native --chain sepolia --wallet "$WALLET" \
  --from-address-id "$ADDRESS_ID" --to "$RECIPIENT" --amount 0.0001 --dry-run --json
```

`SIMULATED` 表示 RPC 模拟成功。此时不会预留 Nonce，也不会广播交易。实际付款仍需通过策略和费用检查。

## 6. 核对付款计划，自主决定是否发送

准备好预留 Nonce 后再执行下方命令。`R9` 是本机请求记录中这笔付款的业务键。每笔独立付款使用不同的业务键。

```sh
wallet-cli --profile demo send native --chain sepolia --wallet "$WALLET" \
  --from-address-id "$ADDRESS_ID" --to "$RECIPIENT" --amount 0.0001 \
  --business-key R9 --json
```

确认状态为 `PREPARED`，逐项核对链、付款地址、收款地址、金额、Nonce、手续费上限和截止时间。下面的两个值必须取自同一份回复。有任何不符就先停下。

**执行下面的命令会授权签名，并可能把交易广播到公开的 Sepolia 网络。**

```sh
REQUEST_ID='<request_id>'
PLAN_HASH='<plan_hash>'
wallet-cli --profile demo tx confirm "$REQUEST_ID" --plan-hash "$PLAN_HASH" \
  --wallet "$WALLET" --chain sepolia --json
```

## 7. 查询状态和续办中断请求

先执行只读查询。

```sh
wallet-cli --profile demo tx status "$REQUEST_ID" --wallet "$WALLET" \
  --chain sepolia --chain-evidence --json
```

- `SIGNED` 表示已签名。`SUBMITTED` 表示 RPC 已收到交易。此时仍需核对付款结果。
- 查看 `agent_rpc_observation.state`。`EXECUTION_SUCCEEDED` 表示 Agent 查到执行成功的回执，`EXECUTION_FAILED` 表示执行失败。若为 `AWAITING_RECEIPT` 或 `UNVERIFIED`，稍后再查。
- 核对钱包端的结算结果时，查看 `transaction` 内的字段。要求 `execution_status` 为 `EXECUTED`，`finalized`、`nonce_finalized` 和 `receipt_success` 均为真，`recovery_required` 为假，且 `winner_hash` 与 `transaction_hash` 一致。模板将入块算作第一个确认，再等两个区块，仍有重组风险。

若忘记请求号，保留原请求库，通过业务键查询。超时或暂时查不到回执时，付款结果仍未确定。

```sh
wallet-cli --profile demo tx status --business-key R9 --wallet "$WALLET" \
  --chain sepolia --chain-evidence --json
```

若准备付款的回包丢失，按业务键查询时提示 `REQUEST_EVIDENCE_MISSING`，或确认后 MPC 仍在签名，**只续办原付款**。确认前，下方命令取回原计划。一旦已开始确认，就可能继续签名并广播。仅在你仍愿意付款时执行。

```sh
wallet-cli --profile demo tx resume --business-key R9 \
  --wallet "$WALLET" --chain sepolia --json
```

如果返回 `PREPARED`，按第 6 步核对本次取回的原计划。其他情况用原请求号再次查询状态。原付款结果不明时，切勿换业务键重新发起。

## 8. 锁定 Agent 并预览清理范围

关闭终端后，Agent 签名进程仍可能运行，同一账户下的其他程序也可能使用它。用完请主动锁定。以下两条清理命令仅预览变更。MPC 模式请在角色列表中加上 `b`。

```sh
wallet-cli --profile demo agent lock
python3 -B examples/docker-sepolia/cleanup.py list --dir "$LAB"
python3 -B examples/docker-sepolia/cleanup.py uninstall --dir "$LAB" --roles a agent owner
```

实际清理前请核对未决付款、备份和清单显示的路径。卸载保留持久化卷，永久擦除可能导致钱包数据无法恢复。确认步骤见[清理与备份选项](../examples/docker-sepolia/README.md)。
