# Agent CLI 与 Owner CLI

[English](../cli/README.md) · [首次安装和付款](getting-started.zh-CN.md) · [节点与签名流程](architecture.zh-CN.md) · [Owner 管理命令](owner-cli.zh-CN.md) · [密钥边界](security.zh-CN.md)

仅用于新建的测试钱包和测试资产。已通过向导完成安装、创建身份的用户可直接查看[付款流程](#用-w1-发起付款)。

## 构建与安装

Agent 和 Owner 两个客户端分别位于 [cli/agent/](../cli/agent/) 和 [cli/owner/](../cli/owner/)。使用 Node.js 24（开发版本见 .nvmrc）和 npm 10.5.0，从仓库根执行以下命令。

```sh
cd cli
npm ci
npm test
npm pack --workspace wallet-cli
npm install --prefix /path/to/consumer ./wallet-cli-0.1.1-testnet.1.tgz
/path/to/consumer/node_modules/.bin/wallet-cli --version
```

请把 `/path/to/consumer` 替换为实际安装路径。可以使用可执行文件的绝对路径，或将该目录下的 `node_modules/.bin` 加入 `PATH`。

Agent CLI 在打开请求日志时才加载 `node:sqlite`。早期 Node.js 24 会在加载时向标准错误写入 SQLite 实验性提示。脚本从标准输出读取版本或 JSON，标准错误保留诊断信息。`--help` 和 `--version` 不需要数据库。

两个客户端在构建时从 ethers 的公开子模块打包各自用到的 EVM 编码、交易解码或验签函数。安装包内的 `dist/ethers-notices.json` 列出实际进入该包的组件、版本及许可证原文。RPC 使用客户端自己的 HTTP 接口。

Owner 用 `wallet-owner` 管理节点、钱包和授权。Agent 用 `wallet-cli` 证明身份、查看预算和提交付款。两个客户端都按需运行，绑定时通过 A 交接申请。已解锁的 Agent 身份进程会持续工作，直至手动锁定或进程退出。

## 连接节点

- 在 A、B 本机用 `walletd owner-pin` 取得公开登记材料，通过独立渠道核对指纹。Owner 逐端登记，向两端分别投递配对授权。
- Agent 通过本机 Unix Socket 或专用双向 TLS 入口访问 A。Owner 使用本机 Admin 或按操作开放的 Owner HTTPS。换钥前先核对所有登记节点和已签命令的状态。

配置文件为 `$XDG_CONFIG_HOME/agent-wallet/config.json`，默认在 `~/.config/agent-wallet/`。应用目录权限 0700，文件权限 0600。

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

填入部署的 Agent 端点和 RPC 后，`wallet-cli status` 只探活 A，`wallet-cli config check --chain sepolia` 只检查选定 RPC 的链 ID。可在顶层指定 `expectedWalletId`，在链配置内指定 `defaultAddressId`。WSL2 使用发行版内的路径。

业务命令接受 `--json`，stdout 给一个带 `version` 的结果，stderr 给简短诊断。退出码 0 表示成功或已受理，2 表示用法或配置错误，1 表示明确失败，3 表示提交结果待核实。AI 应读取 `stage` 或 `error.code`，需要时检查 `error.walletd_code` 和 `error.next_action`。

## 一条命令使用多个 Agent 身份

只有一个身份时可照旧运行 `wallet-cli wallet list`。需要共用一条 CLI 时，先给原来的身份取名，再登记另一个已有身份。两者沿用各自的密钥、签名进程和交易记录，登记不会发起绑定或交易。

```sh
wallet-cli profile add personal
wallet-cli profile add business --data-home "$HOME/second-agent/data"
wallet-cli profile list
wallet-cli profile show business
wallet-cli --profile personal wallet list --json
wallet-cli --profile business wallet list --json
```

`--data-home` 填第二个身份的 XDG 数据根目录，下面应有 `agent-wallet/identity.json`。默认共用 A 和链配置。需要独立配置时，在登记时加 `--config-home /absolute/path`，其下放 `agent-wallet/config.json`。若要新建第二个身份，用 `wallet-cli profile add business` 代替上面的第二行，再执行 `wallet-cli --profile business agent init`，按下文完成单独的 Owner 绑定。

名称使用 1 至 48 个小写英文字母、数字、短横线或下划线，以字母或数字开头。第一个名称对应原数据目录。多身份时，每条业务命令和 `agent unlock/status/lock` 都要在命令前带 `--profile 名称`。漏选会返回 `error.code=PROFILE_REQUIRED` 和 `profiles` 名单，未知名称会返回 `PROFILE_NOT_FOUND`。恢复未完交易时继续用原 Profile 和原业务键。没有全局切换操作。Profile 方便选择身份，同一系统账户仍然可以使用其他 Profile。

## 给 AI 加载已安装的 Skill

使用 [Sepolia 向导](../examples/docker-sepolia/README.md) 安装后，在新会话运行 `wallet-cli profile list` 验证命令入口。需要在原节点新建钱包和身份时，使用向导的 [add-hd 或 add-mpc](../examples/docker-sepolia/README.md#在原节点上追加钱包)，无需提前执行 `profile add`。向导生成的启动脚本自带 Node 24 路径和该部署的配置、身份目录。若已有同名命令，使用向导打印的完整路径。加载 Skill 本身不会切换钱包。

`wallet-cli` 的 npm 包包含 `skills/agent-wallet/SKILL.md` 和它引用的操作、故障指南。以下使用安装到 `/path/to/consumer` 的包，在 macOS、Linux 和 WSL 的项目中将指南提供给 Codex。在目标项目根目录执行，已有同名 Skill 时先核对来源。

```sh
pkg=/path/to/consumer/node_modules/wallet-cli
mkdir -p .agents/skills
ln -s "$pkg/skills/agent-wallet" .agents/skills/agent-wallet
```

全局 npm 安装可将第一行改为 `pkg="$(npm root -g)/wallet-cli"`。希望按用户安装时，可将同一目录链接到 `~/.codex/skills/agent-wallet`。在宿主的新会话中可用 `$agent-wallet` 指定它。其他支持 Agent Skills 的宿主按其发现目录加载整个文件夹。Skill 随安装包更新。K1 保存在运行 Agent CLI 的机器上，使用权限取决于钱包绑定与策略。

## Agent 身份

在终端运行 `wallet-cli agent init --json`，输入两次本地口令。两次一致后才会保存新身份。以后用 `wallet-cli agent public --json` 输入原口令读取公开身份。请将以十六进制表示的 32 字节 `public_key` 和 `key_id` 交给 Owner [完成绑定](owner-cli.zh-CN.md#给-w1-正式绑定-k1)。

所有手动口令输入都无回显，包含 `agent public`、`agent unlock` 和签名时的口令提示。两次输入不一致会当场重输。若两次一致仍返回 `IDENTITY_UNLOCK_FAILED`，请核对所选 Profile 和创建该身份时设置的口令。重试不会替换原身份。自动化启动者可以将口令写入继承的专用管道，再以 `--passphrase-fd 3` 指定该描述符。FD 只读一份，接受一行 UTF-8 或以 EOF 结束的口令，长度 1 至 4096 字节。

身份文件为 `${XDG_DATA_HOME:-$HOME/.local/share}/agent-wallet/identity.json`，目录 0700、文件 0600。v1 固定 scrypt N=131072、r=8、p=1，16 字节随机 salt，AES-256-GCM 使用 12 字节新 IV 和 16 字节 tag。认证数据是 UTF-8 紧凑 JSON 数组，依次为用途 `agent-wallet/agent-identity`、版本 1、KDF 名和 N/r/p、salt、cipher 名、IV、公钥、Key ID。二进制字段均为小写十六进制。CLI 先校验 4096 字节的文件上限和固定参数，再解密 PKCS#8，重新计算公钥及协议 Key ID。首次创建时先同步私有临时文件，再排他发布。重复运行 init 会打开原身份。

口令保护磁盘上的密钥。同一系统账户下，能读取解锁进程内存的程序也可能取得 Agent 密钥。钱包签名仍由节点按 Owner 授权处理。

已配置 Agent Socket 或专用 HTTPS 且 K1 已登记后，解锁身份并检查可见钱包。用实际钱包 ID 代替 W1。若有多个身份，在每条命令的 `wallet-cli` 后加 `--profile 名称`。

```sh
wallet-cli agent unlock
wallet-cli agent status --json
wallet-cli wallet list --json
wallet-cli wallet show --wallet W1 --json
```

两条钱包查询命令各自向 A 取新挑战。可信草稿尚未生效时 list 返回空数组，未登记的 K1 会收到认证失败，A 尚未确认 B 的现行策略时返回 POLICY_SYNC_PENDING。

运行 `wallet-cli agent unlock` 后，本机签名进程持续工作，关闭终端后仍可用。用 `wallet-cli agent status --json` 查看状态。解锁返回 `locked=false`、`lifetime=until_locked_or_exit`，没有到期时间。能访问本机签名 Socket 的同账户程序均可使用该身份。结束使用时执行 `wallet-cli agent lock`。签名进程退出或机器重启后需重新解锁。W1 分片租约、策略有效期和交易期限继续独立生效。

`agent unlock` 不接受 `--ttl` 或 `--unattended`。

## 用 W1 发起付款

Owner 已绑定 K1、安装策略，并解锁 W1 所需节点后，先在终端解锁 Agent。以下示例使用 Sepolia 测试网和已授权的收款地址。把 W1 换成实际钱包 ID。配置了多个身份时，始终在 `wallet-cli` 后加 `--profile 名称`。请逐条执行。

```sh
wallet-cli agent unlock
wallet-cli address derive --wallet W1 --chain sepolia --business-key D1 --json
# 先向派生地址转入足够支付金额和 Gas 的测试 ETH。
# 把返回的 address_id 和 Owner 授权的收款地址填到下面两个变量。
ADDRESS_ID='<address_id>'
RECIPIENT='<recipient_address>'
wallet-cli balance --wallet W1 --chain sepolia --address-id "$ADDRESS_ID" --json
wallet-cli send native --wallet W1 --chain sepolia --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.0001 --business-key R9 --json
```

默认发送返回 `PREPARED` 计划，A 已分配 Nonce。只想模拟时，可在首次发送时加 `--dry-run`。**确认可触发签名和广播。** 核对收款人、金额、链、手续费与截止时间，仅在获准付款后，从同一份回复取以下两项。

```sh
REQUEST_ID='<request_id>'
PLAN_HASH='<plan_hash>'
wallet-cli tx confirm "$REQUEST_ID" --plan-hash "$PLAN_HASH" --wallet W1 --chain sepolia --json
```

只读查询时使用 `tx status`。

```sh
wallet-cli tx status "$REQUEST_ID" --wallet W1 --chain sepolia --chain-evidence --json
```

MPC 尚在签名或确认回包丢失时，只有在已获付款授权后才继续这笔付款。

```sh
wallet-cli tx resume --wallet W1 --chain sepolia --business-key R9 --json
```

`R9` 是调用方为这笔付款选定的业务键。A 会返回实际的 `request_id`（形如 `tx-…`）。用户确认付款后，将该回复的请求号与 64 位小写十六进制 `plan_hash` 一起交给 `tx confirm`。默认模式下，确认前 `tx resume` 只会取回原计划。已开始确认或启用了 `--auto-confirm` 时，续办可能继续签名、广播与上报。

广播后的 `SUBMITTED` 表示 RPC 已收到交易。Skill 默认在核对入块回执后报告执行结果并结束，钱包尚未结算时一并说明。ERC-20 还要核对对应的转账事件。短暂查询后仍无回执就报告已提交、待核实。Local HD 由 A、MPC 由 B 在后台结算。只有用户明确要求跟进最终结果时，AI 才持续等待并核对 `nonce_finalized`、`winner_hash` 和 `receipt_success`。会话用完可以执行 `wallet-cli agent lock`。

## 查 W1 的费用和预算

```sh
wallet-cli gas --chain sepolia --json
wallet-cli quota --wallet W1 --json
wallet-cli gas estimate native --wallet W1 --chain sepolia --from-address-id "$ADDRESS_ID" \
  --to "$RECIPIENT" --amount 0.0001 --json
```

`gas` 查 CLI 配置的 RPC；`gas estimate native|erc20|contract` 按实际来源、金额和 calldata 估算，返回区块、三项建议值和以 wei 表示的费用明细。Base 的总费用包含执行费、L1 数据费和适用的 operator fee；`native_outlay` 另计交易携带的原生币。两项查询均不占用 Nonce。`quota` 从 A 查询，按链查看 Owner 的三项上限、单笔和周期 Gas 预算以及剩余 Gas 额度。

默认发送请省略全部费用参数。要自己定价，在同一条发送命令中一起添加 `--gas-limit 30000 --max-fee-per-gas-wei 2000000000 --max-priority-fee-per-gas-wei 1000000000`。A 对三项原值做策略和链上校验，超限或不足会返回错误。已生成的旧计划用原业务键或请求号恢复。

ERC-20 使用 `send erc20` 并加 `--token`，金额按策略声明的 Token 精度输入。受信合约使用 `contract send --contract … --amount 0 --calldata 0x…`，使用与原生转账相同的来源地址、业务键和费用参数。三种发送命令都支持 `--dry-run` 做 RPC 模拟。明确允许自动付款的调用可在首次发送时加 `--auto-confirm`，CLI 核对计划后直接确认并推进广播。`--prepare-only` 仍可用，行为与新默认一致。

## 中止、加速和链上取消

Owner 编制新的付款绑定时，同时具备准备和确认权限的 K1 默认可以在钱包 Gas 额度内取消自己发起的交易。要改为每笔由 Owner 签 Grant，在编制清单时加上 `--require-cancel-grant`，再按原有流程签发并安装。

```sh
wallet-owner policy compile W1 --local A --spec POLICY.json --manifest W1.b64 --require-cancel-grant
```

以下 `REQUEST_ID` 使用 A 返回的原请求号。签前中止只需 `wallet-cli tx cancel "$REQUEST_ID" --json`。已签付款的加速和链上取消各自生成一个新计划。**以下三种操作只选一种。**

```sh
wallet-cli tx speedup "$REQUEST_ID" --idempotency-key faster-R9 --json
```

默认付款绑定可以这样取消。

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --idempotency-key cancel-R9 --json
```

Owner 选择逐笔 Grant 时，用授权 ID 和摘要取消。

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --grant-id "$GRANT_ID" --grant-hash "$GRANT_HASH" --idempotency-key cancel-R9 --json
```

选定一种操作后，用其响应中的新请求号与新摘要执行 `wallet-cli tx confirm "$NEW_REQUEST_ID" --plan-hash "$NEW_PLAN_HASH" --json`。丢失准备回包可按原幂等键执行 `tx resume --business-key`。广播后通过 `tx reconcile` 核对实际赢家。Grant 引用由 Owner 提供。[协议与验收](../cli/agent/skills/agent-wallet/references/recovery.md)

## Agent 从 Mac 经双向 TLS 连接 A

A 的 local 配置支持 `agent_https_listen_address`、`agent_https_certificate_file`、`agent_https_private_key_file` 和必填的 `agent_https_client_ca_file`。在 Mac 的 Agent 配置中用 `agentHttps` 替换 `agentSocket`，例如 `{"url":"https://a.example:9445","caFile":"/absolute/ca.pem","certificateFile":"/absolute/client.pem","privateKeyFile":"/absolute/client.key"}`。私钥文件权限 0600。CLI 核验服务器地址和 CA，A 核验客户端证书。绑定和发现挑战绑定到同一客户端证书。付款命令继续由 Agent 本地签名，广播使用所选链的 rpcUrl。

两个 CLI 的提示、状态摘要和错误说明统一使用英文。终端时间以本机时区显示，带有时区标识。脚本请使用 `--json` 读取完整结果，按字段和错误码判断状态。重定向 Owner 初始化申请仍输出原始文件格式。绑定等待提示使用标准错误。AI 查询付款时使用原请求号，只有收到付款授权后才执行续办。

手动查看时省略 `--json`。例如 `wallet-cli profile list` 逐行列出所有身份及总数，`wallet-cli --profile personal wallet list` 显示该身份可见的钱包和网络，`wallet-cli --profile personal quota --wallet W1` 按链显示可用并发名额、剩余笔数和各项额度。需要原始字段时加 `--json`，直接在终端查看会自动缩进，管道和重定向保持单行 JSON。

## 离线保存恢复密钥

在 Owner 电脑上加载部署环境，选一个未使用的文件名。下面的路径仅作示例。请将加密文件转存到离线介质，与独立的备份口令分开保管。导出不会停用 Owner，不会将恢复密钥发给 S 或打印到屏幕。

```sh
wallet-owner recovery-keys export --archive "$HOME/wallet-recovery-01.bin"
wallet-owner recovery-keys check --archive "$HOME/wallet-recovery-01.bin"
```

**备份口令不能与 Owner 身份口令相同。** 交互导出时，若口令相同或两次输入不一致，CLI 会提示原因，只重新询问备份口令。确认通过后才会写入文件。自动化可通过独立的 `--archive-fd` 提供备份口令，Owner 口令仍走 `--passphrase-fd`。两者相同时命令返回 `SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED`，不等待终端输入。

文件包含当前 Owner 库内所有已保存的 MPC、Local HD 恢复密钥。每次新建钱包或产生新密钥后用新文件名再次导出。校验会列出本机缺少的数量和包中未包含的本机密钥数量。输出的 SHA-256 用于核对拷贝。

换机前先导出并校验密钥包，再执行既有 Owner 交接。交接会停用旧 Owner，交接包不含恢复密钥。新机恢复同一 Owner 身份后执行以下命令，重复导入只补缺失记录，任一记录冲突都会回滚。轮换 Owner 身份后要重新导出并校验。

```sh
wallet-owner recovery-keys import --archive "$HOME/wallet-recovery-01.bin"
wallet-owner recovery-keys check --archive "$HOME/wallet-recovery-01.bin"
```

**恢复密钥包不含 Owner 私钥、钱包密码、任务记录或分片备份。** 请另行保全 Owner 库及其口令、节点登记和对应的加密恢复包。仅凭恢复密钥包无法在空白电脑上重建 Owner。
