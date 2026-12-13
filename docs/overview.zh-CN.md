# Agent Wallet

[English](../README.md) · [第一笔付款](getting-started.zh-CN.md) · [系统架构](architecture.zh-CN.md) · [安全说明](security.zh-CN.md) · [文档目录](README.md) · [参与开发](../CONTRIBUTING.md)

Agent Wallet 是一套可自托管的 EVM 钱包。Owner 决定 **Agent 能付给谁、能用哪些资产、最多能花多少钱**。Agent 用独立身份申请付款，钱包节点在你控制的设备上检查策略并完成签名。

> **实验版本，仅限测试资产。** 本版本未提供独立第三方安全审计报告。首版只支持全新安装。请使用空数据目录和新钱包，勿导入有资产的助记词、挂载旧数据库或使用主网资金。
>
> **内存中的明文密钥风险。** 钱包解锁期间，能读取节点进程内存的程序可能取得明文密钥材料。请缩短解锁时间，并将 MPC 节点 A、B 部署在分别管理的主机上。[查看安全架构](security-architecture.zh-CN.md#运行时内存)

## 一笔付款如何完成

例如，你允许 Agent 向指定收款地址支付 Sepolia ETH，单笔最多 **0.001 ETH**，滚动 24 小时累计最多 **0.005 ETH**。使用 [Sepolia 模板](docker-sepolia.zh-CN.md) 就可以按这个规则尝试一笔 0.0001 ETH 的付款。

1. **Owner 授权**。绑定 Agent，确认收款地址和额度，限时解锁钱包。
2. **Agent 准备付款**。钱包返回包含收款地址、金额、Nonce、手续费上限、截止时间和计划哈希的交易计划。
3. **钱包检查并签名**。确认计划后，节点复核授权、预占额度，再签署交易。双节点模式还需要策略节点独立核验。
4. **Agent CLI 广播**。客户端核对已签交易并广播。钱包根据链上证据结算额度。

如果中途断线，先按原请求查询。换一个业务键重试可能造成第二笔付款。[查看中断处理方法](architecture.zh-CN.md)

## 选择签名模式

| | Local HD 单节点 | 2-of-2 MPC 双节点 |
| --- | --- | --- |
| 部署 | 本地节点 A | 本地节点 A 和策略节点 B |
| 密钥存放 | A 加密保存种子 | A、B 分别加密保存自己的分片 |
| 策略与额度账本 | A 负责 | B 负责 |
| 使用条件 | 只需维护和保护一台节点 | 签名需要两端在线，部署到不同主机有助于隔离风险 |

可选的备份节点 S 保存加密恢复包，没有交易签名权限。[备份与恢复](recovery.zh-CN.md)

## 快速开始

在 macOS 或 Linux 上准备 Git、Python 3.8+、OpenSSL、Node.js 24、npm 和 Docker。请使用 Git 克隆仓库，安装向导需要读取提交号。向导会构建节点并安装两个客户端。输入口令前，请先阅读[安装指南](getting-started.zh-CN.md)。

```sh
git clone https://github.com/crazycat-QAQ/agent-wallet.git
cd agent-wallet
python3 -B examples/docker-sepolia/setup.py --help
```

**[新建钱包并模拟第一笔付款 →](getting-started.zh-CN.md)**

指南使用独立的演示身份。只体验流程时，完成模拟后即可停止。继续确认付款可能触发签名和广播。

完成安装后，可以先只读查询钱包，再从返回结果里取出钱包 ID，填入 `WALLET` 查询额度。

```sh
wallet-cli --profile demo wallet list --json
WALLET='<wallet_id>'
wallet-cli --profile demo quota --wallet "$WALLET" --json
```

客户端还支持 ERC-20 转账、授权范围内的合约调用、查询交易状态、加速和取消。实际可用操作由当前策略和钱包状态决定。

## 接入 AI Agent

使用 `wallet-cli` 的 `--json` 参数获取结构化结果。付款重试时沿用原身份、原请求日志和原业务键。`tx status` 只读查询，**开始确认后，`tx resume` 可能继续广播**。

[随包提供的 Agent Skill](../cli/agent/skills/agent-wallet/SKILL.md) 包含[操作示例](../cli/agent/skills/agent-wallet/references/operations.md)和[异常处理](../cli/agent/skills/agent-wallet/references/recovery.md)。关闭终端后 Agent 身份仍可能处于解锁状态，用完后执行 `wallet-cli --profile demo agent lock`。

## 从源码构建

使用 Go 1.26.12、Node.js 24 和 npm。下面的检查无需创建钱包、配置 RPC 或领取测试币。

```sh
make build
./walletd/bin/walletd version
(cd cli && npm ci && npm test)
```

| 目录 | 内容 |
| --- | --- |
| [walletd](../walletd/) | Go 服务、策略、签名、存储与恢复 |
| [cli](../cli/) | Agent 和 Owner 的 TypeScript 客户端 |
| [protocol](../protocol/) | 签名消息格式和公开互操作测试向量 |
| [examples/docker-sepolia](../examples/docker-sepolia/) | 安装向导、策略模板与清理工具 |
| [docs](README.md) | 使用指南与技术参考 |

测试方法见[开发指南](../CONTRIBUTING.md)。报告安全问题前请阅读[安全说明](security.zh-CN.md)。

## 许可证

原创代码和文档使用 [Apache-2.0](../LICENSE)。随附依赖的许可信息见[第三方声明](../walletd/THIRD_PARTY_NOTICES.md)和[依赖说明](../walletd/DEPENDENCIES.md)。
