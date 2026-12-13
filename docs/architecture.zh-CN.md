# Agent Wallet 如何签署一笔付款

[项目概览](overview.zh-CN.md) · [安全架构](security-architecture.zh-CN.md) · [English](architecture.md)

**Owner** 决定 Agent 可以如何使用钱包。**Agent** 用自己的身份密钥签署请求。**钱包节点**执行策略检查并生成交易签名。**Agent CLI** 核对已签交易，随后向链上广播。

## 各方职责与数据存放

```mermaid
flowchart LR
    O["Owner · wallet-owner"]
    C["Agent · wallet-cli"]
    A["A · Local 钱包节点"]
    B["B · Policy 策略节点"]
    S["S · 可选备份节点"]
    R["EVM RPC"]
    O -->|签名管理命令| A
    O -->|MPC 管理命令| B
    C -->|签名请求| A
    A -->|计划、状态、已签交易| C
    A <-->|双向 TLS 保护的 MPC 通信| B
    A -->|读取链上证据| R
    B -->|读取链上证据| R
    C -->|广播和查询| R
    A -.->|加密备份| S
    B -.->|加密备份| S
```

公开版 v1 适用于全新安装。请为每个节点初始化独立的数据目录。每个节点有自己的 SQLite 数据库。CLI 和节点可为同一条链配置不同的 RPC 地址。A 分开提供 Agent 和 Owner 接口，支持本机套接字和显式配置的 HTTPS 路由。远程 Agent 还需使用客户端证书。

| | Local HD | MPC 2-of-2 |
| --- | --- | --- |
| 签名材料 | A 加密保存种子，在本地派生签名密钥。 | A、B 共同建钥，各自加密保存本方 CMP 份额及协议数据。签名需要两端参与。 |
| 策略与额度 | A 核验 Owner 策略并维护额度账本。 | B 保存权威策略和额度账本。A 验证策略签名，保存策略副本和 B 的回执。 |
| 恢复 | Owner 保管种子备份和所需的附加口令。 | 两端分别备份本方份额。两把恢复密钥应分开保管。同一代的两份备份解密后即可配合签名。 |

可选的 **S** 保存加密恢复包并签发回执，不参与交易签名。Agent CLI 在本机[请求日志](../cli/agent/src/state/requests.ts)中保存付款意图、签名请求、回执和广播记录。请保护该日志，并限制其他进程访问已解锁 Agent 的签名套接字。

## 用 W1 在 Base 转账

这是离线流程示例。实际演练请使用测试网和原 Agent 身份配置。

假设 Owner 已将 Agent 绑定到 **W1**，允许向目标地址付款，并已解锁所需节点。Agent 要转 **0.05 ETH**。**R9** 是 CLI 为这笔付款使用的业务键。A 另行返回实际的 `request_id`，本例中分配的 **Nonce 为 9**。

1. **准备计划。** CLI 把签过名的付款意图发给 A。A 核对钱包、网络和费用规则，分配 Nonce 并保存计划。默认发送命令返回 `PREPARED`。确认前核对收款人、金额、链、费用和截止时间。
2. **确认计划。** CLI 将传入的 `plan_hash` 与已保存的计划核对，再签署确认请求。普通 MPC 付款由 A 保存确认并安排后台签名。HTTP 202 只表示这一步已完成。
3. **预占额度并签名。** Local HD 由 A 预占额度，在签名前把可能支出的金额计入钱包限额。MPC 由 B 独立核验 Agent 的两份签名、策略、计划和费用。B 预占额度，向 A 返回签名回执。双方联合签名时，B 在发出最后一份签名材料前把可能支出的金额计入钱包限额并保存记录。A 验证结果，加密保存可供再次取回同一份已签交易的材料。
4. **广播。** 任务进入 `SIGNED` 后，获准的 CLI 从 A 取回已签交易，核对发送人、交易字段和哈希，再调用 `eth_sendRawTransaction`，并向 A 上报结果。拿到这些已签字节的人都可以广播。
5. **结算。** `SUBMITTED` 表示 CLI 通过 RPC 观察到交易已提交。Local HD 由 A、MPC 由 B 核实链上证据后结算额度。确认最终结果时，查看 `nonce_finalized`、`winner_hash` 和 `receipt_success`。最终占用 Nonce 9 的可能是一笔替换交易。

## 断线、补取与拒签

| 情况 | 处理方式 |
| --- | --- |
| 准备或确认回包丢失 | 用原身份配置、请求日志、钱包、链和业务键执行 `wallet-cli --profile NAME tx resume --wallet "$WALLET" --chain "$CHAIN" --business-key R9`。默认模式下，尚未发起确认时只取回计划。若已开始确认，或此前指定过 `--auto-confirm`，续办可以推进签名和广播。只想查询时用 `tx status`。 |
| A、B 在签名中断线 | A 按原请求和原会话核对 B 的回执，尝试补取可恢复的结果。如果签名可能已经产生、结果仍无法确定，额度继续锁定。保留原请求号，切勿因超时而另发一笔付款。 |
| 广播后 RPC 未返回 | 先按交易哈希查询。显式执行 `tx rebroadcast` 会使用相同的已签字节。加速和链上取消另需经过授权的新计划，沿用同一个 Nonce。 |
| 节点拒签 | 策略不允许该收款人，或可用额度不足时，节点会拒绝签名。查看错误和任务现状。钱包租约过期需要 Owner 重新解锁，策略变更需要 Owner 批准。仅丢失回包无须重新授权。 |

## 代码入口

- [Agent 付款与续办](../cli/agent/src/commands/payment.ts) · [交易核验与广播](../cli/agent/src/commands/broadcast.ts) · [Owner CLI](../cli/owner/src/) · [协议测试向量](../protocol/)
- [交易路由](../walletd/internal/adapters/api/local/transactions.go) · [准备与确认](../walletd/internal/application/management/transactions.go) · [Local HD 签名](../walletd/internal/application/signing/local_hd.go)
- [B 预占额度](../walletd/internal/application/pairing/signing_reserve.go) · [签名前的最终检查](../walletd/internal/application/pairing/signing_gate.go) · [A 补取原结果](../walletd/internal/application/pairing/sign_result_recovery.go) · [链上对账](../walletd/internal/application/reconciliation/)

上述流程适用于 EVM Type 2 原生币转账、ERC-20 转账和策略允许的合约调用。具体能力取决于已配置的[网络与费用规则](../walletd/internal/domain/evm/network.go)、RPC 能力和 Owner 策略。文中以 Base 为例。
