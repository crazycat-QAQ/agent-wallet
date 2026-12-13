# Owner Policy Manifest v1

2026-10-28。此目录是 Policy Manifest 字段、字节格式和公开参考向量的主要来源；本格式与[共享 v1 的 Owner Command/Agent Request 封套](../v1/README.md)分别编码。旧封套不接受 Policy Domain，旧向量不变。

## 编码与签名

- 采用既有 length-first Canonical CBOR：固定正整数 Map Key、最短整数/长度、定长容器；未知/重复字段、乱序、Tag、浮点、类型别名、尾部项全部拒绝。
- 所有字段必填，包括 false、0、全零前序 Hash 和空列表。列表编码为数组，空数组为 `0x80`，不接受 null。解码后重建完整 Schema 并比较准确字节，不修复输入。
- Domain 固定为 `agent-wallet/policy-manifest/v1`，Algorithm 固定 `ed25519`；Manifest/Rules Version 都为 1。
- `RulesHash = SHA256(ASCII("agent-wallet/policy-rules/v1") || CanonicalCBOR(Rules))`。
- `ManifestHash = SHA256(ASCII("agent-wallet/policy-manifest/v1") || CanonicalCBOR(Manifest))`。两式均沿用身份 v1 的**无分隔符**规则，不套用 EVM Plan 的 NUL 规则。Manifest 自身不包含 ManifestHash，避免自引用；它包含完整 Rules 及重新计算的 RulesHash。
- Owner 使用普通 Ed25519 对准确的 32 字节 ManifestHash 签名；不是 Ed25519ph，也不是直接对 CBOR 签名。walletd 只验签，没有 Owner 私钥入口。
- Signed Map 固定 `{1: Manifest, 2: ManifestHash(bstr32), 3: OwnerSignature(bstr64)}`。解码重算 ManifestHash/RulesHash，但签名数学验证由独立适配器完成。
- 最大编码 256 KiB；继承最大嵌套 16、单数组 1024、单 Map 128 对的 CBOR 防御限制。业务列表还有更严格的下述上限。旧身份 Codec 仍为 64 KiB。

## Manifest Map

| Key | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | Domain | 上述固定文本 |
| 2 | ManifestVersion | uint，固定 1 |
| 3 | Environment | 既有 ASCII token，1～64 字节 |
| 4 | InstanceID | 原授权实例 ID，转发时保持 |
| 5 | WalletID | 准确钱包 ID |
| 6 | KeyRef | 准确密钥引用 |
| 7 | PolicyVersion | uint，1～2^63−1 |
| 8 | PreviousPolicyHash | bstr32，且仅第 1 版为全零 |
| 9 | Algorithm | 固定 ed25519 |
| 10 | OwnerCredentialVersion | uint，1～2^63−1 |
| 11 | OwnerKeyID | bstr32，既有 Ed25519 Key ID 算法 |
| 12 | AgentBinding | 下表，恰好一个指定 Agent |
| 13 | NotBefore | Unix 毫秒 uint，正数，含起点 |
| 14 | ExpiresAt | Unix 毫秒 uint，大于 NotBefore，不含终点；最大 253402300799999 |
| 15 | RulesHash | bstr32，必须与字段 16 重算一致 |
| 16 | Rules | 完整明确类型的规则 Map |

ID/KeyRef 使用既有最长 128 字节 ASCII token；不 trim、不进行大小写或 Unicode 归一化。Environment、Instance、Wallet、KeyRef 都进入 Owner 签名。转发验证仍需后续可信 Peer/Wallet Binding 确认原授权信任根，不将网络发送者当作 Owner。

## AgentBinding Map

| Key | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | AgentID | 有界 token |
| 2 | AgentPublicKey | bstr32，验签阶段检查规范非零素数阶 Ed25519 点 |
| 3 | AgentKeyID | bstr32，必须与公钥重算一致 |
| 4 | CredentialVersion | uint，1～2^63−1 |
| 5 | BindingVersion | uint，1～2^63−1，Wallet 内全局绑定代数 |
| 6 | Status | ACTIVE、SUSPENDED 或 REVOKED |
| 7 | Scopes | 1～16 个已定义的 Agent Action，按 ASCII 严格递增且不重复 |

Owner 与 Agent Key ID 必须不同。未知 Action、Owner/Device/Recovery Scope 拒绝；单 Manifest 不提供第二个 Agent 或 wildcard。SUSPENDED/REVOKED 保留被停用绑定的身份，验证签名并不恢复其权限。此处只验证声明。与已登记 Agent 的连续性及首次登记、轮换、撤销见[绑定管理](../../../walletd/internal/application/policy/agent_binding.go)。

## Rules Map

| Key | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | RulesVersion | uint，固定 1 |
| 2 | Window | rolling_24h 或 utc_day |
| 3 | TransactionCount | uint，0～2^63−1，Wallet 跨链、跨操作共用周期次数上限 |
| 4 | CountReverted | bool，Finalized Revert 是否结算次数 |
| 5 | Rate | `{1: WindowSeconds(uint 1..86400), 2: MaxRequests(uint 0..2^63−1)}`，Wallet 共用请求速率上限 |
| 6 | EVM | 0～8 个 EVM 规则 Map，按规范 ChainID 文本的 ASCII 顺序严格递增 |

`utc_day` 固定 UTC 的自然日；`rolling_24h` 是滚动 24 小时。没有宿主时区默认值。周期/速率次数为 0 表示拒绝，不是无限额；空 EVM 列表不授予任何链能力。以后增加链家族需新的明确分支和校验，不能把未知 Namespace 当 EVM 或忽略。

## 每条 EVM 规则 Map

| Key | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | ChainNamespace | 固定 eip155 |
| 2 | ChainID | 规范正 uint256 十进制文本 |
| 3 | ProfileID | 固定 evm/eip1559/v1 |
| 4 | ProfileRulesVersion | uint，固定 1；转换前检查，防止截断 |
| 5 | AllowNativeTransfer | bool，仅普通 Native Transfer 开关 |
| 6 | Recipients | 0～128 个 bstr20，普通 Transfer 收款白名单 |
| 7 | DeniedRecipients | 0～128 个 bstr20，普通 Transfer 收款黑名单，拒绝优先 |
| 8 | Tokens | 0～64 个 Token Map |
| 9 | TrustedCalls | 0～64 个独立 Trusted Map |
| 10 | NativeMetadata | Metadata Map |
| 11 | NativeValue | AmountLimit Map，三种操作共用外层 Value 上限 |
| 12 | Fees | `{1: MaxGasLimit(正 uint64), 2: MaxFeePerGas(bstr32), 3: MaxPriorityFeePerGas(bstr32)}` |
| 13 | GasBudget | AmountLimit Map，单位为链原生币最小单位，和 Value 分开 |
| 14 | MaxOutstanding | uint，1～2^63−1，当前链同钱包的不同 Nonce 槽上限 |
| 15 | MaxVariantsPerNonce | uint，1～2^63−1，包括原始变体 |

金额/费用为大端 bstr32，显式零与缺失不同；不经过浮点或显示小数。地址为准确 bstr20，同一地址在不同完整 Chain Selection 下分别绑定。地址列表按原始字节严格递增；Tokens/TrustedCalls 分别按合约地址排序，重复拒绝。输入列表不被自动排序，空列表没有隐式 wildcard。

- AmountLimit 固定 `{1: PerTransaction(bstr32), 2: PerWindow(bstr32)}`；单笔不得大于周期，0 限额有效。
- Metadata 固定 `{1: Decimals(uint 0..255), 2: Version(uint 1..2^63−1)}`；转换前检查 Decimals。金额始终使用最小单位，元数据代数也进入签名。
- Token 固定 `{1: Contract(bstr20), 2: Metadata, 3: AmountLimit}`。
- Trusted 固定 `{1: Contract(bstr20), 2: Methods("all_methods"), 3: Accounting("outer_transaction_only")}`。普通 Token/Recipient 条目不授予受信能力；此处没有 Selector、ABI、参数或内部资产零支出声明。每个条目由所属完整链身份、Manifest 的 Wallet/Agent 共同限定。
- Priority Fee 不得超过 Max Fee；最大 Gas×Fee 及单笔 NativeValue+最大 Gas 费不得溢出 uint256。GasBudget 是额外原生币费用预算，后续 PolicyEngine 同时检查这些上限。
- Native Transfer 金额与外层 Native Value 是同一维度，仅占用一次；Token 的 Amount 与原生费用不相加；受信调用内部 Token/Allowance 影响不归为零。跨操作共用本链 Value/Gas/Outstanding，次数/速率由 Wallet 共用。
- 本项固定声明，不做 PolicyEngine、Quota、Nonce 分配或链状态检查。额度窗口切换不能释放仍可执行 Exposure；绑定轮换不能重置既有账本。

## 验签、版本链与时间

数学验签只接收可信查表得到的 Owner 公钥，不能取 Manifest 中 Agent 公钥作为信任根。应用层要求当前 ACTIVE Owner 的 KeyID/代数与 Scope 对应，检查 `[NotBefore, ExpiresAt)`，验证前后复查时间和 Context。

可信 Head 包含相同 Scope、当前 Version/Hash；确认空历史才可使用 `0 + 零 Hash`。首条必须为 1，后续严格增加 1 且 PreviousHash 指向当前 Hash。相同版本且相同内容 Hash 返回 unchanged；分叉、跳号、断链、回退或计数溢出拒绝。unchanged 仅用于识别精确重试，不允许重复业务副作用。

Verifier 的输出不是持久化授权。[激活流程](../../../walletd/internal/application/policy/activation.go)在事务中重查当前 Owner、Head、钱包密钥及 Agent 绑定，并执行 CAS；读失败不能当作空历史。不提供灾难后完整旧数据库快照的防回滚能力。

## 独立答案

`vectors.json` 有六组完整输入、CBOR、RulesHash、ManifestHash、Owner Signature 和 Signed CBOR，来自独立 Python 标准库参考编码/SHA-256 与 OpenSSL 普通 Ed25519；不调用 Go/fxamacker。使用 RFC 8032 第 7.1 节的公开测试 Owner/Agent，不含真实账户资料。

覆盖三种操作、移除受信授权、撤销/空规则、准确后继链、多链相同地址及超过 2^53 的计数/uint256 边界。JSON 所有协议整数为十进制字符串，二进制为 hex；这只是测试输入表达，不是 HTTP Schema。Go 测试从同一输入构造值，分别核对编码、解码、两个 Hash 和签名。

`vectors.json` SHA-256：`db2a54ceeef45b8fbce0cb6ded8fff9038da62e54f5e9966e0b9a4ad73ae8ba9`。

```sh
python3 -B protocol/testdata/policy-manifest-v1/reference_verify.py
```

默认只读；`--write` 仅用于首次建立审查过的新答案，不能作为测试失败后的修复手段。旧 `protocol/testdata/v1` 向量和 Domain sentinel 保持原字节。

## Agent 绑定变更与持有证明

2026-10-29。绑定管理复用 `agent_credentials`、单 Active 唯一索引及凭据/绑定版本，不增加第二份权限表、不改变上述 Manifest 字节格式。

| 变更 | CredentialVersion | Wallet 全局 BindingVersion | 原凭据行 CAS | Agent 持有证明 |
| --- | --- | --- | --- | --- |
| 首次登记 Enroll | 1 | 1 | 新 CANDIDATE v1 → ACTIVE v2 | 必须 |
| 更换 AgentID Replace | 目标 Agent 自己的历史最大代数 +1，无历史则 1 | 钱包历史最大值 +1 | 旧代撤销；新代 v1 → v2 | 必须 |
| 同 Agent 换钥/Scope Rotate | 原代数 +1 | 钱包历史最大值 +1 | 旧代撤销；新代 v1 → v2 | 必须 |
| 暂停 Suspend | 保持 | 保持 | +1 | 不需要 |
| 恢复 Resume | 保持，只允许 SUSPENDED → ACTIVE | 保持 | +1 | 必须 |
| 撤销 Revoke | 保持 | 保持 | +1 | 不需要 |
| 保留/精确重试 Keep | 保持 | 保持 | 不写 | 可省略；若携带则必须仍有效且匹配 |

没有 ACTIVE 行不等于没有历史。撤销代不能直接恢复，重新使用同 AgentID 必须使用下一凭据代和钱包下一绑定版本；已换掉/撤销的旧公钥不得回用。当前仍有效的同一公钥可用于 Owner 明确签署的 Scope 新代；完全没有变化的空轮换拒绝。跨 Agent/Wallet/身份角色使用旧公钥继续由 SQLite 约束拒绝。

所有变更都需要当前 Owner 签名的新策略版本，唯有完整相同策略的精确重试可 unchanged。已存在策略时，权威 Current Manifest 的 Hash/版本/Scope 必须与可信 Head 一致，其 AgentID、公钥、Scope、状态及两种版本也必须匹配当前 Registry；任何漂移均拒绝。Prepare 不写数据库，Apply 只参与调用方事务，返回未提交结果。凭据变更要求钱包处于 LOCKED，并保持 LOCKED；事务外撤销租约/排空、策略保存、Replay 和统一 COMMIT 由策略激活流程负责。

### 短时 Agent 持有证明

使用[共享 v1](../v1/README.md) 的原始 `SignedAgentRequest` / `AgentRequest` 编码和 Ed25519 规则；不增加算法或新任意签名入口。所有原字段必填，准确值为：

| 字段 | 必须等于 |
| --- | --- |
| Header.APIVersion / Domain / Algorithm | 1 / agent-wallet/agent-request/v1 / ed25519 |
| Header.Environment / Resource | Manifest 的原 Scope，ResourceKind=wallet |
| Header.KeyID / CredentialVersion / AgentID | Manifest 的目标 Agent KeyID / CredentialVersion / AgentID |
| Header.BodyType | agent.binding.v1 |
| Header.BodyHash | 由可信 Codec 重算的 ManifestHash，原始 bstr32 |
| Request.RequestID / Replay.MessageID | ManifestHash 的 64 字节小写 hex 文本 |
| Request.IdempotencyKey / Replay.SessionID | policy-agent-binding-v1 |
| Replay.Sequence | 1 |
| Replay.IssuedAt / Expiry | Unix 毫秒，处于 Manifest 有效期内，正窗口且最长 900000 毫秒 |

Agent 使用目标公钥对应私钥签名。验证时 `IssuedAt <= now < Expiry`，不允许未来时间宽限；验签/写入之后再次核对时效、时钟方向和 Context。完整 ManifestHash 已绑定 BindingVersion、所有规则及 Owner/Policy 版本，证明不能移到另一个钱包、目标 Agent、Scope、额度或策略后继。

这个证明只表明目标私钥持有权，不能替代 Owner 签名，不能用于普通 API：`agent.binding` 未登记为 APIAction，已有 APIAuthorizer 会拒绝其 BodyType 被用于 wallet.read、transaction.prepare/confirm 或任何 Owner 动作。暂停/撤销由 Owner 完成，不需要被撤销 Agent 配合；这些操作拒绝多余证明。

### 独立证明向量

`binding_proofs.json` 包含三组原始消息/Hash/签名/完整封套（基础 Manifest、后继、大整数边界），使用既有 Python 身份 CBOR 参考编码、独立字段映射/SHA-256 和 OpenSSL Ed25519。Agent 为 RFC 8032 公开样例，原 `vectors.json` 与共享 v1 语料不变。

SHA-256：`b841196e0c0fb31db13971170e13d6569bcb83e350dd76560fb613cdc20115bb`。

```sh
python3 -B protocol/testdata/policy-manifest-v1/binding_reference_verify.py
```

默认只读；Go 分别核对构造、编码、Hash、签名和解码。它们证明公开格式/密码运算一致，不表示策略已经激活或 Runtime 撤销屏障已经接通。

## 策略激活与核对

2026-10-29。新增两个固定 Owner Command Body；原 Manifest、Owner/Agent 封套、签名算法和 Hash 公式不变。Owner 继续在独立客户端签名，walletd 不接收 Owner 私钥。

### 激活 Body

OwnerCommand 的 Domain 固定 owner-command/v1，BodyType=policy.write.v1，Resource 为准确 Wallet，Environment 与 Manifest 相同，KeyID/凭据代数匹配当前 Owner 和 Manifest。RequestID 必须等于下面的 OperationID，完整命令继续使用 Owner 序号/前序 Hash 及幂等链。

| Key | 内容 | 类型 |
| --- | --- | --- |
| 1 | Version | uint，固定 1 |
| 2 | Environment | Scope 的有界 token |
| 3 | InstanceID | Scope 的原授权实例 |
| 4 | WalletID | Scope 的钱包 |
| 5 | KeyRef | Scope 的密钥引用，服务端还要解析真实归属 |
| 6 | OperationID | 此次 Owner 操作 ID |
| 7 | ManifestHash | 完整规范 Manifest 的 bstr32 Hash |
| 8 | PossessionHash | bstr32；未提供 Agent 证明时明确全零 |

`PossessionHash = SHA256(ASCII("agent-wallet/policy-agent-possession-proof/v1") || CanonicalCBOR(SignedAgentRequest))`。它承诺准确的目标证明及其签名；服务端从完整证明重算，不能直接信任客户端上传摘要。

`BodyHash = SHA256(ASCII("agent-wallet/policy-activation-body/v1") || CanonicalCBOR(Body))`，无额外分隔符。OwnerCommand.Header.BodyHash 必须一致。Manifest 自身的 Owner Signature 也单独验证，两份证明不能互相替代。

### 核对 Body

使用当前 Owner 新签署的 OwnerCommand，BodyType=policy.activation.resolve.v1，钱包 Scope 不变。它只核对目标操作，不执行新的策略变更或自动解锁。

| Key | 内容 | 类型 |
| --- | --- | --- |
| 1 | Version | uint，固定 1 |
| 2～5 | Environment / InstanceID / WalletID / KeyRef | 同上 |
| 6 | OperationID | 本次新查询 ID |
| 7 | TargetOperationID | 原激活操作 ID，不能等于查询 ID |
| 8 | TargetBodyHash | 原激活 BodyHash，bstr32 非零 |

`BodyHash = SHA256(ASCII("agent-wallet/policy-activation-resolution/v1") || CanonicalCBOR(Body))`。Body/域分离规则固定，不与 credential.rotation.resolve 或 policy.write 交换。当前 Owner 身份/Action/资源、命令序号和 Replay 均需正常验证。

### 生效与恢复语义

服务端从实际根记录解析 KeyRef/RootIdentityHash，再读取权威 Policy/Head；当前策略、激活回执和 Registry 的 Agent 声明及凭据 CAS 必须一致。Local HD 使用本地钱包根记录。MPC 的节点绑定与策略验证见[钱包绑定](../../../walletd/internal/application/pairing/mpc_binding.go)和[策略同步](../../../walletd/internal/application/pairing/policy_sync.go)。客户端提供的 Root Hash 不能替代这些记录。

新版本变更先在唯一 Runtime 冻结目标 Wallet 的新许可，重新核对前置状态后撤销并排空已借出的秘密。最终单一 SQLite 事务包含：Agent 凭据变更、必要的钱包 LOCKED CAS、新 Manifest/Head、激活回执、Owner Replay/幂等及 Operation 结果。任何错误整体回滚，已经撤销的旧租约不会自动复活。需要更换/停用 Agent 的钱包保持 LOCKED；恢复 ACTIVE/重新解锁由独立 Owner 钱包生命周期处理。

同 Operation 的精确重试返回已提交的原结果；另一条合法 Owner 命令提交同版本同内容可产生无变更回执，不重复变更凭据或撤销后来新发的租约。同版本分叉、版本回退、跳号、断链、错根/钱包和过期证明拒绝。Policy 管理的钱包不能继续走旧 RotateAgent 独立事务修改凭据。

提交结果未知或提交后异常返回零结果，保持 POLICY_ACTIVATION_UNCERTAIN 屏障；普通密码/凭据核对不能清除它。当前 Owner 核对时验证原策略签名、Owner/Agent 证明、历史凭据、Operation/Replay/幂等和当前状态；若无成功回执，只有准确原快照仍一致才可解除当前进程的阻断。无进程内屏障时的 Applied=false 只是该数据库快照没有成功回执，不是恢复旧库后继续签名的许可。

查询本身也有 Replay/幂等记录；返回之前再次读取真实结果，只释放本次观察到的准确屏障对象。旧 negative 查询在后来尝试已成功/状态变化时返回冲突，不能释放新的未知状态。重启仍默认 SEALED；公开核对不解锁、不自动重新执行激活。

激活会保存公开策略历史、Head 和激活回执。激活回执不授予某笔交易的签名许可。付款仍须经过[策略检查](../../../walletd/internal/application/policy/engine.go)和额度核对。

### 独立答案

activation_vectors.json 包含三组激活/核对 Body、Hash 和 Owner 签名封套，覆盖有/无持有证明与超过 2^53 的 Owner 代数。来自 Python CBOR/SHA256/OpenSSL 的独立映射，使用 RFC 8032 公开样例，原两份语料不变。SHA-256：`4537ec0f8c8eea7075f726f518b2b1e0528456b802e4fe7a77ce1747c603404b`。

```sh
python3 -B protocol/testdata/policy-manifest-v1/activation_reference_verify.py
```

默认只读；--write 只用于初次建立经审核的答案。Go 分别核对字段编码、Body/Owner SigningHash 和签名；向量不证明实际策略已激活。
