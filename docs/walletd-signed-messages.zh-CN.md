# walletd 签名消息与请求格式 v1

[English](walletd-signed-messages.md) · [系统架构](architecture.zh-CN.md) · [协议向量](../protocol/README.md) · [Owner 操作](owner-cli.zh-CN.md)

这份参考供编写客户端和排查请求验签问题的开发者使用。它说明 Agent、Owner 和节点分别签哪些字节，接收方怎样校验权限，以及丢失回执后怎样重试。想用现成的 CLI 付款，请从[首次付款指南](getting-started.zh-CN.md)开始。

| 要解决的问题 | 对应章节 |
| --- | --- |
| 怎样编码请求、计算摘要、验签 | [共享结构](#3-共享结构) · [四类消息](#4-四种-message) · [身份签名](#7-ed25519-身份签名规则) |
| 怎样防止重复执行、判断调用权限 | [重放与幂等](#12-持久化-replay-与幂等执行-v1) · [授权矩阵](#13-最小-api-授权矩阵) |
| 怎样发起 Owner 任务、安装策略、补取签名结果 | [Owner 任务](#owner-wallet-tasks) · [绑定](#agent-binding-protocol) · [签名与额度](#mpc-sign-result-peer) |
| 怎样处理设备丢失、取消授权与钱包换密 | [替换设备](#owner-remote-recovery) · [取消授权](#owner-cancel-grant) · [钱包换密](#owner-wallet-password-change) |

## 1. 消息的授权范围

每条请求把操作对象、正文摘要、签名身份和防重放字段放在同一签名范围内。A 转交 Agent 请求时，B 仍须校验原始签名。后文区分通用封套、各类消息和配套业务正文。服务端实际开放的入口以 [API 适配器](../walletd/internal/adapters/api/) 为准。

## 2. 数据类型与值域

- 所有映射使用固定的正整数 CBOR Key，采用 length-first Canonical CBOR。本文每张表的编号只在其所在 Map 内有效；不能重用已持久化 Proof 的旧字段编号表达新含义。
- 本文表中的字段全部必填，不使用 omitempty、不默认补值；缺字段、null、未知字段、重复字段和不同类型的替代表示均拒绝。实例作用域的 walletId 明确编码为空文本 `""`，没有实际 Wallet 身份；钱包作用域必须填写非空 ID。
- InstanceID、WalletID 和其他 ID 使用既有大小写敏感 ASCII token 规则：首字符为字母/数字，其余为字母、数字、`-_.:`。ID 最多 128 字节，Environment 最多 64，IdempotencyKey 最多 256；不 trim 或归一化。
- bodyType 是最多 96 字节的小写、点分隔、以 `.v1` 结尾的 Schema 标签，例如 `wallet.read.v1`。每个名称段以小写字母开始，后续可含小写字母、数字或 `-`。语法合法不表示已注册接口或已授权；具体处理器必须要求已知的准确 bodyType 并验证对应业务 DTO。
- 版本、序号均为 CBOR unsigned integer。APIVersion 当前只能是 1；CredentialVersion、Sequence、CommandSequence 为 `1..2^63-1`，兼容既有 SQLite 正整数范围。禁止 float、十进制文本等替代整数；TypeScript 须使用能精确表示该范围的整数实现，不能先经过 Number。
- 时间为 UTC Unix **毫秒**的 unsigned integer，`0 < issuedAt < expiry <= 253402300799999`（9999 年末）。结构检查不读取当前时间，不判定是否过期、Clock Skew 或消息 TTL；这些由后续 Authenticator 检查。
- Key ID 与 Hash 为恰好 32 字节的 CBOR byte string；Signature 为恰好 64 字节。禁止整数数组、hex/base64 文本及截断/补零代替。Key ID、BodyHash 和 Signature 不接受全零值；Key ID 的公钥派生算法见第 7 节。服务端不接收请求提供的公钥作为信任根。
- PreviousCommandHash 使用显式 32 字节。CommandSequence=1 时必须全零，之后必须非零；这只验证链形状，不能证明一个新链头或凭证版本可以被接受。
- 消息结构都是值类型，域对象不含 `any`、Map、Slice、浮点数、时间对象、私钥、密码、SecretBytes、Lease 或 Handle。签名元数据不因字段“可由客户端填写”而成为可信身份。

## 3. 共享结构

### 3.1 外层 Signed 封套

SignedAgentRequest、SignedOwnerCommand、SignedRecoveryCommand、SignedPeerEnvelope 使用相同外层形状，但内部消息类型固定，不能互相代用。

| Key | 字段 | CBOR 类型 |
| --- | --- | --- |
| 1 | message | 对应类型的 Message Map |
| 2 | signature | byte string，64 字节 |

待签名对象为 **message**，不包括外层 signature；算法、Key ID、凭证版本和 Domain 已经在 message.header 内。每个明确类型的 `Hash*` 固定计算 `SHA-256(ASCII(domain) || canonical_message_bytes)`：Domain 是对应方法的版本化常量，不附加 NUL、长度或其他分隔符，Message 内的 Domain 也必须匹配。使用普通 Ed25519 对该摘要签名/验签，详见第 7 节。

### 3.2 MessageHeader

| Key | 字段 | 类型/约束 |
| --- | --- | --- |
| 1 | apiVersion | uint，固定 1 |
| 2 | domain | text，必须等于具体消息类型的固定 Domain |
| 3 | environment | text，既有 Environment token |
| 4 | resource | MessageResource Map |
| 5 | algorithm | text，固定 `ed25519`，大小写精确 |
| 6 | keyId | bstr32 |
| 7 | credentialVersion | 正整数；Owner/Recovery 中即 ownerCredentialVersion |
| 8 | bodyType | text，版本化业务体类型 |
| 9 | bodyHash | bstr32，非零业务体摘要承诺 |

Header 字段全部进入签名覆盖。`bodyHash` 必须由后续处理器对准确类型的业务体重新计算并匹配，不能直接信任上传值，也不能把它变成任意链上 SignHash。密码、Seed、MPC Share 等秘密输入不能以裸值或裸 Hash 加入这些封套；相关输入通道继续遵守原安全设计。

### 3.3 MessageResource

| Key | 字段 | 类型/约束 |
| --- | --- | --- |
| 1 | kind | text，`instance` 或 `wallet` |
| 2 | instanceId | text，原始目标/授权管理实例 |
| 3 | walletId | text；instance 时显式空串，wallet 时有效非空 ID |

转发原始 Agent/Owner Proof 时保留其原 instanceId；Policy 通过已确认绑定检查原始目标，不把签名字段改成当前验证节点 ID。外层 Peer 消息的 resource 则指向它本次的接收目标。权限检查仍需比较实际路由、资源绑定和 Credential。

### 3.4 SessionReplay

| Key | 字段 | 类型 |
| --- | --- | --- |
| 1 | messageId | text ID |
| 2 | sessionId | text ID |
| 3 | sequence | 正整数 |
| 4 | issuedAt | uint，Unix 毫秒 |
| 5 | expiry | uint，Unix 毫秒 |

### 3.5 RequestBinding

| Key | 字段 | 类型 |
| --- | --- | --- |
| 1 | requestId | text ID |
| 2 | idempotencyKey | text token |

两个字段在本封套中均必填；只读操作采用该封套时也不能省略。它们不替代 Replay Proof，也不自动实现幂等。原消息精确重发是否可返回原结果，按第 12 节的身份、请求 Hash 和持久化记录共同决定。

## 4. 四种 Message

### 4.1 AgentRequest

Domain 固定 `agent-wallet/agent-request/v1`。Credential 为 Wallet-scoped，因此本类签名请求必须采用 wallet Resource；实例级状态与能力查询按各自的 API 授权，不能由钱包凭证推导出跨钱包权限。

| Key | 字段 | 类型 |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | agentId | text ID |
| 3 | replay | SessionReplay |
| 4 | request | RequestBinding |

### 4.2 OwnerCommand

Domain 固定 `agent-wallet/owner-command/v1`。支持 Instance/Wallet Resource。Owner 身份通过实例 Owner 信任根、Key ID 和凭证版本查明，不引入客户端可自封的 Owner Role。

| Key | 字段 | 类型 |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | messageId | text ID |
| 3 | request | RequestBinding |
| 4 | commandSequence | 正整数 |
| 5 | previousCommandHash | bstr32，显式首条链哨兵规则 |
| 6 | issuedAt | uint，Unix 毫秒 |
| 7 | expiry | uint，Unix 毫秒 |

本类没有 SessionReplay。命令链跨该 Owner 管理的实例资源维护，不能因切换 walletId 而自动清零序号；是否允许新凭证开启链头由轮换及 Replay 状态决定。

### 4.3 RecoveryCommand

字段编号与 OwnerCommand 相同，Domain 固定 `agent-wallet/recovery-command/v1`，Go 类型独立。Owner 与 Recovery 的交叉解码必须失败。二者共用对应实例/Owner 凭证的命令链，不能因为进入 Recovery Domain 就自行重置序号。固定取消计划、预算及恢复授权种类由具体的恢复业务正文绑定。封套本身不能执行恢复动作。

### 4.4 PeerEnvelope

Domain 固定 `agent-wallet/device-envelope/v1`。支持 Instance/Wallet Resource，发送实例必须与目标实例不同。

| Key | 字段 | 类型 |
| --- | --- | --- |
| 1 | header | MessageHeader |
| 2 | senderInstanceId | text InstanceID |
| 3 | senderDeviceId | text ID |
| 4 | senderRole | text，`local` 或 `policy` |
| 5 | replay | SessionReplay |
| 6 | request | RequestBinding |

SenderRole/DeviceID 是待验证声明；不能替代 mTLS、设备信任和 Wallet Binding。本封套没有 MPC Round 状态或材料字段，对应的 MPC 业务正文须绑定 session/config/round/plan 等架构要求。

## 5. 代码与校验边界

- [Domain 类型](../walletd/internal/domain/identity/signed_messages.go)：不含 CBOR/JSON 标签或第三方依赖；Validate 只验证值与组合关系，不把结果视为认证成功。
- [CBOR DTO](../walletd/internal/adapters/canonicalcbor/messages.go)：私有固定字段结构与四个明确转换/解码路径；生产签名输入没有任意 Map 或 `any` 接口。
- 解码先检查大小、类型和规范性，再解到全新临时 DTO、按固定 Schema 重编码比较，最后验证必填指针、字节长度并转换成域值；任何失败返回对应域类型零值和稳定错误，不返回部分结果或上游错误内容。
- 重编码比较用于拒绝遗漏字段、字段别名、数组替代 byte string 等隐式转换。即便输入是 Canonical CBOR，也仍需消息 Schema 和 Domain 的额外检查。
- 原始字节与 DTO 的可变缓冲区不会被域对象引用；Key ID、摘要与签名按值复制。编码转换先做 Domain 校验，再构造字段有限、长度有界的 DTO。
- [CanonicalCodec](../walletd/internal/ports/protocol/canonical_codec.go) 提供四种明确类型的 Message Encode/Hash 与 Signed Encode/Decode；没有任意对象、Domain 或原始字节 Hash 参数。实际密码学验签由独立的 [IdentitySignatures](../walletd/internal/ports/protocol/identity_signatures.go) 完成；HTTP 接口和 TypeScript 客户端的 JSON 解码也须严格检查类型及字段。

测试覆盖四类字段编号/往返、每个嵌套字段的缺失/null/未知字段、整数精度和类型混淆、字节长度、Domain 隔离、实例/钱包范围、Owner 链首规则、输入内存分离及错误零结果；Fuzz 同时覆盖私有 Schema 和公开 Codec 路径。封套测试签名是公开合成形状材料，只用于检查编码与字段形状。

## 6. 固定向量与摘要边界

[Canonical Message v1 向量](../protocol/testdata/v1/README.md)包含 14 组消息输入、Message/完整封套 CBOR 字节及 SigningHash。期望值来自独立 Python 标准库实现，Go 编码和解码分别核对。JSON 夹具中的大整数用十进制字符串，二进制用十六进制，不能将这些夹具表示误当成实际 CBOR 字段类型或 HTTP 格式。

另用同一测试 CBOR 值固定六个 Domain 的摘要，以测试用标准库 Ed25519 密钥检查跨 Domain 签名不能复用。共享消息测试只覆盖 Audit 和 Policy 的域常量与前缀。审计事件和策略清单各有独立的编解码器。

公开 `Hash*` 输出是后续身份签名使用的 **Message 摘要**。它包含已提供的 BodyHash 字段，但不负责根据具体业务体计算/核对 BodyHash；也不等于链上 TxHash、最终 PlanHash 或另行定义的完整 Proof 摘要。Hash 成功仅表示结构与编码满足 v1 规则。

## 7. Ed25519 身份签名规则

身份签名和验签遵循以下规则，详见 [Ed25519 实现](../walletd/internal/adapters/identity/ed25519.go)和[对应测试](../walletd/internal/adapters/identity/ed25519_test.go)。

- 身份公钥为 RFC 8032 的 32 字节压缩点编码。拒绝非规范编码，不自动归一化；拒绝非法曲线点、单位元、低阶点及带扭转分量的混合阶点，只接受非零素数阶点。公开点解析/检查使用锁定版本 `filippo.io/edwards25519`，实际 Sign/Verify 使用 Go 标准库 `crypto/ed25519`。
- Key ID 为 `SHA-256(ASCII("agent-wallet/ed25519-key-id/v1") || 0x00 || canonical_public_key_bytes)`，输出 32 字节。该前缀中的 NUL 是 Key ID 专用格式；不改变第 6 节无分隔符的 Message Hash。Key ID 不包含显示名称、角色、环境或凭证版本，同一公钥始终得到同一 ID；是否允许注册/复用仍由可信凭证流程判断。
- Signature 使用普通 **Ed25519** 对第 6 节的 32 字节 SigningHash 签名。这个摘要作为 Ed25519 的消息输入，不选择 Ed25519ph 或 Ed25519ctx，也不再次修改第 6 节的域分离规则。
- 验签必须传入来自可信 Credential/Owner/Device 绑定的公钥，核对其派生 Key ID 等于 Header.KeyID，再通过对应明确类型的 Codec 重算消息摘要并验签。请求中的 Key ID 只负责选择候选凭证，不能把请求自行提供的公钥当作信任来源。
- 对于这四类消息，walletd 的生产签名入口只接受 Device 身份材料和 PeerEnvelope；Agent、Owner、Recovery 提供验签路径，测试使用独立 Fixture Signer，不引入对应私钥的生成/保存接口。审计事件与回执签名分别遵循各自的 Schema。
- Device 私钥材料采用 32 字节 Ed25519 seed，通过 SecretBytes 在单次调用内受控借用，重新派生 Go 标准库的 64 字节私钥，调用结束清理项目持有的展开缓冲区。不接受调用者构造的 64 字节 `seed || public`，避免错误公钥后缀；不在本适配器持久化或缓存 seed。Go 标准库内部对象/弱缓存和 GC 副本不承诺立即清零。
- Ed25519 验签不替代 Credential 版本/撤销、时间、Replay、BodyHash、Wallet/Principal Binding 或 API Authorization，也不产生 PrincipalContext。


## 8. 实例初始化意图 v1

这是受系统权限保护的本地初始化输入，由 `InstanceIdentityInitializer.Initialize` 消费；不是普通 Agent API 或未认证的 Owner 注册接口。安装者先选择可信 Owner 公钥，再通过签名证明持有该私钥。操作示例见[节点首次登记](owner-cli.zh-CN.md#节点首次登记)。

`InstanceInitIntentCodec` 对下列公开 Body 做固定 CBOR 编码，禁止密码或密码 Hash 进入 Body：

| Key | 字段 | v1 约束 |
| --- | --- | --- |
| 1 | version | uint，固定 1 |
| 2 | instanceId | text，稳定实例 ID |
| 3 | operationId | text，初始化时保存的原 Instance Init Operation ID |
| 4 | nodeRole | text，local 或 policy |
| 5 | environment | text，固定实例环境 |
| 6 | ownerPublicKey | bstr32，规范非零素数阶 Ed25519 公钥 |
| 7 | ownerCredentialVersion | uint，固定 1 |

`BodyHash = SHA-256(ASCII("agent-wallet/instance-init-intent/v1") || CanonicalCBOR(Body))`，没有额外分隔符。Codec 检查结构，密码学公钥检查由身份适配器完成。

Body 放入现有 SignedOwnerCommand 的承诺中：Domain 固定 owner-command/v1；BodyType 固定 `instance.initialize.v1`；Resource 为目标 Instance、walletId 显式为空；KeyID 对应 Body 的 Owner 公钥；CredentialVersion=1、CommandSequence=1、PreviousCommandHash=全零。RequestID 必须等于原 OperationID，IdempotencyKey 固定 `initialize-identity-v1`，MessageID 仍遵循现有非空 token 约束。IssuedAt/Expiry 使用原有毫秒规则，签名窗口最长 15 分钟，IssuedAt 最多超前服务端时间 30 秒，Expiry 必须严格晚于当前时间。成功前再次检查到期。

服务重算 BodyHash、核对全部绑定后验签；之后通过安全密码输入验证原 Wrapped IDK。Owner 绑定一经保存，不能换公钥、角色、环境或操作 ID 继续。旧证明过期可由同一 Owner 对相同 Body 重新签署短时命令。若最终初始化已成功，合法重试只读取并验证原身份，不能改写成功证明 Hash 或生成新密钥。

成功命令的 Message Hash 是初始 Owner 命令链头，存入 `InstanceIdentityRecord.OwnerCommandHash`。后续 ReplayGuard 须从序号 1 和该 Hash 延续，不能因普通管理面首次启动而重置命令链。BodyHash 是稳定意图，OwnerCommandHash 是具体成功授权消息，两者不同。

新增四组 [初始化 Body 固定向量](../protocol/testdata/v1/instance_init_v1.json)，独立 [Python 参考脚本](../protocol/testdata/v1/reference/instance_init_reference.py) 默认只核对。现有封套字段、签名域和历史向量不变。


## 9. 受控 Device Peer 签名

实例初始化后，受控设备签名服务提供 `DeviceKeyService.Open` 和 `DeviceKeyHandle.SignPeerEnvelope`。这是内部可信服务，不是允许外部请求上传任意封套就获得签名的 HTTP API；业务授权、对端信任、Wallet Binding、Replay 与真实 BodyHash 核对仍属于后续层。

v1 初始 DeviceID 明确为初始 Device Key ID 的 64 字符小写十六进制。它来自实例初始化时已登记的公钥，不能由请求或显示名称指定。签名入口要求 SenderInstanceID、SenderDeviceID、SenderRole、Header.Environment/KeyID/CredentialVersion 与 Handle 的公开 Identity 一致；初始凭证版本为 1。凭证轮换后，不能通过改写请求字段绕过旧 Handle 的撤销。

解锁时核验两份身份密文；Open 和每次 Peer 签名仅使用 Device seed。Audit seed 不可用此入口签 Peer 消息。普通签名 Hash、Domain 和四类封套字段均保持不变；Handle 不提供原始 Hash/字节签名或 Owner/Agent 签名。

签名前后复查实例许可和持久化身份快照，错误返回零封套；Seal/到期/换密/Close 使已有 Handle 失效。已经合法返回给调用方的签名无法追溯撤回，对端仍须在接收时验证当前 Device 信任与凭证状态。


## 10. 凭证查表边界

IdentityRepository 提供可信本地登记数据，不把请求携带的公钥当信任源。Owner Ref 为 Instance + CredentialVersion；Device Ref 为登记库 Instance + DeviceID + CredentialVersion，另保存真实 SubjectInstanceID/Role；Agent Ref 为 Wallet + AgentID + CredentialVersion。CredentialVersion 是协议身份代数，与凭证状态行 CAS 以及 IDK/WDK 包装 CAS 分开。

同一代公钥、Key ID、主体、Scopes 和密文引用不可修改；撤销代不可再次 ACTIVE。Agent 的 BindingVersion 在 Wallet 内跨 Agent 连续递增，防止通过新增 Agent ID 重置绑定历史；每 Wallet 最多一个 ACTIVE Agent。规范 Scope 标签不等于已执行 API 授权，实际 Action 矩阵和 Owner Manifest 仍由后续模块验证。

初始 Owner/Device v1 与实例初始化回执相同，新初始化同事务登记；已有实例通过内部兼容登记沿原操作核对，不重新选择 Owner。Runtime 核对这两条凭证的状态和 CAS，停用/撤销后拒绝旧 Handle；Peer 信任和请求认证还需核对配对记录、原始签名与防重放状态。既有封套、Key ID 公式和 Golden Vector 不变。


## 11. 认证器输出与 ProofHash v1

认证入口包括 AgentAuthenticator.VerifyAgentRequest、OwnerAuthenticator.VerifyOwnerCommand/VerifyRecoveryCommand、PeerAuthenticator.VerifyPeerEnvelope。入口只接受对应明确类型的签名封套，通过配置实例及数据库当前凭证认证直接请求；不接受调用者提供的公钥、Role 或 Scope。

检查范围包括固定 Domain/API/Algorithm、实例直接目标和环境、配置 NodeRole、目标 Wallet 存在及归属、当前 ACTIVE 凭证/Key ID/代数；Owner 版本同时匹配实例 OwnerPublicKeyVersion，Peer SenderInstanceID/Role 匹配登记 Device Subject，Agent 取登记的 Scope 和 BindingVersion。签名前后两次一致快照核对状态及 CAS，密码学计算不持有事务。

普通认证证明的有效窗口最长 15 分钟，IssuedAt 最多超前服务端 30 秒，Expiry 必须严格晚于当前时间；成功返回前再次检查。窗口为固定 v1 profile，与节点/钱包解锁租约独立。时间无效或依赖失败不产生 Principal，消息序号/Message ID/Owner 链的持久化消费由第 12 节的 ReplayGuard 负责。

只读 PrincipalContext 绑定已验证的身份、签名 Resource/Domain、BodyType/BodyHash、RequestBinding、时间、当前凭证/行 CAS/Agent BindingVersion，并同时携带两个摘要：

```text
SigningHash = Codec.Hash*(Message)

ProofHash = SHA-256(
    ASCII("agent-wallet/authenticated-proof/v1") || 0x00 ||
    ASCII(MessageDomain) || 0x00 ||
    CanonicalCBOR(SignedEnvelope)
)
```

ProofHash 包含外层 Signature，标识完整签名证明；它不改变第 3/6 节无分隔符的 Message Hash。Owner 命令链仍使用 SigningHash，不能换成 ProofHash。新摘要由明确类型方法在认证成功后计算，没有任意 Domain/字节 Hash 外部入口。14 组 [ProofHash 固定向量](../protocol/testdata/v1/authenticated_proofs_v1.json) 复用原独立 Python/OpenSSL 封套，[Python 参考脚本](../protocol/testdata/v1/reference/authentication_reference.py) 默认只核对。

Principal 具体字段私有、Scope 返回副本，不提供 Claims 构造/反序列化，并拒绝 JSON/Text/Binary/Gob 编码。Owner ID 是实例级管理身份；Agent ID 按 Wallet 凭证定位；Peer ID 是 Device ID，同时分别保留本地登记实例与对端主体实例。Recovery 输出仍是 Owner，MessageDomain 保持 recovery-command/v1。

认证成功不表示实际业务体已与 BodyHash 匹配、路由/Action 已授权、mTLS/Peer/Wallet Binding 已确认、Replay 已消费或实例已 Unseal。Handler 必须在完整管线通过后才能调用业务。对旧已消费证明再次认证可以成功，实际重复执行须由 Replay/Idempotency 层阻断；Principal 自身也不是持久有效的授权凭证。

转发原始 Agent/Owner Proof 必须保留原 Resource.InstanceID，并通过后续已确认绑定的独立验证路径重验。当前直接认证器会拒绝发给其他实例的原始证明；没有允许任意跨实例目标的选项。

认证错误为稳定 AUTHENTICATION_FAILED / AUTHENTICATION_EXPIRED / AUTHENTICATION_UNAVAILABLE；未知/停用/错版与坏签名统一归为失败，不输出原始存储/密码学错误或部分 Principal。上下文取消/超时保留其语义。

## 12. 持久化 Replay 与幂等执行 v1

认证器将签名中的防重放字段按值加入只读 `PrincipalContext.ReplayProof()`。它不是调用方另传的未验证 Claims，不能修改 CBOR、域或签名规则。`ReplayGuard.Execute` 接收当前 Application 认证器产生的 Principal、可信处理器选择的 `ReplayExecution{OperationID, BodyType, BodyHash}` 和数据库回调；BodyHash 必须由处理器对实际业务 DTO 重算，准确 BodyType 也必须由处理器选择，不能只照抄客户端声明。服务核对这两个值与 Principal 一致，但不负责定义业务 DTO。

处理器对首次请求和所有重试都必须完成 API/路由/Wallet Binding 授权，再调用 Execute；不能把唯一授权检查放在可能被幂等命中跳过的回调里。独立的 APIAuthorizer 见下节。

### 12.1 消息与序号作用域

- Agent 主体为 `registryInstanceId + Wallet + agentId + credentialVersion`；Device 为 `registryInstanceId + deviceId + credentialVersion`。同主体内 Message ID 跨 Session 唯一。每个新 Session 必须从 1 开始，之后严格 `previous + 1`，乱序/跳号拒绝，不能使用浮点或溢出回绕。
- Owner 主体为 `instanceId + ownerIdentity + credentialVersion`，Message ID 跨目标 Wallet 和 Owner/Recovery Domain 唯一。普通 Owner 与 Recovery 共用一条实例命令链，链序号不因 Wallet、Domain 或重启改变。
- 首个链头来自初始化成功的 `OwnerCommandHash / sequence=1`。初始化事务同时创建链头。普通命令从 2 延续，`previousCommandHash` 必须等于当前链头的 **SigningHash**。不能用 BodyHash/ProofHash，也不能在链头缺失时重建或清零。
- 最长 15 分钟、签发时间最多超前 30 秒和 `expiry > now` 的固定窗口在事务入口及返回前复查。已过期证明即使原来成功也不再取结果；调用者可在当前身份仍有效时重新签署相同稳定请求，使用合法新消息和下一个序号。
- 历史记录与序号一并持久化，ReplayGuard 不提供自动清理/TTL 删除或序号重置。第 14 节的凭证轮换负责跨代管理，不能建立新 Owner 版本就重置实例链。

### 12.2 幂等身份与请求摘要

内部固定编码中，每个字符串为 ASCII 后接一个 `0x00`；ID/标签已经验证不含 NUL。`credentialVersion` 使用无前导零的十进制 ASCII。以下为持久化内部摘要，不改变签名 Hash：

```text
CallerID = "replay-v1-" + lowercaseHex(SHA-256(
  nulTerminated("agent-wallet/replay-caller/v1", registryInstanceId,
    subjectWalletId, principalType, principalId, credentialVersion, messageDomain)))

RequestHash = SHA-256(
  nulTerminated("agent-wallet/replay-request/v1", messageDomain, environment,
    resourceKind, resourceInstanceId, resourceWalletId, bodyType, requestId)
  || rawBodyHash32)
```

只有 Agent 的 subjectWalletId 非空。幂等查找还绑定目标 Instance/Wallet、固定 `AUTHENTICATED_REQUEST` 操作类型及签名中的 IdempotencyKey，不能由请求上传 CallerID。不同主体、身份代数、Wallet 或 Domain 不能命中他人的结果；同一稳定请求续签必须保留 RequestID、IdempotencyKey、资源、BodyType 和 BodyHash。

六组 [绑定摘要固定向量](../protocol/testdata/v1/replay_bindings_v1.json) 由独立 [Python hashlib 脚本](../protocol/testdata/v1/reference/replay_reference.py) 核对，既有 Message/ProofHash 向量不变。

### 12.3 原子提交与重试

1. 事务内复查当前 ACTIVE 凭证、代数、行 CAS、Agent Scope/Binding、实例/钱包与时间，已有 Principal 不能绕过撤销。
2. 若 Message ID 已消费，只有全部身份/证明字段（含完整 ProofHash）与原记录相同，并且幂等记录的 RequestHash、原 OperationID 和成功结果匹配，才返回原结果。不会运行回调或推进任何序号；链头已前进也允许这种结果查询。
3. 新消息先查当前身份的幂等记录。同 Key 不同稳定 RequestHash 返回 `IDEMPOTENCY_CONFLICT`；同 Key 同摘要取原成功 Operation，但仍须消费本次合法的新序号并记录新证明。
4. 新业务请求创建 PENDING Operation/幂等映射，检查并消费序号/链头，再在同一事务运行数据库回调、写入公开成功结果。回调只能使用传入的 TxPorts；不能提前签名、广播、发网络请求或自行提交。
5. 回调失败、panic、最终过期/取消、凭证变化或存储故障使全部写入回滚；提交结果未知返回 `COMMIT_UNKNOWN` 和零结果，不自动重跑。后续重新认证后通过同一幂等身份查询已提交结果，或者在确认未提交时执行。外部副作用必须使用同事务 Outbox/幂等工作流。

新消息重放/乱序返回 `REPLAY_DETECTED`；异常或损坏依赖返回稳定错误，原始诊断不外泄。单 Store 同时只允许一个业务事务，竞争者可得到 `TRANSACTION_IN_USE`，不会在内部自动重试回调。这里保证本机数据库事务与正常重启的连续性，不提供整库与链头同时回退到旧快照的检测能力。

## 13. 最小 API 授权矩阵

授权入口为 `APIAuthorizer.Authorize(ctx, principal, action, actualResource)`。它只接受 Application 认证器产生的只读 Principal，Action 由可信 Handler/用例固定选择，actualResource 来自实际路由/业务目标，不把请求声明当作权限。匹配固定规则后，在一致只读事务中重新核对当前凭证；成功只返回 nil，没有可序列化许可或可持续复用的授权 Token。

下表列出**部分接口授权规则**。具体 Handler 和业务 Body DTO 以实现为准。未知 Action 一律拒绝；没有通配符、前缀继承、Owner 自动取得 Agent 权限或运行时可替换矩阵。定义见 [authorization.go](../walletd/internal/domain/identity/authorization.go)。

| Action | Principal / 签名域 | 目标资源 | 接收节点 |
| --- | --- | --- | --- |
| wallet.read、address.derive、transaction.prepare、transaction.confirm、transaction.read、transaction.wait、transaction.signed-payload、transaction.report-broadcast、transaction.reconcile、transaction.speedup、transaction.cancel、events.read | Agent / agent-request | Wallet | local |
| instance.seal、instance.unseal、owner.rotate、device.rotate、credential.rotation.resolve | Owner / owner-command | Instance | local / policy |
| wallet.create、wallet.import | Owner / owner-command | Instance（新建目标尚不是已有 Wallet） | local |
| agent.enroll、agent.rotate、agent.revoke、wallet.lock、wallet.unlock、policy.read、policy.write、policy.activation.resolve | Owner / owner-command | Wallet | local / policy |
| mpc.wallet.unlock | Owner / owner-command | 已激活的 MPC Wallet | local / policy，各自签发本端 Config 租约。[解锁载荷与加密上下文](../walletd/internal/domain/peering/mpc_unlock.go) |
| recovery.start | Owner / recovery-command | MPC Wallet | local / policy |
| peer.pairing.claim | Device / device-envelope | Instance | policy，发送者必须 local |
| peer.wallet.state、peer.authorization.evaluate | Device / device-envelope | MPC Wallet | policy，发送者必须 local |

Agent 每项要求数据库登记的同名 Scope，精确匹配，例如 transaction.prepare 不包含 transaction.confirm，transaction.confirm.extra 也不匹配。policy 即使登记了 Agent 凭证也不允许 Agent Action；Device 无 Admin 权限，普通 Owner 命令也不能使用 Recovery 域的动作。recovery.start 本身不授权确认取消、读取 Raw Tx、转账或修改 Owner。确认恢复取消还需 recovery.cancel.confirm 的独立授权。

普通 Action 的准确 BodyType 为 `action + ".v1"`。Peer 三项分别固定为 `pairing.claim.v1`、`wallet.state.v1`、`authorization.evaluate.v1`，不能把 Peer Action 命名空间当成可互换 Body。未来业务 Body 必须按该准确标签设计或显式新增/评审规则；金额、Plan、Manifest 或恢复预算字段由具体业务正文定义。

policy.write.v1 和 policy.activation.resolve.v1 的字段分别见[激活正文](../protocol/testdata/policy-manifest-v1/README.md#activation-body)和[核对正文](../protocol/testdata/policy-manifest-v1/README.md#resolution-body)。核对请求必须由当前 Owner 重新签名，不能使用旧回执作新的授权；接口资格矩阵仍不代表 HTTP/CLI 或 MPC 根/Peer 管线已经接通。

校验同时要求实际资源与签名中的 Kind/InstanceID/WalletID 完全相同，并与配置实例一致。Instance 许可不是任意 Wallet 的通配符，Wallet A 的签名不能用于 Wallet B。MPC 限制从当前 WalletMetadata.Mode 核对，不能从请求上传 Mode 绕过。

事务内重查 INITIALIZED 实例、环境/NodeRole、Wallet 存在性/归属、当前 ACTIVE 公钥/Key ID/身份代数、凭证行 CAS、Agent Scope/BindingVersion 和 Peer Subject/Role。与 ReplayGuard 共享此身份检查，但授权不会查询/消费 Replay、Idempotency 或 Operation，不读取秘密、IDK/WDK 或租约。固定 15 分钟/30 秒时间边界在检查入口和完成后复查；取消、读取提交未知或错误不会产生成功授权。

未知/越权/错资源/错 BodyType/错域、过期或失效快照统一为 `AUTHORIZATION_DENIED`；依赖、无效时钟或读取提交未知为 `AUTHORIZATION_UNAVAILABLE`，取消/超时保留语义。错误不泄漏原始依赖诊断。授权错误在业务 Operation 创建前返回；轮换回执由凭证轮换服务保存，授权器本身不写入决策记录。

处理器调用顺序为：严格解析并验证实际 Body → 认证 → 固定 Action 与实际资源的 Authorize → 必要的传输/Peer/Wallet Binding、业务检查 → ReplayGuard/用例。**每次精确重试、续签证明以及幂等结果查询均先 Authorize**；不能把唯一权限检查藏进可被跳过的 effect。授权成功只是当前快照，后续敏感事务仍复查凭证，不能因为早先 Authorize 返回 nil 就绕过撤销。

Peer 规则仅检查接口类别和节点方向，不证明 mTLS、Owner Pairing/Wallet Binding、原始 Agent/Recovery Proof 或 Policy 已通过；这些条件由相应的专用验证器检查。普通接口授权同样不验证交易对象归属、金额、白名单、Quota、Wallet 解锁或 SEALED 路由门禁，没有因此开放网络接口或链上签名。

## 14. 正常凭证轮换 v1

凭证轮换的服务入口为 `CredentialRotationService.RotateOwner/RotateAgent/RotateDevice/Resolve`。三类轮换都要求当前 ACTIVE Owner 的 SignedOwnerCommand、准确 Action/Resource/BodyHash、连续命令链以及预期凭证代数/行 CAS。只轮换已有 ACTIVE 身份；AgentID 和本地 DeviceID 保持稳定，不新增 Agent 首次登记、审批队列、完整 Policy Manifest 或 HTTP 路由。Owner/Agent 私钥由外部持有，walletd 只保存公钥与公开持有证明。

### 14.1 Body 与 Canonical 编码

每个 Body/Statement 都是独立的明确类型；固定正整数 Key，无可选字段、任意 Map 或浮点数。以下 `version` 固定为 1，公钥/Hash 为 bstr32，Scope 为有界、排序且去重的文本数组，计数范围沿用 `1..2^63-1`，涉及加一的旧值必须小于上限：

| 类型 | CBOR 字段编号 |
| --- | --- |
| OwnerRotationBody | 1 version；2 instanceId；3 operationId；4 expectedCredentialVersion；5 expectedRecordVersion；6 新 credentialVersion=旧+1；7 publicKey |
| AgentRotationBody | 1 version；2 instanceId；3 walletId；4 operationId；5 agentId；6 expectedCredentialVersion；7 expectedRecordVersion；8 expectedBindingVersion；9 新 credentialVersion；10 新 bindingVersion；11 publicKey；12 scopes |
| DeviceRotationBody | 1 version；2 instanceId；3 operationId；4 稳定 deviceId；5 expectedCredentialVersion；6 expectedRecordVersion；7 新 credentialVersion |
| DeviceRotationStatement | 1 version；2 完整 DeviceRotationBody Map；3 previousPublicKey；4 publicKey；5 ownerCommandHash |
| RotationResolutionBody | 1 version；2 instanceId；3 本次 resolution operationId；4 目标 walletId（实例明确空串）；5 目标 operationId；6 目标类型 owner/agent/device；7 目标原始 BodyHash |

Hash 分别为 `SHA256(ASCII(domain) || CanonicalCBOR(value))`，Domain 固定为 `agent-wallet/owner-rotation-body/v1`、`agent-wallet/agent-rotation-body/v1`、`agent-wallet/device-rotation-body/v1`、`agent-wallet/device-rotation-statement/v1`、`agent-wallet/rotation-resolution-body/v1`。没有额外分隔符，不改变既有封套或 SigningHash/ProofHash 公式。

普通轮换的 BodyType 分别为 owner.rotate.v1、agent.rotate.v1、device.rotate.v1，外层 RequestID 必须等于 Body.operationId；Owner/Device 为 Instance Resource，Agent 为准确 Wallet Resource。公开 Body 不包含 Password、IDK/WDK、Device seed 或密文。旧 Key 与已使用的其他身份/角色 Key 不能冒充新 Key；Owner 不允许回用历史 Key，Agent 允许当前同一 Key 的显式 Scope 变更新代，但不接受完全无变化的空轮换。

保留当前 ACTIVE Agent Key 的 Scope 新代可以连续进行；同一 Key 出现在更早 Scope 代数中不会因此失去更新资格。已更换公钥后，不能再用 Scope 变更恢复旧公钥。历史轮换回执的签名 Environment 必须匹配目标实例的持久化 Environment。Resolve 解除未知提交屏障时还须匹配本次一致性读取观察到的具体尝试，不能仅凭可复用的 OperationID/BodyHash 清除另一轮重试的状态。

五组 [独立 CBOR/Hash 向量](../protocol/testdata/v1/credential_rotation_v1.json)及两份 Device 声明签名由 [Python/OpenSSL 脚本](../protocol/testdata/v1/reference/credential_rotation_reference.py)产生，默认只核对；公开 RFC 8032 测试 seed 不用于生产。

## Transaction Prepare 正文

当前新建 Prepare 使用 Intent v2。签名封套和 `transaction.prepare.v1` 不变，规范 CBOR 字段 2 为版本 2，字段 5 必须存在。字段 5 为 `null` 时 A 按 W1 的有效 Owner 策略和可信 RPC 估算；为三字段映射时依次为 Gas Limit、Max Fee、Priority Fee，A 按原值核对上限和链上报价，拒绝缺项、超限或无法执行的交易。新建需在该链启用 `network_v1`。A 的 `evm_preparation.max_outstanding` 控制未完成请求数量，三类交易的固定费用配置不再参与新请求。已有 v1 Prepare 按已认证的原请求返回相同 Plan、Nonce 和摘要。

既有 AgentRequest 的 `transaction.prepare.v1` 正文现有准确的三分支 Intent 格式，字段/Canonical CBOR/BodyHash/独立答案见[Intent v1](../walletd/internal/adapters/canonicalcbor/testdata/evm-intent-v1/README.md)。签名封套、API Action/Scope 目录和 Plan v1 不改；客户端 RequestID 与服务端交易 Job RequestID 明确分开。Prepare 保存并返回最终 Plan，Agent 在 [Confirm](../protocol/testdata/transaction-confirmation-v1/README.md) 时提交第二次签名的 Final Plan Proof。

## Pairing 与两级 Binding 正文

四种固定域的 Canonical Body/Hash、Session 状态与版本链已定义，准确键号/上限及独立字节以 [Pairing v1](../protocol/testdata/pairing-v1/README.md) 为单一来源。Owner/Peer 外层 Envelope 与旧向量不变；配对服务核对动作与签名后再写入会话、设备信任和钱包绑定。格式校验、Hash 或 UNSEALED 状态本身不能证明设备可信或钱包已授权。

## Pairing 控制与 Owner 批准

新增 Owner/Instance 动作为 instance.pair.prepare、instance.pair.read、instance.pair，均允许 local/policy，只接 Admin。前两种正文与 Device 检查点的准确字段见 [Pairing control v1](../protocol/testdata/pairing-control-v1/README.md)；最终批准沿用 pairing-authorization/v1。两端原始证明分别绑定各自的 Resource.InstanceID/命令链，原正文 Hash 一致不意味着可以互换完整 Envelope。当前不支持用任意 foreign Owner 证明替代接收方授权，也不因 AUTHORIZED 注册 PeerPrincipal。批准条件和拒绝逻辑见[配对授权实现](../walletd/internal/application/pairing/authorization.go)。


## Peer 控制与证书关联

新公开 Domain、固定编号、Peer 请求/完整响应签名与独立样本归 [Peer control v1](../protocol/testdata/peer-control-v1/README.md)。Admin 的 `/v1/admin/peer-control` 使用当前接收实例自己的 Owner Command；Peer HTTPS 只接受 mTLS 认证的 Device 签名控制请求，继续校验 Environment/Role/来源/目标/当前 Wallet Binding 与撤销，不接受 Agent 或 Owner Envelope 代替 Peer 身份。原四种封套字节及 Replay 约定不变；该控制面不等于 MPC Session/轮次网络。

<a id="keygen-owner-api"></a>
## MPC Keygen 的逐实例管理接口（兼容入口）

新创建任务使用[下方的双端共享授权](#owner-wallet-tasks)。原逐实例命令和已保存的历史回执保持各自的验证规则。

使用现有本机 Admin Socket 的 `POST /v1/admin/peer-control`。请求复用规范 Peer Command 正文和当前 Owner 的独立签名。命令绑定接收实例、环境、PairingID、W1、钱包绑定版本及本次查询或批准的 OperationID。Agent Socket 不提供这些操作。节点须已解封并能核对当前有效的设备配对和钱包绑定。

| Command Action | Owner BodyType | Payload / Profile | 含义 |
| --- | --- | --- | --- |
| `keygen.inspect` | `mpc.keygen.read.v1` | Payload 为 UTF-8 创建任务 ID（1～128 字节的有效标识）。Local 可指定受信 Policy Profile。 | 查询该绑定下 CREATE1 的最新 Session 观察。指定 Profile 时另取 B 的签名结果。 |
| `keygen.events` | `mpc.keygen.read.v1` | Payload 为 8 字节大端无符号游标，首次为零，最大值为有符号 64 位正整数上限。Profile 为空。 | 读取此节点、钱包及绑定的游标之后最多 8 条已提交事件。保存返回的 next_cursor 即可继续。 |
| `keygen.reauthorize` | `mpc.keygen.reauthorize.v1` | Payload 为下述固定重新授权意图，Profile 为空。 | 当前 Owner 在 A、B 各自签署指向该节点的命令。每端都要通过同一套双端处置证据才能登记指定的 S2。 |

`keygen.peer-state` 仅通过配对 mTLS 和 Device 签名供 Local 向 Policy 查询。状态或事件响应的 state 分别为 `KEYGEN_SESSION_STATUS`、`KEYGEN_SESSION_EVENTS`，含绑定版本及无 0x 前缀的小写十六进制绑定摘要。JSON 的 payload 和 receipt 按现有 Result 格式以 Base64 承载。Local 汇总时保留 B 的原始请求正文、签名请求和签名结果，可独立验证其来源和范围。B 离线或拒绝提供结果时标为 `UNCONFIRMED`，无远端结果。无效或错作用域的已签回执被拒绝。Local 的综合回执绑定本次 Owner 查询证明摘要。重复同一有效的原签名请求可取回其原始快照，刷新或翻页使用新的查询操作 ID 和有效的 Owner 命令序号。

### Owner 状态与回执

`session_state`、`session_id`、`start_allocated` 和公开错误分类均为本端事实。`NO_LOCAL_EVIDENCE` 表示本端没有观察。普通终态进入 `RECONCILE_CREATION`，即使单端显示 COMPLETED，也要核实原创建流程。只有当前创建证据源验证双方的处置并提供完整的 retry_proposal（永久提名和两份签名回执）时，才显示 `OWNER_REAUTH_REQUIRED`。创建服务在持久处置的同一事务调用 `PublishKeygenRetryReady`，写入一次 `OWNER_REAUTH_REQUIRED` 事件。事件的 `successor_id` 和 `proposal_hash` 标识候选后继与永久提名，重复通知沿用同一游标。已登记新授权的事件另带 `grant_hash`。历史事件表示发布时的事实，Owner 处理待办前应重新查询当前任务。Owner 查询可取得永久提名和 A/B 两份原始设备回执。提交新命令时再次核对当前候选与提交事实。已签过的新授权有自己独立的 `REAUTH_RECORDED` 事件及操作回执。后续 W1 的 ACTIVE 需有同一 CREATE1 的双端 READY、备份验证和 COMMIT 证据。

### Owner 签署的重试意图

意图依次为旧 S1 的 32 个原始字节、新 S2 的 32 个原始字节、旧 DescriptorHash 的 32 个字节、8 字节大端起始毫秒、8 字节大端截止毫秒和创建任务 ID 的 ASCII 字节。意图摘要为 SHA-256(`agent-wallet/keygen-reauthorize/v1` 的 ASCII 字节 || 单个零字节 || 意图)。双方的外层 Owner 证明分别绑定各自实例、命令链和期限，两端得到相同的意图摘要。S2 的 Descriptor 使用这个摘要作为新 Owner 授权引用。期限至多 10 分钟并受 Owner 命令截止时间约束。

真正的创建服务只在本端已持久隔离旧执行、核清候选与提交、永久提名唯一的 S2 后签发 `mpc.keygen.retired-no-result.v1`。这是定向的 Device PeerEnvelope，BodyHash 为永久提名摘要。提名正文依次为 S1、S2、旧 DescriptorHash 各 32 个原始字节和创建任务 ID 的 ASCII 字节。提名摘要为 SHA-256(`agent-wallet/keygen-retirement/v1` || 单个零字节 || 提名正文)。Owner 上线后为这个提名选择新授权的有效时间窗。Session/请求 ID 为 S1，消息与幂等 ID 为 `retired-` 加 S1，序号为 1。签发时刻不得晚于新 Owner 命令的签发时刻。任一端已启动即按已启动的整次尝试处置。本端 start_allocated 为 false 不影响另一端已消耗的启动许可。永久提名排除新的未启动移交。来源只接受受信创建存储，Admin 请求不接收客户端自报“已回滚”或候选状态。缺少可信的候选处置证据时，节点拒绝新批准。

每端在一笔事务中核对当前 Owner 与绑定、两份处置签名、唯一后继及期限，写入授权、事件和 S2 的 CREATED 记录。S1 原来的 UNKNOWN 或 ABORTED、启动记录及轮次去重历史继续可查。重复命令读取原回执，另一份竞争许可被拒绝。一端已登记而另一端离线时，按原任务核对并保留占用。S2 仍须双方分别完成登记、正常握手与启动许可分配才运行。只丢开场回执且未启动时，继续使用原有的双端 `mpc.opening.stop.v1` 流程。

### 事件存储和投递

状态变化与本节点的 Owner 事件同事务落库，通知丢失可按同一任务和游标补查。游标属于节点、钱包和绑定。Owner 客户端可缓存自己的命令、回执和游标。额度账本仍由 LocalHD 的 Local 或 MPC 的 Policy 维护。本接口返回公开标识、摘要、签名证明和状态；算法 Payload、私钥分片及 Config 均留在各自的安全边界。钱包创建任务的进度读取见[Owner 任务授权与结果查询](#owner-wallet-tasks)。

<a id="owner-wallet-tasks"></a>
## Owner 任务授权与结果查询

双端共享授权要求 A、B 都信任同一把当前 Owner 公钥及其凭证版本。Owner 对一次业务意图签名，按端选择本机 Admin Unix Socket 或已启用的 Owner HTTPS。每端独立核对当前 Owner、环境、设备公钥、角色、Wallet/KeyRef、版本、有效期及原始签名。任务 ID 在该实例永久关联同一份授权，同 ID 改内容返回冲突。A 协调创建，B 独立决定是否参与。[Owner 节点登记](owner-cli.zh-CN.md#节点首次登记) · [本机与 HTTPS 测试](../walletd/internal/bootstrap/composition/owner_https_test.go)

单节点管理动作使用规范编码，签名承诺原密文，并支持独立的只读回执查询。Local HD 在 A 创建后取得实际钱包标识。A 支持创建、备份、首次验包和解锁四个密文写动作，以及原操作和钱包快照的只读查询。MPC 复验按 A、B 各自的包和 Config ID 查原操作。[Owner 异机管理 v1 与向量](../protocol/testdata/owner-remote-management-v1/README.md)

### 签名和投递

`POST /v1/admin/tasks:submit` 接收 Base64 编码的规范任务 `body`、同一份 `proof` 和可选的本端 `sealed_input`。创建 W1 的 `CREATE1` 使用 `wallet.task.sealed.v1`。Owner 分别用 A、B 的收件公钥封装各端的钱包密码和恢复凭据，签名正文的第 11 项按 A、B 顺序承诺两份封套。指定备份目的地时还带第 12 项。两端共用正文和签名，封套逐端投递。丢回包就向相应端补投原材料。成功提交返回 `task_id` 和本端 `phase`，创建生效另查双端 COMMIT 回执。[密文编码与向量](../protocol/testdata/owner-task-v1/README.md)

`WALLET_CREATE` 可批准建立新配对、钱包绑定及一次 Keygen。`WALLET_BIND` 仅批准钱包绑定。`KEYGEN` 要求已生效、声明精确匹配且尚未激活密钥的钱包绑定。下表列出基础 `wallet.task.v1` 的字段，历史授权按各自签署的域核验。

| CBOR 整数键 | 类型 | 内容 |
|---|---|---|
| 1 | text | 固定域 `agent-wallet/owner-wallet-task/v1` |
| 2、3 | text | 任务 ID、任务类型 |
| 4、5 | bool | 允许建立配对、允许未启动时更换 Session；纯绑定的第 5 项为 false |
| 6、7 | bstr | 原始规范 PairingAuthorization 和 WalletPeerBinding，后者固定参与方、阈值和前者生成的实例绑定摘要 |
| 8、9 | uint | 任务开始及到期的 Unix 毫秒时间，窗口最多五分钟 |

正文摘要为 `SHA-256(UTF8(domain) || 0x00 || body)`。Owner 使用已登记的 Ed25519 密钥签署现有 OwnerCommand 的规范签名输入。Header 使用 Owner 域及对应任务的 BodyType。基础格式为 `wallet.task.v1`，现行密文创建为 `wallet.task.sealed.v1`。BodyHash 取该格式的域分离摘要，实例 Resource 固定为 A。A、B 的完整设备身份均在正文中。MessageID、RequestID、IdempotencyKey 都取任务 ID，时间与正文相同，Sequence 为 1，PreviousHash 为全零。任务使用独立的持久幂等记录。阶段回执同时承诺正文摘要和完整 SignedOwnerCommand 的 authenticated ProofHash（§11 的算法）；续期时还承诺最新续期命令的签名输入摘要。首次 S1 的 ownerCommandHash 使用原始 ProofHash。两端即使各自收到了合法签名，签署者不同时也无法通过设备确认。原有逐实例管理命令仍使用各自的序号链。由 task 建立的配对不能借旧 PairClaim/Commit 跳过任务证明，任务的已消耗许可也不能通过旧逐实例重签入口更换。已有配对的任务携带原配对声明以便精确核对；授权的开始期限和长期钱包绑定的有效期分别校验。[跨语言样本](../protocol/testdata/owner-task-v1/vectors.json)

### 查询、续期与重签

以下动作均可通过本机 Admin 或受限 Owner HTTPS 的 `POST /v1/admin/peer-control` 调用，外层使用 Base64 的 `body/proof`。查询按目标实例分别签名，新的读取操作会消费该实例的 Owner 序号。续期和重签遵循表后的共享授权规则。

| 动作 | BodyType | 输入和效果 |
|---|---|---|
| `task.inspect` | `wallet.task.read.v1` | Payload 为任务 ID。返回统一任务阶段 phase、本端绑定阶段、钱包状态、当前算法结果、创建回执及下一步。A 可指定受信 Profile 取得 B 的签名观察；失联时显示 `UNCONFIRMED`。 |
| `task.receipt` | `wallet.task.read.v1` | Payload 为任务 ID，返回本端原始 READY 或 COMMIT 签名记录。汇总查询只携带其摘要，避免重复嵌套 A、B 的回执。 |
| `task.events` | `wallet.task.read.v1` | Payload 为两个 8 字节大端游标，随后是任务 ID 字节。两个游标分别用于任务事件（包括提交回执事件）和 MPC 事件，首次均为零。Owner 按节点、绑定、任务保存两者。翻页使用新的读取命令 ID。 |
| `task.renew` | `wallet.task.renew.v1` | 只延展已过期且尚未消耗数学启动许可的原任务。双方收到相同的新证明。命令 OperationID 为新的 64 位小写十六进制 Session ID，Payload 为前一授权摘要（32 字节）、原 Session ID（32 字节，尚未提议时全零）、原任务 ID 字节。首次续期引用原 BodyHash，连续续期引用上次 OwnerCommand 的签名输入摘要。有效期在证明内。 |
| `keygen.reauthorize` | `wallet.task.retry.v1` | 已启动的旧 S1 必须有双方永久停用、无可用候选和待定提交的可信证据。双方收到相同的新证明。沿用上文的重试意图格式，其中明确引用原任务、S1 摘要、S2 及新时间窗。 |

续期、任务重签的命令都绑定原环境、P1、W1、绑定版本和协调端 A。Header 使用相应专用 BodyType。MessageID、RequestID、IdempotencyKey、OperationID 均为所提名的新 Session ID。Sequence 为 1，PreviousHash 为全零。B 可通过这两种专用域独立验证双端共用的签名。续期时，如果 B 漏收过原始任务，可以在同一命令的 Possession 字段附上原任务：4 字节大端原正文长度、原正文、原签名证明。B 在一个事务中同时验证两份签名，再受理过期任务。未启动的旧 Session 已登记时，续期之后仍需两份设备停用回执才会移交。重签须核对数学会话中止、候选和提交证据，单凭超时不能重签。

### 连接和策略

普通 MPC 签名复用任务 WS 路径，以 `requestId` 为任务标识，子协议为 `agent-wallet.sign.v1`。A、B 在同一连接核对策略、验证设备签名控制帧和原始 Agent 证明，B 提交预占并返回签名回执。A 验签落库后，才在原连接交换绑定回执摘要的 MPC Open/ACK 和轮次帧。B 的 Taurus 回调在发送可产生完整签名的最终份额前锁定原预占。A 在本机验证并加密保存签名后，Agent 的 Confirm 响应报告 `authorization_status=EXPOSED`。若 A 无法确定结果，Agent 按原请求核对，避免重复签名。已鉴权且本地 Job 已确认的 MPC Confirm 有最多 60 秒的签名执行时间，调用方更早的截止或断开仍会中止等待。后台策略分发仍可使用独立 HTTPS。[签名任务流程](architecture.zh-CN.md#用-w1-在-base-转账)

任务连接使用 `/peer/v1/tasks/{taskId}` 和 WebSocket 子协议 `agent-wallet.task.v1`。多个受信 TLS Endpoint Profile 时，A 选择以 B 的实例 ID 命名的 Profile。仅配置一个 Endpoint 时可以使用任意合法名字。A 与 B 依次用设备签名确认同一任务下的配对和钱包绑定，再交换签名的 MPC Open/ACK。进入轮次需要真实算法能力。提交恢复连接 `/peer/v1/tasks/{taskId}/commit` 用于交换原有 READY/COMMIT 证据。Owner 离线后可以按原任务补拉进度。查询保留原创建状态，节点将此次签名读取的幂等结果落库。[任务读取实现](../walletd/internal/application/pairing/task_report.go)

MPC 的后台策略同步使用 HTTPS。Owner 在 B 安装原签名 Manifest。A 用设备签名查询 `policy.head`，再用 `policy.deliver` 逐版取回缺少的声明，验证 Owner 签名、授权范围、版本链、绑定及所需的 Agent 持有证明。A 启动后定期检查。普通签名按上面的 WS 开场流程取得并核对当前版本。B 维护动态额度并在最终签名 Gate 复核。LocalHD 的策略与额度由 A 本地执行。

<a id="agent-binding-protocol"></a>

### Agent 绑定前的交接与正式安装

**绑定交接 v1。** Owner 向 A 提交草稿时须以独立管理动作承诺目标公钥、环境、钱包、清单摘要和期限。A 持久记录原清单。Agent 在 A 的本机入口签署一次性领取挑战，签名覆盖领取用途、A 实例、环境、申请号、Key ID、随机挑战和到期时间。A 使用已核验的 Owner 草稿里的公钥验签，消费挑战后返回对应的规范原文。提交持有证明时，A 重算清单摘要、核对目标与有效期。申请号关联交接记录，证明继续使用既有 `agent.binding.v1` 的 ManifestHash 及消息编号。参见[路由、编码、独立向量和重试语义](../protocol/testdata/agent-challenge-v1/README.md)。[既有证明字段](../protocol/testdata/policy-manifest-v1/README.md#short-lived-agent-proof-of-possession) · [Owner 与 Agent 绑定示例](owner-cli.zh-CN.md#给-w1-正式绑定-k1)

**钱包发现 v1。** A 本机 Agent Socket 使用 `POST /v1/agent/discovery:challenge` 和 `POST /v1/agent/discovery:list`。绑定领取、钱包发现与钱包级 AgentRequest 各自核验签名用途。可信、已核实的结果只返回 0 或 1 个钱包，MPC 策略尚待同步时返回可重试状态。[签域、字段、错误与公开投影](../protocol/testdata/agent-challenge-v1/README.md)
策略同步待核实时，错误可附 `blocked_reason`。A 本次进程曾核实同一钱包和 Agent 公钥的策略时，另附 `last_verified_policy_version`、`last_verified_at_ms`。B 的租约探测失败时，当前状态为 `UNKNOWN`，可附 A 本次进程收到的 B 上次成功观测时间。如果连钱包发现也因策略待同步而暂停，错误可附同一 Agent 对应的 `last_verified_policy_lease_at_ms`。历史信息仅供追溯，付款仍须核实现行授权和租约。


**现有安装协议。** 正式 Manifest 由 Owner 签名。Local HD 的 `policy.write.v1` 安装命令同时承诺 ManifestHash 与 PossessionHash。MPC 发给 B 的 `policy.install` 同时覆盖已签 Manifest、K1 的证明及 A 对该操作的 `policy.reserve` 回执。只有在确认安装尚未提交时才替换过期证明，并为已改变的安装命令取得新签名。B 已在有效期内核验并提交后，A 可按 B 签名记录中的原核验时间验证延迟送达的证明，仍须核对当前 Owner、钱包绑定和策略版本。[Local HD 安装正文](../protocol/testdata/policy-manifest-v1/README.md#activation-body) · [MPC 命令编码](../walletd/internal/adapters/canonicalcbor/peering.go) · [延迟同步校验](../walletd/internal/application/pairing/policy_sync.go)


<a id="mpc-sign-result-peer"></a>

### 签名结果补投与额度处置

A 可在此通道按原请求查询 B 的额度处置。已结算或已释放时，B 返回绑定查询的 Device 签名回执。旧授权缺少原计划时返回 `PLAN_REQUIRED`，A 按原 PlanHash 补投公开计划。B 返回的实时额度快照按已授权的纯加速关系共享本金，Gas 取同组活跃版本的最高预算；查询交易可看到 A 已验收的额度状态与胜出交易哈希。Agent 使用原加速或有限取消入口为同一 Nonce 提交新计划，逐笔取消引用 Owner 签署的有限 Grant。自主取消使用独立动作 `transaction.cancel-own.v1` 和替换种类 `CANCEL_OWN`，走 A 的 Agent `:cancel`，Grant ID 为空且摘要全零。当前 Owner Manifest 必须显式授权该 Scope；A 与 MPC 的 B 核对原请求的 Agent、Key ID、凭证与绑定版本，执行当前钱包的费用和额度策略。两种请求都只产生原地址同 Nonce 的零金额、空数据自转，沿用同步确认与最终性查询。

签名结果补投使用 `WS /peer/v1/tasks/{requestId}/result` 与子协议 `agent-wallet.sign.v1`。A 先读取本机检查点，缺少结果时主动连 B。结果连接只允许查询、取回和签收，关联原签名会话。正常签名仍在原任务 WS 完成，A 本机已得到的结果可独立交付。[W1 断线恢复流程](architecture.zh-CN.md#断线补取与拒签)

B 算出并验证完整签名后，在独立的 15 秒本地写入期限内保存原结果密文。A 在此时关连接，仍可按原请求补取。签名轮次继续受原连接和授权期限限制。若最终签名没有生成或 B 本地保存也失败，两端保留已有风险记录。

**收件人。** 支持补投的签名开场时，B 将 A 的 X25519 接收公钥与受信的 Owner 授权中 A 的收件指纹和版本核对，并将原 A 的身份、收件版本及指纹绑定到新版授权回执。B 使用签名结果专用的 HPKE 上下文封装原签名，绑定环境、钱包、KeyRef、请求、签名会话、PlanHash、原 Config、授权回执摘要和该收件人。Device Key 负责签署控制消息。重连不得更换原收件人。历史回执按原版本和原摘要核验，缺少可信收件绑定或待交付密文的请求只按已有结果和 Gate 证据核对。[收件公钥和指纹登记](../walletd/internal/application/keyruntime/owner_recipient.go)

**鉴权。** A、B 在已配对的 mTLS 连接上验证当前设备及钱包绑定，并核对原任务绑定的身份与版本。每次重连请求使用新的设备签名、消息编号和有效时间窗，B 的签名响应绑定本次请求摘要。三种动作均核对原 `walletId / requestId / sessionId / planHash / activeConfigId / authorizationReceiptHash`。获取密文还需核对原 Agent 当前的交付权限。Agent 从 A 取 RawTx 时仍按原请求与当前 Agent 绑定鉴权。

| 控制动作 | B 的响应及落库语义 |
|---|---|
| `sign.result.status` | 返回原 Gate 和交付证据。B 区分原任务仍在执行、已有可取密文（`READY`）、已签收（`RECEIVED`）及暂无可取结果。历史请求只有预期哈希时返回 `HASH_ONLY`。可取时用 Expected TxHash 标识已签交易，用密文摘要标识已落库的封套。查不到结果本身不足以证明未出签。 |
| `sign.result.fetch` | 对仍有权取件的原 A 返回已提交的同一份密文。B 的设备签名覆盖原锁定回执摘要、Expected TxHash 和密文摘要，A 与原请求逐项核验。设备已撤销、绑定不匹配或摘要冲突时拒绝交付。 |
| `sign.result.ack` | A 验签并确认本机 WDK 检查点已落库后，以设备签名确认原请求、Expected TxHash 及密文摘要。B 幂等保存签收记录，重复 ACK 返回原签收凭据。当前实现保留原结果密文与双端签收凭据，重复查询可核对同一结果。 |

A 的后台任务按原请求补查或补送 ACK。设备鉴权的 `sign.result.status` 还支持只读的 `EvidenceOnly` 查询，用于取得 B 的签名锁定回执与签名审计事件。此分支只返回账本证据，不提供交易签名或结果密文。以上操作不触发 `sign.reserve`、MPC Open 或 CMP 轮次。结果签收发生在签名生成后。A 核验 B 的签名回执与审计原件后，本机以 `EXPOSURE_MIRRORED` 事件通知读取方。额度继续由 B 的权威账本处理。

### 已签发的 raw32 创建任务

历史授权使用 `wallet.task.protected.v1`。Owner 沿用原任务的编号、配对和钱包声明、参与者及有效期。签名正文使用 `agent-wallet/owner-wallet-task/protected/v1`，规范 CBOR 的 1～9 号字段与任务 v1 同形。10 号字段为 128 字节，依次是 A 的 RecoveryID、InputMAC、B 的 RecoveryID、InputMAC。两个 RecoveryID 必须不同。每端的 Recovery Key 为 Owner 独立随机生成的 32 字节。计算式中的 `00` 指一个零字节。

```text
RecoveryID = SHA256(UTF8("agent-wallet/mpc-recovery-id/v1") || 00 || recoveryKey)
InputMAC   = HMAC-SHA256(recoveryKey, UTF8("agent-wallet/mpc-wallet-password/v1") || 00 || walletPassword)
```

当前 Owner 管理接口的秘密输入统一用 HPKE 密文。历史签名和上述承诺可在 Unix 或 HTTPS 上随原任务重新投递；接收端用原指纹和 InputMAC 核对解封后的凭证。新创建任务使用 `wallet.task.sealed.v1`。加密上下文及两端的密文样例见[Owner 任务互操作向量](../protocol/testdata/owner-task-v1/README.md)。旧版绑定任务已确认且尚无启动或钱包材料时，可以另签单次受保护 KEYGEN。既有候选、备份和未决 COMMIT 仍归原 CREATE1。


<a id="mpc-agent-remaining-quota"></a>

### Agent 剩余额度

`GET /v1/quota` 复用 Agent 查询头和 QueryBody，action 为 `transaction.quota`，Owner 策略须授予同名 scope。Agent 只访问 A。Local HD 由 A 在同一事务内核验当前 Owner 策略、Agent 绑定和额度账本，计算各链剩余额度。MPC 由 A 向 B 实时查询并验证设备签名，B 用权威账本计算剩余额度。返回示意如下，资产金额为十进制最小单位字符串。B 不可达时不返回历史余额度。

```json
{"wallet_id":"W1","quota":{"as_of":"2026-11-11T03:00:00Z","policy_version":1,"ledger_version":1,"chains":[{"chain_id":"1","native_remaining":"30000000000000000","gas_remaining":"42000000000000","tokens_remaining":{},"transactions_remaining":3,"outstanding_slots_remaining":2,"outstanding_slots_limit":3,"rate_remaining":3}]}}
```

每个链条目另含 `fee_policy`，公布 `max_gas_limit`、`max_fee_per_gas_wei`、`max_priority_fee_per_gas_wei`、`budget_per_transaction`、`budget_per_window`、`window` 和 `fee_contract`。同一条目的 `gas_remaining` 是账本在该时点算出的周期可用 Gas 预算，单位为 wei。

交易确认时由相应权威节点（Local HD 的 A 或 MPC 的 B）重新核验并原子预占，额度查询不会锁定金额。[签名授权与额度预占](../walletd/internal/application/pairing/signing_reserve.go)

### 本机 Owner 备份管理

以下 POST 路径以 `/v1/admin/wallets/{walletId}:` 开头。使用现有 management v1 Canonical CBOR body 和 SignedOwnerCommand proof。各端签自己的 instance 和 wallet。签名字段 20 是可选的 32 字节 ConfigID，仅用于 MPC。保持原请求和幂等键重投已批准操作，新的检查使用新的 operation 和有效 Owner 命令。

| 路径后缀 | 签名 action | 输入和结果 |
|---|---|---|
| backup / restore | wallet.backup / wallet.restore | 原 Local HD 导出同时登记密文。restore 指定 packageHash、expectedVersion、inputID，传 recovery_key 和新候选密码，返回 CANDIDATE_STAGED。 |
| mpc-backup / mpc-restore | mpc.backup / mpc.restore | 签署 packageHash、ConfigID、expectedVersion、inputID。仅向本端提交 recovery_key。创建回执和受信 Config 指定来源。restore 要求目标钱包有效解锁租约。 |
| verify-stored-backup / mpc-verify-backup | wallet.verify-stored / mpc.verify-stored | 签署相应包、版本和 inputID，提供本端 recovery_key。Local HD 可附原 v1 package，按签署的摘要和本端真实根身份验证后登记。返回本次验证状态。 |
| backup-health / mpc-backup-health | wallet.backup-health / mpc.backup-health | 签署包、版本及 MPC ConfigID，查询无需秘密。checked_at 和 verification_operation 对应最近验证，当前文件回读失败会降级状态。 |
| restore-status / mpc-restore-status | wallet.restore-status / mpc.restore-status | 签署包、版本及 MPC ConfigID，用 creation 字段引用原 restore 操作。当前 Owner 可在重启后查询候选是否已持久化。 |

新建 MPC 钱包的 CREATE1 自动完成两端本地文件备份。每端签署首次 CREATE_READY 前，必须已从 RecoveryStore 回读、用本端恢复凭证还原完整 Config 并提交文件索引和设备验证凭据。Owner 可直接查询 :mpc-backup-health；:mpc-backup 保留给显式补登记和旧钱包。后续 Owner 复验结果优先于创建时凭据。

当前本地 RecoveryStore 默认使用 SQLite 实例目录的同级目录（原路径追加 `.recovery-packages`）。每个包按摘要命名。两端分别部署并保管。跨设备转移和离机保管由 Owner 安排。已提交代次及历史来源按下文 Refresh 协议核对。

Owner 可用同一 Admin 前缀调用 :list-backups（wallet.backup-list），以 limit（1～100）和可选 afterId（上页包摘要）分页读取本端钱包的包摘要、KeyRef、角色、创建时间和 MPC ConfigID。

### 备份节点接口范围

登记回包丢失时，Owner 可以重送原请求。原签名已过期时，Owner 重新签署相同的登记内容。S 先验当前 Owner 签名和有效期，再读取并核对原授权及历史凭据，仅在设备、范围、版本及撤销状态均与当前记录相同时确认成功，不改写历史。旧版本和同版本的不同内容仍拒绝。

S 的 Owner 管理操作登记、轮换或撤销设备公钥及钱包权限。存取请求由调用设备签名，绑定目标服务、环境、钱包、KeyRef、源角色、代次、操作 ID 和包摘要，并检查有效期、防重放与幂等。S 持久化后签发原对象回执。跨设备下载另验当前 Owner 的限时取回授权及新设备持钥证明，凭证仅允许读取指定密文。A/B 的 READY 绑定必需目的地、对应存储证据与本端实际回读验证收据。路由与签名正文见[备份节点协议与兼容](#备份节点协议与兼容)。

### Owner 发起 MPC Refresh 和历史来源恢复

两端 Owner 管理入口接受 `POST /v1/admin/wallets/{walletId}:refresh`，包括已配置的 Owner HTTPS。使用 Base64 编码的同一份 Peer Command body、Owner proof，以及各自的 sealed_input。操作标识 F1 为随机 32 字节的小写十六进制。Action / BodyType 为 `mpc.wallet.refresh` / `mpc.wallet.refresh.v1`。命令指定 A 实例、环境、配对 ID、钱包、绑定版本，96 字节 payload 依次为当前代、数学来源代、钱包绑定哈希。普通刷新前两个值相同。历史恢复必须显式指定已确认归档代次。钱包绑定哈希承诺 K1 和两端设备。

按 possession 为空的命令计算 draft hash，分别用 RefreshInputInfo(draft, role, pin) 封装本端恢复凭证；明文密码字段为空。最终 possession 为 SHA256(A 密文) || SHA256(B 密文)。Owner 以 A 的钱包资源签署最终命令，MessageID、RequestID 和幂等键均为 F1，独立序号 1，前序摘要为零。两端核对同一有效 Owner 和当前绑定。时间窗须在绑定有效期内且最长十分钟。使用现有活动钱包租约提供在线加密能力。进程重启后需要时分别重新解锁并补投原授权、原输入密文。

A 的任务 Worker 从本端 SQLite 拉取 F1，主动走配对 mTLS。正常连接承载 Open/ACK、Taurus 轮次和设备签名的 READY_A、READY_B、COMMIT、B 回执、A 确认、B 完成确认。控制帧绑定同一描述符、配置、包及本端候选密文摘要。B 在回执事务中切换并归档，A 在确认事务中切换并归档。恢复连接重放同一 F1 的已签原件。未决刷新阻止普通签名与派生；有持久候选可补验，无候选的未知数学会话保持阻断。完成后按新代解锁。重复提交原请求返回本端状态。

Owner 也可通过本端 peer-control 的 `mpc.refresh.inspect` 查询原 F1。使用目标节点当前 Owner 的钱包级命令签名，payload 为 F1 的 64 字节十六进制文本，命令绑定配对、钱包及绑定版本。返回该端实际 Active 和已持久化的签名记录，查询不需要恢复凭证。

<a id="owner-remote-recovery"></a>

### 旧 Local 丢失后替换设备（本机 Admin）

以下说明本机 Admin 协议。Owner CLI 通过受限 Owner HTTPS 发起冻结、独立配对、替换、恢复取消与重新启用。操作顺序见[更换 MPC 节点 A](recovery.zh-CN.md#更换-mpc-节点-a)。

Owner 在新 Local 初始化独立设备与收件公钥。向 B 的 `POST /v1/admin/recovery/local:start` 提交规范 Freeze body 和 SignedRecoveryCommand proof（标准 Base64）。正文签署 recovery ID、环境、B、W1/K1、当前 Config、原钱包绑定摘要/配对/version 和新 Local 的完整设备承诺。B 核对 Owner 命令链，将 W1 锁定并撤销旧钱包绑定，保留原账本。已有刷新提交结果不明须先查清当前代次。

Owner 使用既有实例配对流程配对新 Local 与 B，再向各端本机 `POST /v1/admin/recovery/local:replace` 投递相同的 Peer Command 和 Owner proof。Action/BodyType 为 mpc.recovery.replace / mpc.recovery.replace.v1，命令格式、HPKE info 及双密文摘要沿用 Refresh。payload 是 EncodeTransfer 的规范正文，签署原 Freeze、完整来源 A 身份、Package A 摘要、新钱包绑定和 B 的备份保护引用。新绑定版本为旧版加一，前序哈希指向旧钱包绑定，引用新实例配对。两端保留原 CMP PartyID。各端 sealed_input 含本端钱包密码和本端恢复密钥，新 A 的密码保护新生成的 WDK。只有新 A 的请求带 package 字段（原 Package A 密文）。B 从本端在线或获准的历史代取 Config。每端按新作用域重新加密恢复候选，使用同一恢复会话进行 Refresh、两端文件验证及 READY/COMMIT。需要凭证补投时重复原请求。替换完成返回 DEVICE_REPLACED_RECOVERY_LOCKED。Owner 随后核对旧风险并办理取消和重新启用。[换机后的恢复取消与完成](#换机后的恢复取消)

冻结后当前 Owner 可在 B 使用 peer-control 的 `mpc.recovery.risks` 读取恢复清单。钱包资源、旧配对 ID、原绑定版本及 payload 中的 recoveryId 均在签名内。返回单个 B 端 SQLite 快照的 ledger_version 与 groups，各组按链、规范付款地址和 Nonce 标识，versions 记录各版请求、计划、原会话、锁定值、Gas 预算和已有的 TxHash/最终赢家。RESERVED 与 EXPOSURE_LOCKED 保守列入风险。各版金额供识别，不能直接累加为加速系列总占额。B 的已有对账任务使用可信 RPC 推进结算；查不到结果、只有 Nonce 变化或缺证明时不会释放可能已经签出的风险。

### 备份节点协议与兼容

1. S 可用 `owner-pin` 导出公开身份。A/B 的受保护配置 `backup_endpoints` 是 Endpoint 数组；每项包含 HTTPS 根 URL、TLS 叶证书 DER 的 SHA-256 小写十六进制、S 公开 DeviceIdentity、GrantVersion 和 LocalAlso。服务证书还须匹配主机名、有效期和 serverAuth。每个目的地的 ID 是恢复模型 Endpoint.ID()；URL、证书、服务身份、版本或必需的本地副本发生变化时使用新的 ID。源端授权字段空值沿用本地文件。
2. CREATE1 的规范任务新增可选 CBOR 整数键 12，依次为 A、B 的目的地 ID。未设置时原 v1 字节及向量不变。Refresh 签名 payload 可在原 96 字节后追加 A/B 两个 32 字节目的地摘要（本地为零）；只能整组出现。换机有远程字段时使用 transfer/v2，Destinations 指定新包位置，SourceProfile 指定取回旧包的服务器配置。本地旧 transfer/v1 继续按原编码验证。Local HD 的 wallet.backup 使用可选 management CBOR 键 21 绑定本次备份目的地。
3. S 的 /v1/backup/register 接收 Register；/v1/backup/access 接收 Request。JSON 字段与 `internal/domain/recovery/remote.go` 的类型一致。签名使用固定 v1 域分离摘要与既有 Canonical CBOR Owner/Peer 签名封套。每次读取生成新的随机请求挑战；重复上传同一对象用相同会话、钱包、角色、代次和包摘要，返回 S 保存的原签名回执；同一对象位置的不同密文拒绝。S 验证当前有效的 Owner、设备登记或限时 fetch 授权。
4. 签名 :list-backups 返回的公开 manifest 可由 Owner 保存在旧 A 之外；含完整源身份、包 ID、配置位置、S 的存储回执、本端回读证明、已有生效记录与最近显式复验。Owner 同时保存对应 Endpoint，使用已固定的服务公钥核对回执。`:backup-health` / `:mpc-backup-health` 的 locations 按本地及服务 profile 标记 READABLE 或具体失败，整体健康仍要求完整实解证据。
5. 向新 A 的 :replace 请求可用 permit 替换 package；票据绑定恢复编号、旧 A 的命名空间、原代次/任务/包 ID、新 A 的设备身份、有效期与读取动作。新 A 持自己的私钥签 fetch，验证 S 的收据并下载，之后复用本地包恢复和目标 AAD 重新加密。新 A 的恢复密钥通过原 sealed_input 到达新 A。B 继续只接收本端输入。票据过期可另签票据，换包、设备或签署的 profile 需要相应新授权。

S 到期或被封存后返回不可用，部署者可用受保护的密码 FD 重启解封。服务独立保存不可变包、存储回执、登记版本历史及读取审计。S 的目录与 A/B 钱包账本使用不同的迁移目录，不能通过修改启动角色互换。

已有远程必需位置的当前代次发起 Refresh 时，Owner 必须签署下一代的目的地。回到仅本地时使用显式 160 字节布局，两端目的地均为零；旧的 96 字节授权不能隐式取消已要求的远程位置。换机授权如选择远程取回，也须声明新包目的地。

Owner HTTPS 的 `POST /v1/admin/wallets/{walletId}:list-backups` 接受本机同格式的签名分页查询。MPC 条目携带公开的来源身份，包号是密文字节的 SHA-256。

`POST /v1/admin/wallets/{walletId}:recovery-progress` 使用 Management 正文、动作 `wallet.recovery-progress` 和同名的 `.v1` Owner 钱包签名。查询号放在 Operation，只读序号为 1，前序摘要全零。冻结前向 B 查询时 Creation 与 VerificationID 留空。按原恢复核对时两字段分别为恢复号及可选的原就绪或完成操作号。节点在同一事务核对当前 Owner、钱包与设备角色，返回本端证据，不消耗命令序号。B 的 `freeze_proof_hash` 标识原冻结命令的签名正文。查询已完成操作时，B 按完成回执中的策略版本取出对应签名记录，并核对两条记录的配对、原操作号和来源摘要。

配对草稿、批准、读取、证书签发及连接的原 OwnerCommand 可以使用 `POST /v1/admin/agent-bindings:installation` 查询。查询由当前 Owner 签署，节点验证旧命令签名和目标实例后返回已提交状态或未观察到的状态、原命令是否过期及当前序号。已受理连接的分布式结果仍须通过原配对核实。

### 同实例端点与迁移检查点

Owner 通过受限 HTTPS 调用 `POST /v1/admin/wallets/{walletId}:endpoint-check`。管理正文使用 `wallet.endpoint-check`，在包摘要字段承诺原 X25519 收件钥标识。签名只读查询使用新请求号；服务核验当前 Owner、收件钥和本地权威状态。返回 `facts` 与 `device_proof`。设备封套的请求号及幂等键分别承诺本次挑战和管理正文摘要，正文哈希承诺事实字节。Owner 验证原登记设备、角色、版本、Owner 命令头及 W1 的账本、审计和活动代次后方可发布新端点。

### 换机后的恢复取消

恢复取消沿用旧交易所在链的费用合同和原生币单位。附加费用网络由 B 就自转计划查询可信 RPC，批次承诺报价与预算，预留执行费上限、L1 数据费及 operator fee。B 首次确认重新核价，附加费超过已批准报价或预算不足时重新报价。最终回执按链的费用证据结算，恢复取消的费用调整引用 Owner 批次预算。

新 A 的 Admin 接受 Owner 签名的 `mpc.recovery.cancel.payload`，用原恢复 ID、逐笔 request ID 读取 WDK 加密保存的 Type-2 交易及预期 TxHash。Owner 客户端广播后签 `mpc.recovery.cancel.report`，记录提交、失败或超时及对应哈希。B 的 `mpc.recovery.cancel.reconcile` 按该笔所属的钱包、链、付款地址和 Nonce 查询可信 RPC。结果为 `RECOVERY_PENDING` 或 `FINALIZED`，后者包含实际赢家的 request ID 和最终性证据。广播报告不改变额度。

Owner 用同一份新 Agent 策略 Manifest、持钥证明及新 A 的结果加密公钥标识完成换机。先向 A 提交 `mpc.recovery.complete.ready`，再向 B 提交带 A 回执的 `mpc.recovery.complete`，最后将 B 的完成回执随本端完成命令交给 A。三次投递分别绑定目标实例和命令序号。A、B 核对已提交代次、各自实际备份和对端签名证据。B 在一个事务中复核旧额度账本、登记新绑定和新策略、激活 W1。A 收到 B 回执后激活本地绑定，按 B 的策略历史同步到指定的新版本后接受新 Agent。断线后若原命令仍在有效窗内，可精确重投以取得已保存的回执。

恢复清单与持钥证明使用替换记录中的来源 A、W1 和 KeyRef。新 A 的领取挑战及恢复后日常 Agent 请求使用新 A 实例。B 首次受理核对清单和持钥证明的当前有效期。若 B 已完成，按原操作查进度同时取得设备签名的完成回执与 `policy_evidence`。清单仍有效而证明到期时，新 Agent 对原清单重新证明。清单也已到期时，新 A 的最终命令携带原证明、B 的 `Peer` 及 `PolicyEvidence`，按同操作、同版本、同绑定和同一组签名字节核对 B 的原核验时间；普通交易仍要求当前有效策略。[恢复完成实现](../walletd/internal/application/pairing/recovery_complete.go) · [Owner 恢复绑定](../cli/owner/src/wallets/recovery-binding.ts)

取消批次还绑定新 A 的 X25519 结果接收公钥与版本。B 可保存只对该接收方可读的结果密文。A 首次未能落库时，按原 request ID、原签名会话取回密文，验证签名、计划和 TxHash，用本端 WDK 存好 Raw Tx 后再签收。仅有最终 Gate 记录且无可补取结果时，仍按可能已签处理。报价可指定逐 Nonce 的 Groups 分页，每批最多 16 组；总预算核算包含同一恢复中此前已花和仍可能执行的 Gas。

### 已投递签名事件

Owner 在受限 Admin peer-control 上使用钱包级 OwnerCommand，动作 `mpc.audit.delivery.read`。正文绑定当前实例、钱包和要查询的 Outbox Ref（原始链、事件 ID、目的地）。`DELIVERED` 返回原始签名事件、审计公钥和来源序号。CLI 本地投影目的地为 `local-events` 或 `policy-events`；对端原件保存在 `peer-audit`。Agent 的 Wait/Events 继续使用原有过滤和游标。

Owner 尚未取得 W1 的事件引用时，用当前管理身份签署 `mpc.audit.delivery.list`，按钱包分页读取已投递的引用。Owner 分别记录每端的分页进度，再按引用核验原件。任务事件使用双游标查询。[节点分页查询](../walletd/internal/application/pairing/audit_delivery_list.go) · [Owner 通知读取](../cli/owner/src/wallets/notifications.ts)

`audit.exchange` 与 `audit.ack` 是设备签名并绑定当前钱包版本的 Peer 控制消息。A 主动建立 mTLS 连接；B 在响应前提交收到的 A 事件及待发 B 事件的租约。A 核实 B 的签名响应并持久化后才回送 B 的租约确认。发送或签收中断可重复相同 Event ID；收件表不提供额度或签名权限。

### 运维探测与钱包签名前置条件

Agent Socket 提供只返回布尔值的 GET /live。Admin Socket 另提供 /ready、/version、/metrics、/operations/storage-health、/operations/key-protector-health；Policy 的 /operations/peer-health 检查已装配的 MPC 监听器。就绪探测不可用时返回 503。指标是 text/plain 的聚合计数，不含钱包列表或相关地址。

目标钱包使用 POST /v1/admin/wallets/{wallet}:readiness，正文和证明使用 wallet.readiness 的钱包级 OwnerCommand。成功返回钱包状态，例如 READY、WALLET_LOCKED、PEER_UNAVAILABLE 或 PEER_NOT_READY。MPC 钱包的 READY 表示 A、B 有共同可用的策略链及 Profile。B 的实例 /ready 仍检查其全部已配置 RPC。滚动升级可先升级 B；新版 A 收到旧版 B 缺少链信息的 READY 回执时将钱包显示为 PEER_NOT_READY。该结果是即时观察，不能用于签名授权。确认入口触发 RESOURCE_LIMITED 时返回 HTTP 429 和 Retry-After；稍后重试原请求及原凭据，链上 Nonce、余额及已锁 Exposure 的处理仍取决于原业务结果。


<a id="owner-cancel-grant"></a>

### 日常取消授权的 Owner 接口

A 的 Owner HTTPS 支持钱包级 `transaction.owner.read.v1` 和 `transaction.nonce-repair.grant.v1`。原计划及 Grant 的读取共用 `GET /v1/admin/transactions/{requestId}`。按既有交易查询正文读计划时使用实例命令序号；返回的 `source_can_cancel: true` 表示来源绑定仍有效，且具备逐笔取消准备与确认权限。A 也允许通过已有原命令证据查询核对钱包级 `transaction.owner.read.v1` 和 `transaction.nonce-repair.grant.v1` 的原签名与命令链位置。独立查询原 Grant 时，正文追加 CBOR 字段 13（Grant ID 文本）及 14（32 字节摘要），新读证明使用 sequence 1 和全零 previous。两种读法均须验证当前 Owner；后者不消费序号或 Grant 次数。[Grant 编码与签名向量](../protocol/testdata/replacement-v1/README.md) · [Owner 签发与状态查询示例](owner-cli.zh-CN.md#为一笔待确认交易签发取消授权)

<a id="owner-wallet-password-change"></a>

### Owner 逐节点钱包换密

本机 Admin Socket 和受限 Owner HTTPS 共用 POST `/v1/admin/wallets/{walletId}:change-protector`。提交使用异机管理 v1 的严格 JSON（body、proof、sealed_input）和规范管理正文。动作是 `wallet.change-protector`，BodyType 是 `wallet.change-protector.sealed.v1`，键 10 填目标节点当前 WDK 包装版本。两个 HPKE 明文槽依次放旧密码、新密码，各为 1～1024 字节。角色、节点收件指纹、钱包、操作和预期版本共同绑定封套，键 9 承诺整个封套。两种钱包均支持 A，MPC 另支持 B。命令沿用该节点的 Owner 序号、前序哈希和最长五分钟有效窗。

读取包装版本使用 POST `/v1/admin/wallets/{walletId}:protector-status`，管理正文动作 `wallet.protector-status`，键 7 填新查询号，键 9 为空、键 10 为零，其他可选字段省略或按管理正文规则归零。Owner 用 `wallet.protector-status.v1`、序号 1、全零前序签名。成功响应含 environment、instance_id、role、wallet_id、query_id、current_version。版本用无前导零的十进制字符串。

提交回执及 POST `/v1/admin/operations:read` 的独立查询沿用异机管理 v1。完成结果含 wallet_id、applied_version、current_version、cleanup。applied_version 为原期望版本加一，current_version 为核对当时的包装版本，两者均用十进制字符串。cleanup 的 PENDING 或 COMPLETE 描述本次换密对应的清理待办。单次 UNOBSERVED 保留原操作，授权过期后先核对节点时钟及命令链。原操作收到迟到的完成回执时，只有 applied_version 仍等于 current_version 才能采用该次密码。[公开向量](../protocol/testdata/owner-remote-management-v1/vectors.json)

### 主控迁移的只读命令进度

POST `/v1/admin/owner:command-progress` 接收 body、proof。管理正文使用 owner.command-progress、实例作用域和本次查询号。当前 Owner 以 owner.command-progress.v1、序号 1、全零前序签发最多五分钟有效的读取证明。节点在同一事务验证当前凭证和持久命令链，返回 environment、role、instance_id、query_id、owner_version、head_sequence 和 head_hash，版本和序号为十进制字符串。`observed_at_ms` 给出核对时节点的 Unix 毫秒时间，供 Owner 同时核对原授权是否到期。查询本身无需消费序号。

普通付款的单笔只读查询可返回 A 的 `confirmed_at_ms`、`signed_payload_at_ms`、`confirmation_to_payload_ms` 与 `local_mpc_signing_ms`。签名时间取同一端同一会话的 RUNNING 到 COMPLETED。缺少时间证据时省略；显式的 0 表示两次观察落在同一毫秒。钱包最终结算后，`receipt_block` 和 `finality_anchor` 给出钱包核实的回执块和最终性锚点。使用原 Agent 本地数据目录，还可通过 `wallet-cli tx status --business-key KEY` 只读查询已保存准备回执的付款。交易视图的 `from` 来自原请求绑定的 Nonce 账户。Agent CLI 的 `tx status` 读到回执后会按当前授权查询一次额度，将原链的可用名额、上限与核实时间写入 `quota_observation`。额度暂时无法核实时，该项标为 `UNVERIFIED`，已读到的回执和交易状态仍可查看。
