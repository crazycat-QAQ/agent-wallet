# Pairing control v1

本目录记录[实例级草稿、查询和持久检查点的测试向量](../../../walletd/internal/adapters/canonicalcbor/pairing_control_test.go)。原 pairing-v1 四种 Domain、Owner/Peer Envelope 与既有向量保持原字节。三种新正文仍使用固定 Domain、FormatVersion=1 和 Canonical CBOR；Hash 为 SHA256(domain || NUL || canonical bytes)。

| 正文 | 整数键 |
| --- | --- |
| pairing-draft/v1 | 1 完整 Domain `agent-wallet/pairing-draft/v1`，2 Version，3 Environment，4 接收 InstanceID，5 OperationID，6 Local Device，7 Policy Device，8 LifetimeSeconds(1..300) |
| pairing-read/v1 | 1 `agent-wallet/pairing-read/v1`，2 Version，3 Environment，4 接收 InstanceID，5 PairingID，6 OperationID |
| pairing-checkpoint/v1 | 1 `agent-wallet/pairing-checkpoint/v1`，2 Version，3 本地 InstanceID，4 完整规范 Session bytes，5 前一检查点证明 Hash(bytes32)，6 原请求 Hash(bytes32)，7 原 Owner 完整 ProofHash(bytes32)，8 Kind，9 Rejection |

Device 子表沿用 pairing-v1。Draft/Read 上限 8192/2048 bytes；Checkpoint 上限 12288 bytes。必填零字段也编码，unknown/duplicate/非规范/尾随输入拒绝。Checkpoint Kind 为 DRAFT_CREATED/OWNER_AUTHORIZED/ATTEMPT_REJECTED/SESSION_EXPIRED；Rejection 为 NONE/AUTHORIZATION_MISMATCH/AUTHORIZATION_EXPIRED，组合受 Session 状态/计数约束。签名、当前身份、真实时钟和 Replay 不由 Codec 代替。

检查点用真实服务器 DeviceKeyHandle 签固定 `pairing.checkpoint.v1` Peer Envelope：Sender 是本实例，Resource 是该 Session 的另一实例（保持旧 Peer Envelope 禁止 self-target 的约束）。Replay SessionID 为 pairing-{PairingID}，Sequence 为记录版本，MessageID 为 pairing-{PairingID}-{Version}；RequestID 为原 Owner OperationID，IdempotencyKey 为 OwnerProofHash 小写 hex。该消息仅作实例配对审计证据，不授予 PeerPrincipal，也不能替代 pairing.claim 授权。

完整签名证明的链 Hash 为 `SHA256("agent-wallet/pairing-checkpoint-proof/v1\0" || canonical SignedPeerEnvelope)`。写入前在事务外签名，最终同一 SQLite 事务再次核对当前 Owner/Device 与旧 Head，保存 Session、检查点、原请求、两份签名证明及 Replay/Operation 结果；未知 Commit 按原 Operation 恢复。[双端实例绑定](../../../walletd/internal/application/pairing/instance_binding.go)独立记录持久证据。检查点不代表钱包或钱包级审计记录。

草稿管理动作为 instance.pair.prepare.v1，查询为 instance.pair.read.v1；接收方 Resource 固定各自 Instance。授权正文仍用原 pairing-authorization/v1，`instance.pair.v1` 的 [Owner 授权验证](../../../walletd/internal/application/pairing/authorization.go)由各节点独立执行。同一份授权正文可以被双方核验，直接发往 A/B 的外层 Owner 命令必须分别绑定目标实例/命令链，不能改 URL 复用 A 的证明给 B。

vectors.json 含三个公开、未授信的独立 CBOR/Hash 样本；其中 Checkpoint 的 OwnerProofHash 仅为形状示例，没有宣称数学签名。参考脚本复用已锁定的 pairing-v1 纯 Python writer，只读核对；真实签名与历史验签由 Go/SQLite/KeyRuntime 集成测试验证。
