# Pairing and Binding v1

[配对向量测试](../../../walletd/internal/adapters/canonicalcbor/pairing_test.go)核对四种公开结构的 Canonical CBOR 与域分离 SHA256。它们是待验证声明，不代表已验签、设备可信、Session 已消费或钱包已激活。没有 PeerPrincipal、Certificate Private Key、Pairing Code 或 MPC 材料。

全部键是整数，字段必填、禁止 unknown/duplicate/noncanonical/trailing 项，最大 8192 bytes。编码规则沿用既有 Canonical CBOR Profile。摘要为 `SHA256(UTF8(domain) || 0x00 || canonical_cbor)`；旧 Owner/Agent/Peer/Recovery Envelope 保持字节，后续明确 Owner Action 的 BodyHash 引用对应摘要。

Device 子表：1 InstanceID，2 DeviceID，3 NodeRole，4 Ed25519 PublicKey(bytes32)，5 KeyID(bytes32)，6 CredentialVersion。KeyID 沿用 identity 的 `SHA256("agent-wallet/ed25519-key-id/v1\0" || PublicKey)`。Local/Policy 的 Role 固定，Instance 和密钥必须不同；DeviceID 在轮换时可保持稳定。模型只查形状，曲线点规范性/真实持有证明/当前凭证和权限由后续用例及身份适配器验证。

| Domain | 键及含义 |
| --- | --- |
| `agent-wallet/pairing-authorization/v1` | 1 Domain，2 FormatVersion=1，3 Environment，4 PairingID，5 Local Device，6 Policy Device，7 IssuedAt，8 ExpiresAt |
| `agent-wallet/pairing-session/v1` | 1 Domain，2 FormatVersion=1，3 完整 Authorization 子表，4 AuthorizationHash(bytes32)，5 State，6 RecordVersion，7 Attempts，8 UpdatedAt |
| `agent-wallet/instance-peer-binding/v1` | 1 Domain，2 FormatVersion=1，3 Environment，4 PairingID，5 Local Device，6 Policy Device，7 AuthorizationHash(bytes32)，8 BindingVersion，9 PreviousHash(bytes32) |
| `agent-wallet/wallet-peer-binding/v1` | 1 Domain，2 FormatVersion=1，3 Environment，4 WalletID，5 KeyRef，6 InstanceBindingHash(bytes32)，7 Local Device，8 Policy Device，9 LocalPartyID，10 PolicyPartyID，11 ParticipantSet(array2)，12 ProtocolID，13 Threshold，14 BindingVersion，15 PreviousHash(bytes32)，16 IssuedAt，17 ExpiresAt |

所有时间是 UTC Unix milliseconds，正数且不超过既有 MessageTime 上限。PairingID 为非全零、64 字节小写 hex 字符串，表示后续从随机源生成的 32 字节 ID；形状校验不能证明熵。配对授权最长 5 分钟。Attempts 表示累计失败尝试，最大 5，达到上限转 FAILED；不携带客户端选择的重试预算。Session 的非零 AuthorizationHash 必须等于完整子表的规范摘要。

Session：CREATED → AUTHORIZED → CONNECTING → COMMITTING → ACTIVE。提交前可可靠失败或到期；COMMITTING 的未知结果只能按原 ID 恢复，不能自动 EXPIRED/FAILED 或重新开始。已进入 COMMITTING 的原提交可在短时授权到期后收敛 ACTIVE；是否双方已经可靠提交由[实例绑定](../../../walletd/internal/application/pairing/instance_binding.go)的持久证据验证，不由该纯状态检查推断。

Binding 声明与本地激活状态分开，声明中不加入本地 mutable state。PENDING/ACTIVE/SUSPENDED/REVOKED/CONFLICT 用于后续记录；同代 REVOKED/CONFLICT 不直接回 ACTIVE。新 Owner Binding 必须走递增版本/前序 Hash 与重新激活。Version=1 的 PreviousHash 固定 bytes32(0)，以后必须非零；相同版本不同 Hash 拒绝，跨环境/实例组合/钱包/KeyRef 拒绝。相同版本相同 Hash 只表示精确历史重试，不授权重复副作用。

Wallet ParticipantSet 固定两项，按 ASCII token 字典升序排列，精确等于两端不同 PartyID。固定 `protocolId=mpc/taurus-cmp/v1`、`threshold=1`（required signers=2）。WalletID 是跨实例共享逻辑 ID，两个 InstanceID 分别绑定；不能以 Policy 本地实例 ID 替换原 Local 钱包归属。Wallet Binding 的有效期不与短时 Pairing Session 期限混为一谈。

`vectors.json` 的 6 个公开样本使用 RFC 8032 公钥；Python 独立 CBOR writer/hashlib 固定答案，Go 严格 decode/encode/hash 及拒绝/字段敏感性测试验证。运行 `python3 -B reference_verify.py` 只核对，不改写答案。包含授权、CREATED/AUTHORIZED Session、实例绑定及钱包两个相邻版本。本项没有 Owner 数学签名向量；签名授权在第 4/8 项接入。
