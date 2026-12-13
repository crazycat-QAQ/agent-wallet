# Peer control v1

[节点控制正文](../../../walletd/internal/domain/peering/model.go)。与 pairing-v1、pairing-control-v1 和既有 Owner/Peer Envelope 分开版本化；Format=1，Hash 固定 `SHA256(domain || NUL || canonical CBOR)`。所有字段（包括空 Wallet/Profile/Payload/Possession）必须存在，空 bytes 不编码为 null。

| 正文 Domain | 整数键 |
| --- | --- |
| `agent-wallet/peer-control/v1` | 1 Domain，2 Format，3 Action，4 Environment，5 接收 InstanceID，6 PairingID，7 OperationID，8 WalletID，9 目标版本，10 本地受信 Endpoint Profile，11 公开 Payload(bytes)，12 Possession(bytes)，用途依 Action 确定。`mpc.wallet.unlock` 在 Possession 中存放[按目标节点加密的 HPKE 封套](../../../cli/owner/src/wallets/mpc-unlock.ts)，Owner 签名覆盖含密文的最终命令摘要 |
| `agent-wallet/peer-control-record/v1` | 1 Domain，2 Format，3 本地 InstanceID，4 Environment，5 PairingID，6 Kind，7 RecordID，8 记录版本，9 PreviousRecordHash(bytes32)，10 State，11 公开 Payload(bytes)，12 SourceProofHash(bytes32)，13 UpdatedAt(ms) |
| `agent-wallet/peer-certificate/v1` | 1 Domain，2 Format，3 Environment，4 PairingID，5 Local Device，6 Policy Device，7 证书签发 InstanceID，8 PairingAuthorizationHash(bytes32)，9 SPKIHash(bytes32)，10 Serial，11 证书版本，12 NotBefore(ms)，13 NotAfter(ms) |

Device 子表沿用 pairing-v1。正文上限为 Command/Record 64 KiB、CertificateStatement 8 KiB；Payload ≤48 KiB，Possession ≤8 KiB。未知/重复字段、非规范 CBOR、尾随输入和字段组合不合法拒绝。PairingID 为非零的 32 字节小写 hex。首次记录版本=1/PreviousHash=0，后续版本逐一推进；证书期限最多 24h。

Owner Action 包括 certificate.issue / pair.connect / wallet.prepare / wallet.apply / wallet.connect / wallet.inspect / wallet.revoke / device.revoke / policy.install / policy.sync 等。[MPC 钱包解锁](../../../walletd/internal/application/pairing/mpc_wallet_unlock.go)也通过 Admin 通道提交，由目标节点独立核对 Owner 签名。端点 Profile 引用本机配置，命令不能自行指定 URL。Peer 操作包括配对与绑定的 claim/commit/ack、wallet.state 和 policy.deliver 等，[控制请求](../../../walletd/internal/adapters/peertls/client.go)对 wallet.state 使用含钱包 ID 的 GET 路径及 X-Wallet-Body 和 X-Wallet-Proof 两个请求头，其余控制操作使用固定 POST 路径。

控制请求使用 Device 签名 Peer Envelope，BodyType=`peer.control.{action}.v1`（pair.claim 为既有 `pairing.claim.v1`），Sequence=1；当前 Role/Environment/来源/目标/Device Key/Binding/mTLS 均须通过应用层验证。拥有正确字节或 PairingID 不构成 Principal。

Device 记录的 BodyType=`peer.control.record.v1`，目标为同一 Pairing 的另一端；Envelope 的 Sequence/IssuedAt 对应记录 Version/UpdatedAt，IdempotencyKey 为 SourceProofHash 小写 hex。SessionID=`peer-record-{SHA256(Kind || NUL || RecordID)小写hex}`，MessageID 再附 `-{Version}`。外层固定 JSON 仅 `{body,proof}` 两个按此顺序的标准 base64 字段，由固定 encoder 生成并作为 opaque bytes 交换；重复/未知字段和非规范变体拒绝。Peer 响应的签名 Payload 绑定完整 Result（Receipt 字段除外），SourceHash 绑定完整请求证明的 `SHA256("agent-wallet/peer-request/v1\0" || canonical SignedPeerEnvelope)`。

Kind 包括 CERTIFICATE / PAIR_RUNTIME / INSTANCE_BINDING / WALLET_BINDING / POLICY / DEVICE_REVOCATION。公开记录用于配对审计，不可装入 Secret/Lease/Signer；TLS Seed 独立随机并以真实 IDK 与完整 AAD 加密。TLS ≥1.3 + 双向 Device Pinning 不替代消息签名或 Wallet Binding。

`vectors.json` 是独立 Python writer 生成后冻结的五个公开样本。`reference_verify.py` 只读重算 CBOR、域分离 Hash、Device KeyID 和记录前序 Hash；[Go 向量测试](../../../walletd/internal/adapters/canonicalcbor/peering_golden_test.go)读取同一文件。
