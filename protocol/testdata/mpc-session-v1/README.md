# MPC Session Descriptor v1

Canonical CBOR 整数键 1～8 分别为固定域、版本 1、Envelope v1 的 Scope、Local Participant、Policy Participant、Coordinator、创建及截止毫秒时间。Participant 键 1 为 pairing-v1 Device，2 为 PartyID。摘要为 SHA256(固定域 UTF-8 || 单个零字节 || CanonicalDescriptor)。8192 B 上限；仅保存公开范围/操作承诺，不能以摘要代替操作授权。reference_verify.py 只读核对固定公开样本。

## Direct 开场格式

两端的可信操作流程先在各自数据库保存同一份 Descriptor。Local 在已配对的 TLS 1.3 连接上请求 `GET /peer/v1/mpc/sessions/{sessionID}`，显式协商 `agent-wallet.mpc.v1`。请求带一个 `X-Wallet-MPC-Open` Header，内容为标准 Base64 编码的 Canonical SignedPeerEnvelope。Open 和 ACK 使用已有 Peer Envelope 格式，签名体字段如下。

| 字段 | Local Open | Policy ACK |
| --- | --- | --- |
| BodyType | `mpc.session.open.v1` | `mpc.session.ack.v1` |
| BodyHash | DescriptorHash | 同一个 DescriptorHash |
| Resource / Sender | 目标 Policy Wallet / Local Device | 目标 Local Wallet / Policy Device |
| MessageID / IdempotencyKey | `open-` + SessionID | `ack-` + SessionID |
| SessionID / RequestID | 此 MPC SessionID | 同一个 ID |
| Sequence / 时间范围 | 1 / Descriptor 创建、截止时间 | 同样固定 |

Policy 在 101 前检查已有记录、Peer 设备签名、当前两级绑定、操作批准和 CAS。第一个 WebSocket binary message 是规范 SignedPeerEnvelope ACK，最大 8192 B。Local 验证 Pin、子协议、完整 ACK 和本地当前批准后交付连接。重试时由业务层查询原 ID，不能将重复开场当作新会话。连接 ACK 不构成协议完成凭据。

首次 Keygen 的开场停用使用 SignedPeerEnvelope，BodyType 为 `mpc.opening.stop.v1`。BodyHash 是 SHA256(ASCII("agent-wallet/mpc-control/v1") || 00 || BodyType || 00 || 原 DescriptorHash || 后继 DescriptorHash || uint64be(1))。时间窗取后继描述，Replay.SessionID / RequestID 取原 Session。停用请求用 X-Wallet-MPC-Stop 携带设备签名，请求体是指定后继的规范 Descriptor。两端都须在签发回执前永久停用原尝试并证明没有分配过启动许可。

每次 RUNNING 执行固定在原认证连接上。原连接中断即取消本次执行，原 ID 只保留作历史核对。旧版本的 `/resume` 路径及其控制消息被拒绝；已持久化的开场停用回执继续使用原编码和签名验证。

Owner 重新授权的测试向量在 `keygen-retry.json`。独立 Python 参考同时验证永久提名、Owner 的有时限授权、各自的域分离摘要，以及外层 Peer Command 的规范 CBOR 和摘要。设备处置使用 `mpc.keygen.retired-no-result.v1` 承诺旧 S1 和唯一后继 S2。Owner 可在收到提名后填写新的执行时窗。[管理接口与字节布局](../../../docs/walletd-signed-messages.zh-CN.md#keygen-owner-api)
