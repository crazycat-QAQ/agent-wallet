# MPC Envelope v1

[MPC 封套向量测试](../../../walletd/internal/adapters/canonicalcbor/mpc_envelope_test.go)使用本目录的公开参考格式，采用既有 strict canonical CBOR profile。拒绝未知/重复/缺失字段、非最短整数、乱序 Map、Tag、尾随数据与超限输入。所有字段必填，未使用字符串编码为 `""`、Hash 编码为 bytes32 全零；不能省略或用 null 替代。

| Header Key | 含义 |
| --- | --- |
| 1 / 2 | `agent-wallet/mpc-envelope-header/v1` / 格式版本 1 |
| 3 / 4 | Scope Map / Sender Map |
| 5 / 6 / 7 / 8 | Round / MessageType / MessageID / Broadcast Bool |
| 9 / 10 | PayloadHash bytes32 / PayloadBytes |
| 11 / 12 | IssuedAt / ExpiresAt（Unix 毫秒，Expiry 不包含端点） |

Scope Map 按 Key 1～10：ProtocolVersion、ProtocolID、Environment、WalletID、KeyRef、MPCSessionID、WalletBindingHash bytes32、WalletBindingVersion、按 PartyID 升序的恰好两个 Participant、OperationContext。

Sender Map 按 Key 1～6：InstanceID、DeviceID、PartyID、Role、KeyID bytes32、CredentialVersion。签名公钥只能来自当前可信身份查找，不能采信请求上传的 Key。

OperationContext Map 按 Key 1～11：Kind、RequestID、PlanHash、ActiveConfigID、AuthorizationKind、RequestProofHash、AuthorizationReceiptHash、WalletCreationID、RefreshSessionID、OldActiveConfigID、OwnerCommandHash。

- SIGN：2～7 有效，8～11 为零值。AuthorizationKind 精确沿用 `agent`、`owner_recovery`、`nonce_repair_agent`、`nonce_repair_owner`，不同值绑定不同签名。
- KEYGEN：8/11 有效，其余业务字段为零值，没有 Active Config。
- REFRESH：9/10/11 有效，其余业务字段为零值，没有普通交易 Plan。

`PayloadHash = SHA256("agent-wallet/mpc-payload/v1" || 0x00 || payload)`；`HeaderHash = SHA256("agent-wallet/mpc-envelope-header/v1" || 0x00 || CanonicalHeader)`。Device 用 pure Ed25519 签署 32 B HeaderHash。完整 Wire Map 为 `{1: "agent-wallet/mpc-envelope/v1", 2: 1, 3: canonicalHeaderBytes, 4: payloadBytes, 5: signatureBytes64}`。Typed Decode 验 PayloadHash，不代替设备验签。

限制：Header 8192 B，Payload 1 MiB，Wire 1 MiB + 8192 + 256 B；消息期限最多 60 秒；Round 0～65535。空 Payload 仍使用域分离 Hash。SessionID 为非零 32 B 小写 hex，随机生成与不复用由后续协调器/仓库保证。ProtocolID 语法有效不表示算法已注册。

`vectors.json` 的六组样本覆盖四种 SIGN 标记、KEYGEN、REFRESH、双端 Sender 与 Broadcast Bool。Seed 仅引用 RFC 8032 section 7.1 公开测试材料。`python3 -B reference_verify.py` 只读验证 Python 独立 CBOR/SHA256 和 OpenSSL Ed25519，不重生成答案。Go 同时核对字节、Hash、验签及字段篡改。

旧 Owner/Agent/Peer/Pairing v1 字节保持。样本不是 Session/操作许可。
