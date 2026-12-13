# Signed Audit v1

Audit Body 固定域 agent-wallet/audit-event/v1，整数键 1～17 全部必填：域/版本、环境/实例/Wallet/Actor、EventID/Sequence、Previous/Related Hash、封闭 Kind/Subject/StateVersion/StateHash、Audit KeyID/Version、UTC 纳秒时间。Hash 为 SHA-256(domain + NUL + canonical body)，Ed25519 对此摘要签名。完整签名封套为键 1 的规范 Body 字节和键 2 的 64 字节签名；完整 Hash 使用 agent-wallet/signed-audit-event/v1 独立域。上一条链接完整签名 Hash，最大 4096 字节。初始 KeyVersion=1，未知版本/字段/非规范输入拒绝。

默认只读 reference_verify.py 用现有独立 CBOR 和 OpenSSL/RFC 公开测试种子检查三份固定答案；不会读取真实密钥或改写向量。
