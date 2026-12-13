# Critical State Record v1

独立域 agent-wallet/critical-state-record/v1。规范 Body 的键 1 为固定字段映射（沿用审计字段形状，域为 Critical、RelatedHash 固定全零），键 2 为稳定 DeviceID，键 3 为对应完整签名 Audit Hash。固定字段包含版本/环境/实例/Wallet/Actor/EventID/独立序号/前序 Hash/封闭 Fact/Device KeyID 与凭据版本/UTC 纳秒时间。关键种类为 POLICY_ACTIVATED、AUTHORIZED、EXPOSURE_LOCKED、SETTLED、DEVICE_REVOKED、REFRESH_COMMITTED。

Body Hash 为 SHA-256(domain + NUL + body)，Device Ed25519 签摘要；签名封套为 Body 字节和 64 字节签名，完整 Hash 使用 agent-wallet/signed-critical-record/v1 独立域，最大 4096 字节。不能作为 Audit Event 解码或跨域验签。DeviceID 稳定、版本可递增，公钥须从可信保留凭据解析。

默认只读 Python 参考采用 OpenSSL 与公开 RFC 测试种子，引用已锁定 Audit Hash，包含三份固定答案及 Device v2；不使用 Go 实现生成预期值。
