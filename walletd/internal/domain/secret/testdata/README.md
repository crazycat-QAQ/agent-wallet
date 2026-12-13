# Secret AAD v1 固定向量

`secret_aad_v1.json` 保存独立 Python `struct` / `hashlib` 编码得到的固定十六进制字节及 SHA-256，Go 测试通过 embed 读取。它们仅含公开测试标识，没有真实密钥或密文。

该格式是内部 AEAD 关联数据/密钥包装上下文的确定性编码，不是第四章用于签名请求的 Canonical CBOR，也不是一个通用序列化或解析器。

## 字节规则

- 每条记录以表中的完整 ASCII 前缀开始，紧接一个 `0x00` 字节。
- 每个字符串编码为 `uint32 大端字节长度 || 原始 ASCII 字节`，不做大小写转换、裁剪或 Unicode 归一化。字符串先经过现有 Domain token 长度/字符校验。
- `DataKeyVersion` 编码为固定 8 字节无符号大端整数；`EnvelopeVersion` 为固定 4 字节无符号大端整数。取值约束仍由 Domain 校验。
- 下表顺序严格固定，所有字段都编码。非 MPC 的 `ActiveConfigID` 编码为长度 0，不能省略或写成 null。
- Hash 为完整前缀及字段编码的 SHA-256。Hash 不提供认证，后续 AEAD 必须认证完整 AAD 字节，不能仅相信数据库中的 AADHash。

| 前缀（不含尾部 0x00） | 后续字段顺序 |
| --- | --- |
| `walletd/secret-aad/instance/v1` | Environment、InstanceID、NodeRole、SecretType、LogicalKey、固定 Purpose、DataKeyVersion、EnvelopeVersion |
| `walletd/secret-aad/wallet/v1` | Environment、InstanceID、WalletID、KeyRef、NodeRole、SecretType、LogicalKey、ActiveConfigID、固定 Purpose、DataKeyVersion、EnvelopeVersion |
| `walletd/key-wrap/instance/v1` | Environment、InstanceID、NodeRole、DataKeyVersion、ProtectorID |
| `walletd/key-wrap/wallet/v1` | Environment、InstanceID、WalletID、NodeRole、DataKeyVersion、ProtectorID |

前缀显式区分实例/钱包及秘密/包装两个用途。Purpose 从受限 SecretType 映射，不接受额外的任意 label。密码、Salt、KDF 参数、ProtectorID 和数据库 CAS 版本不进入秘密 AAD，换包装不要求重加密秘密；ProtectorID 单独进入包装上下文。

## 向量输入

公共字段为 `Environment=test`、`InstanceID=instance-1`、`NodeRole=local`、`DataKeyVersion=1`；秘密 EnvelopeVersion 为 1，LogicalKey 为 `primary`。钱包为 `wallet-1`，KeyRef 为 `key-1`，包装 ProtectorID 为 `password`。

- `instance-secret`：SecretType=device-audit，Purpose=instance/device-audit/v1。
- `wallet-seed`：SecretType=seed，Purpose=wallet/seed/v1，ActiveConfigID 为空。
- `wallet-mpc`：SecretType=mpc-config，Purpose=wallet/mpc-config/v1，ActiveConfigID=config-1。
- `instance-wrap` / `wallet-wrap`：对应 Scope 的包装上下文。
- `wallet-max-version`：与 wallet-seed 相同，但 DataKeyVersion=2^63-1，验证 64 位边界。

向量是兼容性约束，不能为了让测试通过直接重生成。改变字段顺序、字段类型或既有含义需要新的编码版本和向量；未知密文格式版本当前直接拒绝。Builder 不解码不可信原始字节，零值编码对象不能产生可用 Bytes/Hash。
