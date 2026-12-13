# Local HD Recovery Package v1

本目录记录 [Local HD 恢复包的内部编码](../../recovery_encoding.go)，不是通用 Agent 协议或完整实例备份。未知版本/Profile、超长字段、截断或尾随字节均拒绝，不猜测旧格式。

## 固定密码学 Profile

`xchacha20poly1305-hkdf-sha256/raw32/v1`：Owner 独立控制 32 字节高熵 Recovery Key；GenerateKey 使用系统 CSPRNG。v1 不接受普通恢复密码，不将文本补齐/Hash 为密钥，不复用 Owner 身份签名密钥、在线 IDK 或 WDK。需要密码保护时须另设计版本化的内存困难 KDF Profile，不能修改 v1 含义。

每包随机生成 Package ID 16 字节、Salt 32 字节、Wrap Nonce 24 字节、Payload Nonce 24 字节及 Backup DEK 32 字节。正文使用独立 DEK 和 XChaCha20-Poly1305；包装密钥由 Recovery Key 经 HKDF-SHA256 Extract+Expand 派生，Info 固定 `walletd/local-hd/recovery-wrap-key/v1`。密码学原语使用已锁定的 x/crypto 实现，不在生产重写算法。

参考：[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)、[XChaCha 构造说明草案](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03)。后者是已归档草案，不称为已发布 RFC。

## 精确编码

整包最多 16 KiB。所有整数大端；Text 是 U16 字节长度加 ASCII 字节，单字段最多 256 字节，ID/Environment 再按 Domain 的 128/64 字节上限检查。

```text
Header:
  ASCII("walletd/local-hd/recovery\0")
  U32(version=1)
  Text(profile), Text(packageId), Text(createdAt)
  Text(sourceInstanceId), Text(walletId), Text(keyRef), Text(environment)
  Text(backendId), Text(curve), Text(wordlist), Text(normalizationProfile)
  U32(mnemonicEncodingVersion=1)
  rootCompressedPublicKey[33], chainCode[32], hasPassphrase[1] (0/1)
  salt[32], wrapNonce[24], payloadNonce[24]
wrappedDEK[48]
U32(payloadCiphertextLength) (16..8192)
payloadCiphertext[exact length]
```

创建端的 Package ID 是 16 个随机字节的小写 Hex；解码按不超过 128 字节的合法 opaque Token 检查。创建时间是规范 UTC RFC3339Nano，解码要求时间原文规范。Inspect 只做结构解析，其结果不是认证或备份健康证明。元数据公开但受 AEAD 认证；恢复接口必须另传独立预期归属，不能把 Inspect 的结果直接当作可信钱包注册信息。

```text
payloadAAD = ASCII("walletd/local-hd/recovery-payload/v1\0") || Header
wrapAAD    = ASCII("walletd/local-hd/recovery-dek/v1\0") || Header
             || SHA256(payloadCiphertext)
```

包装密文绑定正文 Hash，阻止在同一恢复密钥下调换 DEK/正文；两个 AEAD 的域不同。Nonce 与 Salt 都是公开信息，只有密钥和正文秘密需要保密。

正文仅在受控内存里编码：`ASCII("walletd/local-hd/recovery-material/v1\0") || seed[64] || U16(entropyLength) || entropy[16/32] || U32(passphraseLength) || NFKD-passphrase[0..4096]`。空 Passphrase 用长度 0，与 Header flag 精确一致；不存助记词字符串。应用 Verify 必须从熵重新生成词语、重新派生 Seed、核对规范化 Passphrase 及完整根公钥/Chain Code；AEAD 解密成功本身不满足 Verify。

## 固定公开答案

`vectors.json` 是本项目独立参考答案，不是上游官方 Recovery 格式。包含公开 BIP-39 12 词零熵与空/TREZOR Passphrase 两例，固定日期 2026-10-23；包长分别为 571/577 字节。所有测试密钥与伪随机序列只用于公开 Fixture，生产没有对应入口。

SHA-256：`71e8ec8795c75422622b3904e4a8d11087ac773561d3cd05ad308a5a57621839`，同时固定在 Go/Python。只读 `reference_verify.py` 用 Python 标准库及已有独立公开曲线参考，重新计算 BIP-39、根身份、HKDF、HChaCha/ChaCha20、Poly1305 和整个包；不调用 Go/x/crypto，不写答案。其变时运算仅允许这些公开测试数据，不用于生产秘密。已加入 `make vectors-check`。
