# Immutable public HD reference fixtures

这里仅保存公开标准测试材料与测试辅助代码，绝不放真实钱包材料。生产代码不得导入本包；现有架构测试检查 internal 各层对 tests 的依赖。

## 来源与范围

- BIP-39 采用规范指定的参考实现 [Trezor python-mnemonic v0.21](https://github.com/trezor/python-mnemonic/tree/d4b106cdec196202d44628026fcb8fedc8ea50c1)，固定提交 `d4b106cdec196202d44628026fcb8fedc8ea50c1`。原样保存 vectors.json、英文词表与 MIT LICENSE，包含 10 种语言各 24 组，共 240 组。所有 Seed 使用上游规定的 Passphrase `TREZOR`。
- BIP-32 采用 [规范原文](https://github.com/bitcoin/bips/blob/c0644a054fd1568ecbfc9c2b656ad5200b16ff74/bip-0032.mediawiki)，固定提交 `c0644a054fd1568ecbfc9c2b656ad5200b16ff74`，许可证 BSD-2-Clause。原文逐字节保存，提取向量 1～4 的 17 个路径节点与向量 5 的全部 16 个非法编码；仅把路径的 `<sub>H</sub>` 转为项目接受的 ASCII `'`，不改动任何预期密钥。
- 上游文件和提取结果都列入 [manifest](testdata/v1/manifest.json)，记录原始来源、提交、许可证、字节数与 SHA-256；Go/Python 另外固定 manifest 本身的 SHA-256。测试不下载、修改或重新生成答案。需要更改语料时，必须明确审查来源和兼容性，不能为迎合实现而重写 v1 答案。
- 完整导入不等于产品能力扩张：生产 Codec 仍固定英文、12/24 词，新建固定 24 词。英文的 8 组 18 词只验证上游库；其他语言只用于独立 Seed 参考检查与 Seed→根密钥对照。

## 校验入口

从仓库根目录或 walletd 目录运行：

```sh
make hd-vectors-check
```

`make vectors-check` 依赖同一入口，现有 CI 因而也会执行。Go 测试读取 embed 中同一份数据，Python 只读校验同一组磁盘文件，不提供 update 模式。

- Go：24 组英文 Entropy→Mnemonic→Seed、恢复原始熵与前导零、精确词表；240 个参考 Seed→根 xprv；17 个 BIP-32 路径的 xprv/xpub、公钥非硬化派生与编码往返。
- Python 标准库：240 组 NFKD/PBKDF2 Seed 与根 HMAC 答案、24 组英文熵/Checksum/词索引；独立解析规范以核对 JSON 提取完整性；17 个私钥 HMAC/标量派生、父指纹、索引和 Base58Check 元数据；严格拒绝 16 个非法编码。私钥派生用官方父公钥作为非硬化 HMAC 输入，未自行实现 secp256k1 公钥乘法；公钥派生由 Go 的完整官方 xpub 答案检查覆盖。

## 上游扩展密钥解析器的已知限制

`hdkeychain.NewKeyFromString` v2.0.1 会拒绝其中 8 个非法编码，却接受以下 8 个 **仍然不合法** 的标准反例：

| 反例 ID | 缺失检查 |
| --- | --- |
| bip32-5-01、02 | 版本字节与公钥/私钥类型不一致 |
| bip32-5-07、08 | 根深度为 0，父指纹却非零 |
| bip32-5-09、10 | 根深度为 0，子索引却非零 |
| bip32-5-11、12 | 未知扩展密钥版本 |

Go 的 `TestOfficialBIP32InvalidExtendedKeyCharacterization` 刻画真实行为，防止把额外接受的非法编码静默带入；它不是“上游已严格拒绝全部 16 组”的声明。Python 的严格参考检查拒绝全部 16 组。

产品没有裸 Seed/xprv/xpub 导入入口，生产使用已验证助记词生成 Seed，再由标准 Derive 创建密钥，所以这不阻断当前官方派生向量验收。未来任何编码导入都必须在受控 Adapter 中额外验证版本/类型、根深度元数据及曲线/标量范围；不能把上游解析成功当作完整合法性或授权证明。不得通过修改官方反例来掩盖此限制。

许可证原文与来源声明见 [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md)。
