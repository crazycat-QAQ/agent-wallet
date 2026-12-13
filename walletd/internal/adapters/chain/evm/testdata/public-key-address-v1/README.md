# secp256k1 Public Key → EVM Address v1

2026-10-27。公开固定向量，仅用于测试，不含真实钱包材料。具体转换使用固定 Geth v1.17.7，测试独立验证地址规则，不将本目录数学实现编入 walletd。

## 输入与输出规则

- 公钥仅接受 SEC1 压缩 33 字节（前缀 02/03）或未压缩 65 字节（前缀 04），两者表示同一点时必须得到同一地址。
- 拒绝 x-only 32 字节、裸 XY 64 字节、hybrid 06/07、DER/PEM、十六进制文本、私钥以及其他长度；不补齐、不截断、不猜测编码。
- 检查真实 secp256k1 曲线点，并按相同格式重编码比较，拒绝非规范表示、越界坐标、无平方根点、无穷远与不在该曲线上的未压缩点。
- 使用规范未压缩点的 X[32] || Y[32]，不包含 04 前缀；按 legacy Keccak-256 计算并取最后 20 字节。生产仅调用固定 Geth 的公钥解析/序列化与 PubkeyToAddress，不自己实现曲线或 Keccak。
- 输出为项目自有 Address，其文本接口提供固定 0x + 40 位小写 Hex。没有 RPC、派生路径、Chain ID、Wallet、租约或授权参数；同一公开点在兼容 EVM 规则下的地址计算不因网络名改变，后续记录必须另行绑定完整链身份。

数学上合法的点不证明来自某个可信 Backend/Wallet。压缩字节本身不携带算法来源，调用方仍须根据可信能力事实检查曲线/编码；本 Codec 只按 secp256k1 解释输入，不宣称能识别所有其他算法来源。

## 八组答案与来源

| 组 | 来源/意义 |
| --- | --- |
| geth-v1.17.7 | [固定 Geth crypto 测试](https://github.com/ethereum/go-ethereum/blob/v1.17.7/crypto/crypto_test.go) 中公开 scalar/address 答案；公钥由独立参考计算 |
| ethereum-tests-cow / horse | [Ethereum BasicTests/keyaddrtest.json](https://github.com/ethereum/tests/blob/develop/BasicTests/keyaddrtest.json) 的两组公开 scalar/address；2026-10-27 读取，数值在参考脚本和本地答案中固定，不运行时抓取分支 |
| generator / negated-generator | 公开的 G 与 -G，检查 Y 奇偶和正负点不能被丢弃；属于合成数学输入 |
| 三组 BIP-32 Seed/Path | 复用已冻结 BIP-32 vector 2 的 64 字节 Seed：m/0、m/0/2147483647'/1，以及示例 m/44'/60'/0'/0/0；示例路径不是生产默认策略 |

只引用公开测试数据，不复制上游实现。BIP-32 输入唯一来源是既有 [HD corpus](../../../../../../tests/hdvectors/README.md)，其快照/校验和不变。JSON 记录独立计算的压缩/未压缩点、地址及三组 HD 的公开根/ChainCode；Go 集成测试用真实 LocalHD RootDeriver/BIP32Deriver 重建并比较，再将 DerivedPublicKey 交给本 Codec。这些用例使用测试 Guard，真实租约、数据库和签名授权另行验证。

`reference_verify.py` 是 Python 标准库的只读参考：复用既有独立 secp/BIP-32 测试数学，另以标准 Keccak-f[1600] 参考运算计算地址；使用空输入/abc 的 Keccak 答案、三组上游地址及 SHA3 差异交叉检查。参照 [Keccak Team 规格说明](https://keccak.team/keccak_specs_summary.html)。该代码慢、可变时、仅供公开 Fixture 验证，不供任何真实密钥或生产服务使用。

```sh
python3 -B internal/adapters/chain/evm/testdata/public-key-address-v1/reference_verify.py
```

默认只读并检查完整固定答案；`--write` 只用于初次建立经过审查的 Fixture，不为通过测试自动重写。Go Fuzz 还用独立的有限域点检查，对任意输入比较接受/拒绝及地址结果；未使用 Geth 自己产生的结果作为唯一答案。见[地址转换和公开向量测试](../../public_key_address_test.go)。
