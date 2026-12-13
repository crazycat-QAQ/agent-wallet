# Local HD secp256k1 固定参考答案

`vectors.json` 是本项目测试用公开材料，由独立 Python 大整数/曲线运算一次生成；不是 RFC 官方 secp256k1 向量，也不是真实交易。Go 测试和只读 `reference_verify.py` 固定 SHA-256：`ab8b2c7a8870fdd6b80c3196f9e1ca5f33e883e974d793325e09afc8d845cd7a`。验证不会重新写入答案。

- Seed/Path 取自或派生自已有不可修改的 [BIP-32 官方语料](../../../../../tests/hdvectors/README.md)第 1、4 组。这里新增签名答案，不改原语料或 Manifest。
- 八组覆盖硬化/混合路径、EVM 常用路径、零摘要、`n-1/n/n+1`、全 `ff` 摘要和 BIP-32 第 4 组路径；包含恢复位 0 和 1。
- Python 使用 HMAC-SHA256、[RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html#section-3.2) 的 bits2octets、独立 BIP-32/曲线加乘和 Low-S/恢复位变换，重新计算签名、公钥、验签和恢复。它不导入 Go/Geth 或第三方 Python 包；慢速、变时运算只适用于这些公开测试数据，禁止用于钱包私钥。
- CGO 与无 CGO 的生产算法均读取同一份答案，并用原始 Digest 验签。签名之前取标准消息代表值 `digest mod n`，统一固定 Geth 两个后端在极大摘要上的确定性 nonce 输入；不重做消息 Hash，也不改变 ApprovedSigningInput。

运行：`python3 -B reference_verify.py`；已纳入 `make vectors-check`。
