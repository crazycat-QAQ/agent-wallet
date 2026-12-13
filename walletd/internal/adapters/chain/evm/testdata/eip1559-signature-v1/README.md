# EIP-1559 公开签名向量 v1

这些是本仓库的公开测试密钥/签名，禁止用于资金。首次核对使用 Go 1.26.10、Geth v1.17.7；参考脚本只读，无网络、Go/Geth 或第三方 Python 库。vectors.json 的 SHA-256 保存在 manifest.json，不自动重写答案。

前 14 组引用[未签名向量](../eip1559-unsigned-v1/README.md)，独立计算 RLP/Keccak 摘要，再以公开标量 1～14 使用已有的 [Python secp256k1/RFC6979 参考实现](../../../../localhd/testdata/secp256k1/README.md)签名。From 不在 EVM 签名前像中；Go 测试将原 Plan.From 替换为对应公钥地址，并重新计算完整业务 PlanHash，不改写旧 Plan/unsigned 答案。

另两组使用明确记录的公开测试 Nonce，按 ECDSA 方程选择公开测试标量，构造 R/S 前导零且 S=1，以及 S=floor(n/2) 的有效边界。该 Nonce 仅用于测试数学，不代表生产 Nonce 生成方式。公开点/地址、Signing Digest、R/S/yParity/固定 65 字节签名逐项存储，包含 yParity 0 和 1、三类操作、空/短/最大 Data、最大 Chain ID/Nonce 等原有边界。

reference_verify.py 使用已有独立点运算/RFC6979/恢复参考及 Keccak/RLP 参考，重新验算全部 16 组签名和 Sender；Go 通过生产适配器比对同一固定答案，前 14 组同时核对 Geth 的确定性签名输出。两组自选测试 Nonce 只核对验证/恢复，不要求 RFC6979 产生相同签名。

规范依据：[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) 的 Type-2 R/S/yParity 与签名前像、[EIP-2](https://eips.ethereum.org/EIPS/eip-2) 的交易 Low-S 要求。使用固定 R[32] || S[32] || recoveryID[1]；不接受或猜测 Legacy 27/28、EIP-155 链编码 V，不对 High-S 做静默改写。

```sh
python3 -B reference_verify.py
```

[签名适配测试](../../signature_test.go)检查离线一致性。网络、分叉规则、Gas、策略、额度、付款确认及最终签名条件需分别核对。
