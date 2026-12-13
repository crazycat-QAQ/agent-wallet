# EIP-1559 组装向量 v1

16 组只读独立答案最初用 Go 1.26.10 / Geth v1.17.7 核对。vectors.json 的 SHA-256 位于 manifest.json，检查不修改答案或联网；所有引用密钥都是公开测试密钥，不能用于资金。

每组引用既有[签名向量](../eip1559-signature-v1/README.md)及其[未签名输入](../eip1559-unsigned-v1/README.md)，通过 Python 标准库与已有独立点运算/RFC6979/恢复/Keccak/RLP 参考重新验证签名，再独立编码完整 Type-2 交易。没有调用 Go/Geth 生成答案，没有修改旧签名/Plan/unsigned 语料。

覆盖 Native/ERC20/受信调用、空/短/最大 Data、显式零、完整 uint256 Chain ID/Value、Nonce/Gas 边界，以及 R/S 前导零和 S=1/S=floor(n/2)。R/S 在内部签名中保持 32 字节大端，进入 RLP 时作为整数规范编码，不能把前导零当正文保留。

首组额外提供一份“同一公钥、同一摘要、不同公开测试 Nonce”的有效 Low-S 替代签名与编码。独立验证两份签名均正确：分别组装都可通过，但原签名快照配上替代签名的字节必须拒绝，确保 Verify 检查准确 R/S/yParity，而不只检查交易字段与 Sender。

依据：[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) 的十二字段 Type-2 编码及签名前像、[EIP-2718](https://eips.ethereum.org/EIPS/eip-2718) 的类型前缀。产品只允许 Type=2、空 AccessList、非 nil To；这是固定 v1 Scope，不使用 SDK 的广泛类型支持作为产品允许范围。

```sh
python3 -B reference_verify.py
```

[组装与反解测试](../../signature_assembler_test.go)只检查编码一致性，不验证网络执行、权限或最终签名条件。Expected TxHash 和对外 SignedPayload 另见[签名载荷向量](../eip1559-payload-v1/README.md)。
