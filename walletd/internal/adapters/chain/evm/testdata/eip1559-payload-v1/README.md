# EIP-1559 SignedPayload 哈希向量 v1

2026-10-28，首次核对使用 Go 1.26.10 / Geth v1.17.7。16 组 TxHash 答案引用既有[组装向量](../eip1559-assembly-v1/README.md)，不重复或修改旧 Plan/签名/交易编码；首组额外包含同公钥/同摘要的另一份有效签名所对应的 TxHash。所有密钥都是公开测试数据，不能用于资金。

reference_verify.py 先独立验算组装语料的签名与 RLP，再使用既有纯 Python Keccak 参考计算完整已签名字节（包括 0x02 前缀与签名）的哈希。没有 Go/Geth、第三方 Python 库或网络。Manifest 固定本文件夹 vectors.json 的 SHA-256，检查只读，不重写答案。

各组同时确认此答案不等于 SHA-256、标准 SHA3-256 或去掉 Type 前缀的 Keccak；Go 另核对与 PlanHash/Signing Digest 的区别及准确 Raw Signed Bytes/Hex。两份同公钥/摘要的签名必须产生各自不同的交易哈希，不能把原哈希配到替代签名字节上。

规则依据：[EIP-2718](https://eips.ethereum.org/EIPS/eip-2718) 的类型包络、固定 Geth core/types.Transaction.Hash 对完整交易的哈希规则。客户端广播/返回交易哈希的语义见[以太坊 JSON-RPC](https://ethereum.org/developers/docs/apis/json-rpc/#eth_sendrawtransaction)；本项没有执行任何 RPC 或广播，Expected TxHash 不代表已接受、执行或 Finality。

```sh
python3 -B reference_verify.py
```

查看[签名载荷的生成与验证](../../signed_payload.go)和[原始交易字节与哈希测试](../../signed_payload_test.go)。
