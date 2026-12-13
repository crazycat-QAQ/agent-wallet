# EIP-1559 unsigned v1：独立字节与签名摘要

2026-10-27。本目录保存公开合成输入和 14 组只读答案，未签名材料不是广播用 SignedPayload。规范来源：[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559#specification)、[EIP-2718](https://eips.ethereum.org/EIPS/eip-2718#transactions)，SDK 行为另核对固定 Geth v1.17.7 的 core/types/tx_dynamic_fee.go 与 transaction_signing.go。

六组输入通过 planVector 引用已有 Plan v1 corpus，不复制其输入/CBOR/Hash。八组补充显式零、大 Chain ID/Nonce、费用乘积边界、Data 的 RLP 55/56 字节边界、单字节 01/80 和最大 64 KiB 数据。数据量大的输入用确定的重复模式表达。

signingDigestHex 按 EIP-1559 的 Type=2 加九个无签名字段的 RLP 计算 legacy Keccak-256；unsignedHex 则为 SDK 约定的 Type=2/十二字段序列化，尾部 V/R/S 均为零。两者不等价，不能对 unsignedHex 直接 Hash 当作签名摘要，也不将其称为 Expected TxHash。From/Wallet/KeyRef/Path/操作类型等业务信息不在 EVM 摘要中，仍须绑定完整 PlanHash。

reference_verify.py 仅用 Python 标准库实现测试用 RLP 字节布局，并只读复用既有公开地址参考的 Keccak；不调用 Geth/Go/生产实现，不写回答案，不复制另一套 Keccak。生产全部使用 Geth core/types 的显式 London Signer 与 SDK 编解码。CI 的 make vectors-check 只读核对数据；这些不是私钥签名、链上执行或授权答案。

查看[未签名交易编码](../../unsigned_transaction.go)和[签名前像与摘要测试](../../unsigned_transaction_test.go)。
