# 6A 真实主网验费样本

每个压缩 JSON 保存同一笔普通 Type 2 转账、完整入块、回执、当次读取的 latest 与 finalized 区块，以及付款人在入块前后一块的原生币余额。source 为公开 RPC。calls 按方法和规范化参数索引实录响应，离线测试遇到未记录的查询会失败。按号回读的区块头使用同一实录区块的数据。确认锚点和付款人均参与验证。

| 网络 | 入块高度 | 手续费（最小单位） | 原交易 |
|---|---:|---:|---|
| Ethereum | 26426588 | 4053129864000 | [0xc46f0be88e7a895797aa1666212c730143cfdea6694a6401e5c77be12b5c26d1](https://etherscan.io/tx/0xc46f0be88e7a895797aa1666212c730143cfdea6694a6401e5c77be12b5c26d1) |
| BSC | 133902683 | 1050961233000 | [0x120b5f5e482bbdfe27defa4c15a57f0200561184afa9bb7406be7c38406f21ca](https://bscscan.com/tx/0x120b5f5e482bbdfe27defa4c15a57f0200561184afa9bb7406be7c38406f21ca) |
| Base | 58148200 | 128240938716 | [0xa1d58bd5d3f7076ece849194df73860111c88acc9f601f325f78965bc0a439fe](https://basescan.org/tx/0xa1d58bd5d3f7076ece849194df73860111c88acc9f601f325f78965bc0a439fe) |
| Arbitrum One | 524703605 | 426861909309 | [0x4faab0c6015ef124cc7bb62e05d0f8cce504887a07456c1f5b920553d2bf387d](https://arbiscan.io/tx/0x4faab0c6015ef124cc7bb62e05d0f8cce504887a07456c1f5b920553d2bf387d) |

独立期望值取付款人前一块的余额减去本块余额和转账本金。选择样本时确认该账户在整块只有这一笔外层转账，并将余额差与费用分项独立相加的结果对照。Base 的 operator 字段保存按实际 gasUsed 和规范入块哈希调用 GasPriceOracle 的返回值。Arbitrum 的父链发布费已计入总 Gas。两条 L2 的完整入块保留了系统交易。

复现可按表中哈希从各链 RPC 调用 eth_getTransactionByHash 和 eth_getTransactionReceipt，再按入块号和前一块调用 eth_getBalance；历史状态查询需要支持对应高度的 RPC。四条链使用公开历史交易，W1 的授权与签名使用独立的本地测试钱包。
