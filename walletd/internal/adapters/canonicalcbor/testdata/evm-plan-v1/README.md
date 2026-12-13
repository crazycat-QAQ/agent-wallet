# EVM TransactionPlan v1 编码与固定向量

2026-10-26。本目录记录 TransactionPlan v1 的字段和字节格式。对照[计划模型](../../../../domain/evm/plan.go)和[编码与哈希测试](../../evm_plan_test.go)可核验完整计划的公开承诺。计算 PlanHash 不会产生交易签名或授权。

## 编码与 Hash

- 固定 Domain：ASCII `walletd/evm-transaction-plan/v1`。
- `PlanHash = SHA-256(ASCII(Domain) || 0x00 || canonicalPlanCBOR)`，Hash 返回原始 32 字节。Domain 也存在 CBOR 字段 1 中；不得省略或换用身份消息 Codec 的无分隔符前像。它不是 EVM Signing Digest 或链上 TxHash。
- 采用既有 CBOR 的 length-first 规范排序、最短整数/长度、定长容器；所有编号键为 unsigned integer，每个键必填，没有 omitempty。未知/重复字段、乱序、非最短表示、Tag/bignum、浮点、尾部项与类型转换全部拒绝，不解码后悄悄规范化。
- Address 为 bstr20，Uint256 为大端 bstr32（含前导零，宽度始终固定），Nonce/Gas/版本为 unsigned CBOR integer。Chain ID 为规范十进制文本，禁止浮点数或 CBOR 大整数 Tag。
- Data 为 bstr，空值明确编码为空字节串 `0x40`，不能是 null。AccessList 在 v1 固定为空数组 `0x80`，不能为 null 或非空列表。只支持交易 Type=2，不开放合约创建、Legacy/Blob/7702 等其他交易类型。
- Plan 最大编码 **96 KiB**，Data 本身最大 **64 KiB**。这为合法最大 Data 加上有界 ID/路径留出余量，属于本地准入上限；原身份消息的 64 KiB 上限、规则与向量保持不变。HTTP 请求体另受接口限长约束。

## 根 Map（8 个字段）

| 键 | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | Domain | 上述固定文本 |
| 2 | PlanVersion | uint，固定 1 |
| 3 | ParserVersion | uint，固定 1 |
| 4 | Binding | 下表的 Map |
| 5 | OperationKind | 三种已定义 EVM 操作文本之一 |
| 6 | AccountingMode | transfer 或 outer_transaction_only，按操作固定 |
| 7 | Transaction | 下表的 Map |
| 8 | Details | 明确的操作记账分支，见下表 |

ParserVersion 标识计划承诺的语义解析规则。适配器分别核对[原生币转账](../../../chain/evm/native_transfer.go)、[ERC-20 转账](../../../chain/evm/erc20_transfer.go)与[受信合约调用](../../../chain/evm/trusted_contract_call.go)。遇到未知版本即拒绝解析。

## Binding Map（12 个字段）

| 键 | 内容 | 类型 |
| --- | --- | --- |
| 1 | Namespace | 文本，固定 eip155 |
| 2 | ChainID | 规范正 uint256 十进制文本 |
| 3 | ProfileID | 文本，固定 evm/eip1559/v1 |
| 4 | RulesVersion | uint，固定 1 |
| 5 | InstanceID | 有界项目标识文本 |
| 6 | WalletID | 有界项目标识文本 |
| 7 | AddressID | 有界项目标识文本 |
| 8 | KeyRef | 有界项目标识文本 |
| 9 | BackendID | 有界协议标识文本 |
| 10 | DerivationScheme | 文本，固定 bip32/secp256k1/v1 |
| 11 | DerivationPath | 规范绝对 BIP-32 路径，非根 |
| 12 | RootIdentityHash | 非零 bstr32，绑定服务器解析的完整公开根身份 |

当前 Local HD 的 RootIdentityHash 应来自既有 LocalHDRootIdentity.Hash（Curve/PublicKey/ChainCode），不是只 Hash 一个短指纹。这里的形状检查不能证明数据库记录存在/属于调用者，也不能证明 From 与 Root/Path 相符；后续地址与签名用例必须独立解析、比对当前记录和真实派生公钥。

## Transaction Map（10 个字段）

| 键 | 内容 | 类型/约束 |
| --- | --- | --- |
| 1 | Type | uint，固定 2 |
| 2 | From | bstr20 |
| 3 | To | bstr20，不存在空 To/合约创建分支 |
| 4 | Nonce | uint，0～2^64-2；缺失和明确 0 不等价 |
| 5 | Value | bstr32，外层原生币数量 |
| 6 | Data | 有界 bstr，可明确为空 |
| 7 | GasLimit | 正 uint64 |
| 8 | MaxFeePerGas | bstr32 |
| 9 | MaxPriorityFeePerGas | bstr32，不能超过 Fee |
| 10 | AccessList | 固定空数组 |

这些是最终选定的参数，不是 Intent 的费用 ceiling。验证 Gas×Fee 及 Value+最大 Gas 费的 uint256 上溢；Token 数量与原生 Gas 不混算。Nonce 上界依据 [EIP-2681](https://eips.ethereum.org/EIPS/eip-2681)，交易类型/字段依据 [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559)。不执行 Nonce 分配、RPC/余额/Intrinsic Gas/实时 Base Fee 校验。

## Details Map（4 个字段，全部必填）

| 键 | Native Transfer | ERC20 Transfer | Trusted Contract Call |
| --- | --- | --- | --- |
| 1 AssetKind | 文本 native | 文本 erc20 | 文本 not_applicable |
| 2 TokenContract | null | bstr20，等于 Transaction.To | null |
| 3 Recipient | bstr20，等于 Transaction.To | bstr20 | null |
| 4 Amount | bstr32，等于 Transaction.Value | bstr32 | null |

Native 的 Data 固定为空；ERC20 的 Value 固定为 0，Data 结构长度为 68 字节；受信调用保留完整任意 Data/Value，AccountingMode 固定 outer_transaction_only，内部 Token/Recipient/Amount 不以零占位。Native/ERC20 的 AccountingMode 固定 transfer。字段或分支不一致拒绝，不从缺省值猜测操作类型。

**结构检查不能替代 ABI 或业务语义验证。** ERC-20 的 68 字节长度检查无法证明 Selector 和参数与 Details 相符。完整 Data 和全部声明都进入 Hash，链适配器还需独立核对二者的一致性。策略检查和签名授权是独立步骤。

## 固定向量与独立验证

`vectors.json` 包含六组公开合成输入、完整 CBOR Hex 和 SHA-256：Native、ERC20、Trusted、空/短 Trusted Data，以及 uint256/Nonce 边界。没有真实密钥或钱包数据，不是独立的交易签名/链上执行向量。

`reference_verify.py` 使用 Python 标准库和仓库已有共享参考的 CBOR 基础编码，独立按本字段表构造并核对；不调用 Go、fxamacker 或生产 DTO。Go 另外用既有独立参考 Reader/Writer 核对完整字节。默认只读，Makefile vectors-check 运行：

```sh
python3 -B internal/adapters/canonicalcbor/testdata/evm-plan-v1/reference_verify.py
```

`--write` 只用于首次建立经过审查的答案，不为通过测试自动更新。字段含义或接受范围改变时先设计显式新版本，不能改写 v1 答案。
