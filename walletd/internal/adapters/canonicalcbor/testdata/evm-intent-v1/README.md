# EVM Transaction Intent v1 / transaction.prepare.v1

Agent 的 v1 Prepare 正文。复用三类既有不可变 Intent，不接受 Nonce、KeyRef、路径、根、公钥、Raw Transaction、Signing Digest 或授权标记。身份消息封套、原 Plan v1 字节与 Hash 格式保持。

```text
BodyHash = SHA-256(ASCII("agent-wallet/evm-transaction-intent/v1") || 0x00 || CanonicalCBOR(Intent))
```

使用已有 AgentRequest，BodyType 固定 `transaction.prepare.v1`，Header.BodyHash 为此值。封套仍签署 Environment、完整资源、Agent/KeyID/凭据代数、客户端 RequestID/IdempotencyKey、Session/Sequence/MessageID 与时间。正文同时明确 Instance/Wallet/Address 与完整链 Profile；资源必须与签名目标完全一致。客户端请求 ID 与服务端生成的交易 Job RequestID 是不同概念。

所有 int-key map 的键都必须出现，无 omitempty。未知键、缺键、重复键、非规范编码/整数/空值、未知操作/版本默认拒绝。没有自由字段或任意格式选择。

| 顶层键 | 值 |
| --- | --- |
| 1 | text `agent-wallet/evm-transaction-intent/v1` |
| 2 | unsigned integer 1 |
| 3 | text `EVM_NATIVE_TRANSFER` / `EVM_ERC20_TRANSFER` / `EVM_TRUSTED_CONTRACT_CALL` |
| 4 | scope map |
| 5 | fee ceilings map |
| 6 | 20 字节 To / Recipient / Contract |
| 7 | 32 字节大端 Amount / 外层 NativeValue |
| 8 | ERC-20 的 20 字节 Token Contract；其他操作为 null |
| 9 | 受信调用的 Calldata byte string；其他操作为 null |

Scope 键依次为：1 Namespace、2 规范十进制 Chain ID、3 Profile ID、4 RulesVersion、5 InstanceID、6 WalletID、7 AddressID。前 3 个与后 3 个是 text，RulesVersion 为 unsigned integer。固定 EVM Profile 为 `eip155` / `evm/eip1559/v1` / RulesVersion=1。

Fee ceilings 键：1 MaxGasLimit（positive uint64）、2 MaxFeePerGas（32 字节大端 uint256）、3 MaxPriorityFeePerGas（32 字节大端 uint256）。金额/费用不经浮点，允许已有模型明确接受的零；Nonce 不在 Intent 中。

原生币转账键 6 为 To，键 7 为转账金额；ERC-20 键 6 为收款人，键 7 为 Token 最小单位金额；受信调用键 6 为合约，键 7 为外层原生币值，键 9 的显式空 bytes 代表 receive/fallback，不能省略或替换成 null。Calldata 上限 65,536 字节；编码正文上限 71,680 字节。此处 Trusted 是操作类型，不能替代后续 Owner 白名单授权。

字段变化必须改变 BodyHash，并重新由 Agent 签署准备请求。最终 Nonce/Fee/完整 PlanHash 在服务端 Prepare 中确定，Agent 通过[确认请求](../../evm_confirmation.go)签署对最终 Plan 的确认。

`reference_verify.py` 为独立 Python 标准库 CBOR/SHA-256 参考，默认只读核对 `vectors.json`；四组答案覆盖三种操作、显式空 Data、超过 2^53 的 Gas 和大于 2^255 的 Token 金额。Go 测试读取同一份答案，并覆盖最大 Calldata、字段承诺、缺失/重复/未知键和 Fuzz。见[请求正文和费用版本测试](../../evm_intent_test.go)。

These v1 vectors cover persisted requests and retain their original fee-bound semantics. New requests use version 2 in field 2. Field 5 is mandatory and contains either CBOR null for automatic pricing or the complete three-field map for exact pricing. Both the selection and the values are committed by the intent hash.
