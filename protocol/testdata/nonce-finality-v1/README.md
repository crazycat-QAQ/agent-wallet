# Nonce group finality / observation v1

独立 nonce-group-finality/v1 与 chain-observation/v1 Canonical CBOR。Finality 固定 13 个顶层编号键：完整 Slot/Anchor/代数/版本、原 Query Ref/Plan、显式可空赢家、实际 TxHash/Receipt Block/Finality Anchor/Gas/Value/Token Proven、完整额度状态处理清单、原 Head 与接受时间。最大 128 KiB；清单上限 17，不接收任意未知状态或释放理由。该 Hash 由同事务 Device Journal 绑定。

Observation 是独立有界 4096-byte 结构，保存规范观察状态/明确原因、区块引用/提示与时间；Hash 不等于权限，普通观察没有额度释放能力。三组独立 Python CBOR/hash 答案覆盖受管赢家、外部执行及非 Finalized 观察，默认只读核对。完整 EVM Plan/身份/旧收据签名格式保持不变。
