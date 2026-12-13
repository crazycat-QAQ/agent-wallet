# Exposure / Finalized settlement v1

Exposure 使用独立固定 Canonical CBOR：11 个必选编号键，绑定原 RESERVED 快照、完整签名 Authorization Hash、签名尝试、Wallet Mode、显式 null 或封闭 MPC Checkpoint、额度序号/Job Version、实际签发 Device 和 LockedAt。Local HD 必须为 null，不伪造 MPC Session；当前应用只接 Local HD，MPC 适配在对应章节实施。最大 8192 字节，所有字段重编码比较，解码失败清零。

Exposure 摘要 SHA256(exposure-receipt/v1 域 + NUL + 正文)，Ed25519 封套 {1:正文 bstr,2:签名 bstr64}，完整 Hash 使用 signed-exposure-receipt/v1 域。该签名记录风险占用，不是交易签名。

Settlement 为独立 finalized-settlement/v1 域，固定 11 个顶层键，完整 Request/Plan/Exposure 引用与显式 EVM 分支（TxHash、Receipt Block、Finality Anchor、Success、Actual Gas、Outer Value、Token Proven）、序号和首次可信 Finality 接受时间。其 Hash 被同事务签名 Audit 与 Device Journal 绑定，不接受外部“已 Finalized”标记。

四组答案覆盖 Native/ERC20/Trusted、Revert 与整数边界，引用已有独立 Authorization 答案；Python 独立 CBOR 读写/Hash 与 OpenSSL RFC8032 公共测试种子生成。默认只读核对；不修改原身份、Policy、Plan、Confirm 或 Audit 协议。
