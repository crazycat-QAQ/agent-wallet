# Authorization receipt v1

固定 Canonical CBOR 15 个必选顶层编号键；绑定 agent 授权种类、原 RESERVED 快照（完整链/地址/根/PlanHash、PolicyVersion/Hash、Final Plan ProofHash、Nonce/generation、精确 EVM 使用量、创建/到期时间）、原 Intent ProofHash、RulesHash、Agent/Wallet/Job 版本、钱包账本序号与实际签发 Device 身份/代数。Token 与 Trusted 为显式 null/封闭分支，受信调用内部 Token 未知。无 Raw Tx、秘密或任意 payload。

签名摘要为 SHA256(固定 authorization-receipt/v1 域 + NUL + 规范正文)；签名封套为 {1:正文 bstr,2:Ed25519 签名 bstr64}，完整 Hash 使用 signed-authorization-receipt/v1 域。最大 8192 字节，解码全字段重编码比较，错误输出清零。新授权种类须新明确验证器，当前只接受 agent。

四组答案覆盖 Native、ERC20、Trusted 与 Uint256/Nonce 上界，使用已有固定 Plan 答案、独立 Python CBOR/hash 和 OpenSSL RFC8032 公共测试种子。默认 `python3 -B reference_verify.py` 只读校验，`--write` 仅用于初始化新答案。它们是公开测试签名，不是生产授权。
