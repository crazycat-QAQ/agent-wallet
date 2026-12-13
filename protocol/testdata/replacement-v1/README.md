# Replacement / nonce repair v1

新增独立固定域：replacement-prepare/v1、nonce-repair-grant/v1、replacement-record/v1、replacement-certificate/v1 与 signed-replacement-certificate/v1。正文均 Canonical CBOR 数字必选键，显式 null、固定整数/Hash/时间，错误输出清零；原 EVM Intent/Plan/Confirm、身份封套及旧 Authorization/Exposure 格式不改。

Grant 绑定已知 Source/PlanHash/generation、Fill/Cancel、每笔 Fee/Gas/总费用/次数/期限、可选 Agent 精确绑定。Prepare 绑定 Source/原 Hash/代数/操作、完整新 Intent 和 Grant；最终 Confirm 复用完整 Plan 正文，Owner 采用单独 Owner Action。Record 仅内部持久化，原始签名证明及初始 Plan/操作不可改，独立版本/状态 CAS。

Certificate 正文绑定授权来源、原确认 Hash、完整额度预占/单位/Nonce、Source/Grant/Policy、版本和尝试。正文 Hash 为 Device Journal Fact 的 StateHash，完整收据 {1:正文 bstr,2:完整 Device 签名关键记录 bstr} 以独立 signed 域 Hash；不是任意 Hash 签名能力。旧 v1 收据拒绝新 Source，不能投影丢失 Owner/Grant。

八组 Python 独立 CBOR/Hash/OpenSSL 公共 RFC8032 签名答案覆盖 Owner/Agent Grant、普通/补位 Prepare、普通 Agent 与 Owner 独立授权/Exposure 收据。默认只读验证。
