# BroadcastReport v1

固定 Canonical CBOR 13 个必选编号键：独立域/版本、Environment/Instance/Wallet/Request、ReportID、原 PlanHash、Nonce generation、签名尝试、SUBMITTED/FAILED/TIMED_OUT、显式 null 或 TxHash32、封闭失败码。正文摘要 SHA256(broadcast-report/v1 域 + NUL + 正文)，由既有 Agent Request 封套签名并消费原 Replay/幂等。最大 4096 字节，不接收原始交易或自由错误文字。

所有内容都是客户端观察，TxHash 也是未验证提示，不证明交易已执行、未执行或已 Finalized。报告不能释放额度/Nonce、推进 Job 或触发签名。三组独立 Python CBOR/Hash 答案覆盖成功/失败/超时、null 与代数上界；默认脚本只读。
