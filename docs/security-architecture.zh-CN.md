# 安全架构

[English](security-architecture.md) · [付款流程](architecture.zh-CN.md) · [异常处置与漏洞报告](security.zh-CN.md) · [备份与恢复](recovery.zh-CN.md)

Agent 无需持有钱包种子或签名分片就能申请付款。**只要同时具备准备和确认权限，Agent 就能在策略范围内自主付款，无需 Owner 逐笔批准。** 评估 Agent 失陷的影响时，应假设对方能使用全部已授予的权限，包括花完剩余额度。

本文讨论 v1 全新安装的测试环境和普通 EVM 付款。安全边界成立的前提是 Owner 能控制授权策略，负责执行策略的节点运行可信软件，节点能取得可靠的链上证据。请使用新生成的密钥和测试资产。

## 谁能授权付款

Owner 签署管理命令，批准 Agent 绑定和支出策略，并授权解锁钱包。Agent 用自己的 Ed25519 身份密钥签署请求。这份签名证明请求来自哪个身份。要让 EVM 交易生效，还需要钱包签名。

| 关键问题 | Local HD | 2-of-2 MPC |
| --- | --- | --- |
| 谁持有签名材料？ | A 保存加密种子，并在本地派生签名私钥。 | A、B 共同建钥，各自保存一份加密的 CMP 分片。正常签名需要双方参与，任一节点都无需拼出完整私钥。 |
| 谁执行支出限制？ | A 检查策略并维护额度账本。 | A 核对已签策略和交易计划。B 独立核验请求，维护权威额度账本。 |
| 需要隔离哪些权限？ | 限制 Agent 和其他程序访问 A 的进程和数据。 | A、B 应使用不同的主机和管理账户。同一宿主机的管理员有可能同时控制两端。 |

分开使用 Agent 和 Owner 接口。限制 Unix 套接字访问，避免 Agent 接触节点数据、管理套接字和 Docker 控制权限。远程 Agent 需要客户端证书，A、B 通过双向 TLS 建立节点间连接。配对前请通过独立渠道核对节点指纹。签名节点还会依据已登记的身份和适用的钱包绑定校验签名消息。

## W1 如何授权一笔付款

沿用[架构文档中的 Base 示例](architecture.zh-CN.md)。W1 转出 0.05 ETH，Nonce 为 9。`R9` 是 CLI 使用的业务键，A 另行分配 `request_id`。断线重试时始终以这笔原请求为准。

1. **准备与确认。** Agent 签署付款意图。A 保存计划，记录链、收款人、金额、Nonce 和费用上限。CLI 核对 `plan_hash` 后签署确认请求。节点受理确认后可以异步签名，仅收到 HTTP 202 还不能确定交易已经签好。
2. **核对权限。** 即使请求命中了已保存的结果，处理器也要先核对调用者、目标和操作权限。签名覆盖正文摘要与防重放字段。[防重放逻辑](../walletd/internal/application/auth/replay.go)会核对凭证，拒绝用同一幂等键提交冲突内容。Owner 命令还要衔接该实例的上一条命令。详见[签名消息与请求格式](walletd-signed-messages.zh-CN.md)。
3. **预占额度并签名。** Local HD 由 A [在签名前记入可能发生的支出](../walletd/internal/application/signing/local_hd.go)。MPC 由 B [独立验证 Agent 的准备和确认签名](../walletd/internal/application/pairing/signing_check.go)，核对当前绑定、配置、策略和剩余额度，再[预占额度](../walletd/internal/application/pairing/signing_reserve.go)。B 在发出最后一份签名材料前，[提交可能发生的支出和回执](../walletd/internal/application/pairing/signing_gate.go)。A 验证结果，加密保存可供补取的材料。
4. **广播与结算。** [Agent CLI](../cli/agent/src/commands/broadcast.ts) 核对发送人、交易字段和哈希后广播。任何拿到已签交易原文的人都能广播，事后锁定钱包或撤销 Agent 都无法收回这些字节。Local HD 由 A、MPC 由 B 核实链上证据并结算。`SUBMITTED` 只说明 CLI 观察到交易已提交。核对 `nonce_finalized`、`winner_hash` 和 `receipt_success`，才能确认最终是哪笔交易占用了 Nonce 9，以及执行是否成功。

**如果回包丢失，先查询原请求。** 在 MPC 模式下，如果 B 保存了可交付的结果，A 可以按原请求和原会话[向 B 补取](../walletd/internal/application/pairing/sign_result_recovery.go)。否则，结果可能仍然未知。只要签名有可能已经产生，就不能仅凭超时释放额度。CLI 可用原身份配置和请求日志续办 `R9`，已开始确认的请求可能继续广播。换一个业务键可能造成第二笔付款。仅丢失回包无需 Owner 重新签名，解锁到期后继续付款或变更策略时，需要 Owner 再次介入。

## 节点如何保护密钥

- **存储。** 每个节点有独立的实例数据密钥（IDK）。签名节点还为各自托管的每个钱包保存独立的钱包数据密钥（WDK）。[口令保护器](../walletd/internal/adapters/password/protector.go)使用 Argon2id 从口令派生包装密钥。节点通过 [HKDF-SHA-256](../walletd/internal/adapters/keyderivation/hkdf.go) 从数据密钥派生不同用途的密钥。[XChaCha20-Poly1305](../walletd/internal/adapters/envelopecipher/xchacha.go) 对秘密材料加密并认证，同时校验[关联数据](../walletd/internal/domain/secret/secret_aad.go)，包括实例、角色、用途、密钥版本以及适用的钱包标识。数据库副本可能暴露元数据，也可能被用于离线猜测口令。请使用高强度且互相独立的口令。
- **解锁。** 解锁有效期内，[运行时缓存](../walletd/internal/application/keyruntime/key_cache.go)持有解密后的数据密钥。钱包解锁有期限，A、B 实例则可以保持解封状态直到主动封存或停机。[换密](../walletd/internal/application/keyruntime/password_change.go)会用新口令重新包装数据密钥，无法让已被复制的种子、分片或旧备份失效。
- **轮换。** [轮换身份凭证](../walletd/internal/application/keyruntime/credential_rotation.go)会改变节点认可的凭证。[刷新 MPC 分片](../walletd/internal/adapters/mpc/tauruscmp/refresh_test.go)会更新分片，钱包地址保持不变。刷新后应验证新一代备份，旧恢复包仍需妥善保护。
- **恢复。** Owner 应将恢复密钥与加密恢复包分开保管。一次导出可能包含两端的恢复密钥。请把这份存档视为同时影响两端的敏感材料，另行保管存档口令。取得同一代两份相匹配的已解密分片后，就可能绕开在线策略进行签名。[Owner 迁移包](recovery.zh-CN.md)不含恢复密钥。

## 运行时内存

[Local HD 派生](../walletd/internal/application/keyruntime/wallet_derivation.go)时，A 按需解密种子，取得根密钥后清理种子缓冲区。[MPC 签名](../walletd/internal/adapters/mpc/tauruscmp/sign.go)时，每个节点在自己的进程内处理已解密的 [CMP 配置](../walletd/internal/adapters/mpc/tauruscmp/config.go)，其中包含本方分片。[Owner 客户端](../cli/owner/src/state/vault.ts)在管理和恢复操作中也会处理明文密钥材料。

锁定或到期后，节点撤销对缓存密钥的访问。[SecretBytes](../walletd/internal/domain/secret/secret_bytes.go) 在使用者退出后清理自己持有的缓冲区。运行时、密码库和操作系统中仍可能存在其他副本。**能够读取进程内存的程序可能取得可用的密钥材料。** 请限制调试权限和内存转储，缩短解锁时间，隔离签名主机。

[Agent 后台签名进程](../cli/agent/src/identity/session-process.ts)的生命周期独立于钱包解锁。关闭终端后它仍会运行。能访问签名套接字的程序即使读不到密钥，也可能以该身份申请签名。用完后对各配置执行 `wallet-cli --profile NAME agent lock`，并用 `wallet-cli --profile NAME agent status` 核对状态。

## 组件失陷或故障会影响什么

| 情况 | 影响与应对 |
| --- | --- |
| Agent 或后台签名进程失陷 | 按所有已授权操作均可能被使用来评估风险。从可信 Owner 设备暂停绑定，分别核对交易和链上代币授权。信任合约地址会开放它的全部方法，升级后行为还可能改变。外层交易额度无法约束合约内部的代币转移。 |
| Owner 设备失陷 | 管理权限和恢复材料可能同时暴露。隔离设备，暂停自动付款，从可信设备检查绑定、策略变更、未决命令和备份访问情况。 |
| 已解锁的 Local HD 节点 A 失陷 | 种子或签名私钥泄露后，对方可能绕过钱包策略付款。即使重新锁定，也要按钱包已失陷处理。 |
| 仅 MPC 节点 A 失陷 | A 可能泄露请求或已签交易，也能中断服务。单份分片不足以独立签署一笔新交易，独立运行的 B 仍会检查 Agent 授权和额度。 |
| 仅 MPC 节点 B 失陷 | B 能拒绝服务或篡改额度判断。产生新签名仍需 A 参与。A 能核对本地计划与已签策略，但无法独立证实 B 的累计支出历史。账本存疑时应暂停签名。 |
| 备份节点 S 失陷或不可用 | S 保存加密恢复包并签发回执，可能丢失或拒绝提供备份。请独立保存副本并验证可回读性。S 不持有明文签名分片，也无法重建额度账本。 |
| RPC 或账本不可信 | 错误的链上信息可能误导 Nonce 选择和额度结算。通过独立可信的来源复核有争议的回执。旧数据库即使通过完整性检查，也可能缺少未结清的支出。权威账本丢失或疑似回滚时应暂停签名，仅恢复密钥无法证明账本是最新的。 |

MPC 节点 A 丢失时，[换机流程](recovery.zh-CN.md)依赖完好的 B。Owner 冻结 W1，更换 A，处理未结算的 Nonce 并批准新绑定，之后才能恢复普通签名。

## 可扩展的安全能力

v1 [仅注册了口令保护器](../walletd/internal/bootstrap/composition/key_protector.go)。以下方案需要额外开发，当前没有可直接启用的配置项。

- **密钥管理服务（KMS）。** 可以用服务端权限控制谁能解开数据密钥。现有 [KeyProtector 接口](../walletd/internal/ports/crypto/key_protector.go)会把解密后的密钥返回给进程。只要服务[返回明文数据密钥](https://docs.aws.amazon.com/kms/latest/developerguide/data-keys.html)，普通进程的内存风险就仍然存在。
- **硬件安全模块（HSM）。** 若要让私密材料始终留在硬件内，硬件必须支持相应的派生或签名操作。通用签名接口无法直接替代多轮 CMP 协议，签名端也仍需确认具体交易是否已获授权。
- **可信执行环境（TEE）。** 可以在[隔离环境](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html)内执行解密、派生和签名，并在验证其中运行的代码后才释放密钥。现有 MPC 已实现[门限签名方案（TSS）](https://csrc.nist.gov/projects/threshold-cryptography)。TSS 将签名权分散到多个节点，TEE 则可以隔离单个节点内的计算。

## 可核查的测试

仓库包含[重试时再次检查权限](../walletd/internal/application/auth/authorization_replay_test.go)、[密钥使用期间撤销访问](../walletd/internal/application/keyruntime/key_handle_drain_test.go)、[签名中断与事务提交结果不明](../walletd/internal/bootstrap/composition/mpc_sign_session_test.go)和[恢复旧快照](../walletd/internal/bootstrap/composition/authority_drill_test.go)的测试。另见[测试运行方法](../CONTRIBUTING.md)和[已知依赖告警](../walletd/DEPENDENCIES.md)。
