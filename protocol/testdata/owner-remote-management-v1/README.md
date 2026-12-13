# Owner 异机管理 v1

本协议定义单节点管理命令、原操作查询与公开回执。Owner 可在 A 创建和解锁 Local HD 钱包，也可在相应节点复验已存的 Local HD 或 MPC 恢复包、查询健康状态和操作结果。MPC 创建使用[双端任务投递](../../../cli/owner/src/wallets/tasks.ts)（`wallet.task.sealed.v1`），解锁使用[逐端命令](../../../cli/owner/src/wallets/mpc-unlock.ts)（`mpc.wallet.unlock`）。收件公钥和版本取自[本机节点登记记录](../../../cli/owner/src/nodes/registry.ts)。

## 1. 写给哪个节点，签哪些字节

Owner HTTPS 对已登记端点验证 TLS；节点以本机登记的当前 Owner Ed25519 公钥及代数验签。请求是严格 JSON 的 POST。二进制字段用带填充的标准 Base64。必填 `body, proof`，动作表列明可出现的 `sealed_input` 和 `package`。服务端按当前节点角色、URL、钱包模式、动作和表内字段逐一核验，拒绝多余字段。复用本机的 ManagementCodec 及各动作权限表，保持本机 Admin 入口的历史编码与输入规则。[管理正文格式](../local-management-v1/README.md) · [本机校验](../../../walletd/internal/domain/management/management.go)

下表路径从 `/v1/admin/` 起算，`W1` 是创建成功后 A 分配的 ID。所有动作绑定环境、实例及操作号。除创建外都绑定钱包和预期钱包版本。包摘要是原始加密包字节的 SHA-256；MPC 的已存包操作还绑定该端 32 字节 Config ID。

| 动作及路径 | 额外签入正文的内容 | 该端 HPKE 明文的两个槽（密码、恢复密钥） |
| --- | --- | --- |
| A · `wallet.create` · `wallets:create` | 实例作用域，钱包字段为空，独立 CreationID | 密码、空 |
| A · `wallet.backup` · `wallets/W1:backup` | 可选已登记目的地（CBOR 键 21） | 密码、32 字节恢复密钥 |
| A · `wallet.verify-backup` · `wallets/W1:verify-backup` | CreationID、VerificationID、包摘要；外层另带原加密包 `package`（最多 16 KiB） | 密码、32 字节恢复密钥 |
| A · `wallet.unlock` · `wallets/W1:unlock` | 本次租期秒数，0 使用节点默认值 | 密码、空 |
| A · `wallet.verify-stored` · `wallets/W1:verify-stored-backup` | 包摘要 | 空、32 字节恢复密钥 |
| A 或 B · `mpc.verify-stored` · `wallets/W1:mpc-verify-backup` | 包摘要、Config ID（键 20） | 空、32 字节恢复密钥 |
| A · `wallet.backup-health` · `wallets/W1:backup-health` | 包摘要 | 省略封套 |
| A 或 B · `mpc.backup-health` · `wallets/W1:mpc-backup-health` | 包摘要、Config ID | 省略封套 |

**封装顺序。** 先编码全部公开业务字段，把 Management Body 键 9（InputID）临时填为 64 个 ASCII 字符 `0`。设 `H(body) = SHA256(ASCII("agent-wallet/local-management-body/v1") || 00 || canonical_body)`。HPKE info 是规范 CBOR 整数键 Map，键 1 至 6 依次为文本 `agent-wallet/owner-management-input/v1`、无符号整数 1、角色文本 `local` 或 `policy`、临时正文的 H（bstr32）、收件版本、收件指纹（bstr32）。这一步同时绑定用途、环境、收件实例、钱包或创建号、操作号及包摘要。密码按输入原字节保留，长度 1–1024。明文为两个大端 u16 长度分别跟对应字节。节点实例密码及新生助记词留在本机。

对从该节点 pin 核对过的 X25519 公钥做一次 HPKE Base Seal，算法沿用 X25519/HKDF-SHA256、HKDF-SHA256、ChaCha20-Poly1305，AAD 为空。封套为 `收件版本 u32be || 指纹 32B || enc 32B || ciphertext`。将整个封套的 SHA-256 小写 hex 放入最终 InputID。H 作用于这份最终正文。健康查询的 InputID 是空文本。节点先验 Owner 签名、权限、请求/资源范围及密文承诺，再按本机 pin 和同一份临时正文重建 info 并打开封套；更换包、节点或用途均应拒绝。首次验包还要比对 `SHA256(package)` 并沿用节点的实际解包核验。

**签名。** 复用 SignedOwnerCommand。有封套的管理动作使用专用 BodyType，即表内动作名加 `.sealed.v1`（例如 `wallet.unlock.sealed.v1`）；两个健康读取保留动作名加 `.v1`。BodyHash 为最终 H。消息中有目标实例或钱包、当前 Owner 代数、MessageID、RequestID、IdempotencyKey、Sequence、PreviousCommandHash 和起止时间。客户端令三个 ID 等于该操作号，对 `SHA256(ASCII("agent-wallet/owner-command/v1") || canonical_message)` 做普通 Ed25519 签名。本协议有效窗最多 5 分钟。写命令使用目标实例的下一序号和已提交前序哈希；Owner 应在联网前一次持久保存业务操作号、CreationID、最终正文、原证明、原封套和待提交序号。健康查询以单独的短时读取证明（序号 1、前序全零）读取当前状况，服务端重新鉴权，不推进写入链。

节点按表核对 Owner 专属的 sealed 权限，沿用相应动作的目标、角色、钱包模式与业务检查。由受信入口选择期望的 BodyType，验收到的原签名，用同一原始签名摘要推进命令链。现有 Admin 明文入口继续要求自己的 BodyType，两种入口交换签名须拒绝。

**直接提交回执。** 写命令以第 2 节的同一 JSON 回执响应，query_id 填本次写操作号。只受理时为 HTTP 202 / ACCEPTED，有完成证据时为 HTTP 200 / COMPLETED。同步拒绝沿用 walletd 的 HTTP 错误和稳定错误码。两端以受信 HTTPS、原操作号、最终正文摘要和动作结果字段进行核对。健康读取复用本机管理的 HTTP 200 / `management.Result`，核对该次健康操作号，展示 state、checked_at、verification_operation 和各备份位置等当前信息。[健康读取](../../../walletd/internal/application/recovery/health.go)

## 2. 丢回复后的独立查询

新增只读 `POST /v1/admin/operations:read`，请求只有 `body, proof`。Owner 从本地在途记录取出原公开正文，以**新的查询号**签发读取证明。查询正文的规范 Map 键 1–5 为：

| 键 | 值 |
| --- | --- |
| 1、2 | 文本 `agent-wallet/owner-operation-read/v1`、无符号整数 1 |
| 3、4 | 目标角色文本、新查询号 |
| 5 | 原写操作的**完整最终公开正文**（bstr，最多 8192 字节，含原 InputID） |
| 6（可选） | `true`，请求 A 同时核对 Owner 命令进度。普通查询省略此键。 |

原指令已到期且 Owner 尚无回执时，CLI 在同一读取证明中签入键 6。A 在同一事务确认原操作为 `UNOBSERVED`，随回执返回 `progress` 中的节点时间 `observed_at_ms`、命令序号 `head_sequence` 和摘要 `head_hash`。只有 A 的时钟已到原指令的失效时间，且命令链仍在原指令的前一项，Owner 才释放本地发送位置。用新操作号重试时重新输入密码。已受理或已完成的原操作继续按原号查询。

查询 BodyHash 按查询域加一个零字节再加规范正文求 SHA-256。专用 BodyType 为 `owner.operation.read.v1`，实例/钱包与原正文一致，三个消息 ID 使用查询号，序号 1、前序全零，最长 5 分钟。接入时为本路由设置独立的只读鉴权：验当前 Owner、有效窗、签名、目标、原动作白名单及其资源权限，在返回前复核当前身份。只读查询不占用待提交命令的序号，不进入写入 Replay，不打开封套，不创建钱包、不签发租约。节点通过原实例、资源和原操作号读持久记录，逐字节或用 H 核对原正文；命中同号异文返回冲突。原凭据失效或 Agent 签名均拒绝。回包可信度来自已认证的 Owner HTTPS 连接，查询号关联当次读取。

查询成功的 JSON 固定包含 `version=1, environment, instance_id, role, query_id, operation_id, body_hash, phase, result`。这里的 operation_id、body_hash（小写 hex）属于原写操作。节点能从原请求持久事实得出的状态如下：

| phase | result 与处理 |
| --- | --- |
| UNOBSERVED | null。节点可用且确实查无该记录；迟到的原请求仍可能提交。保留在途记录 |
| ACCEPTED | null。已持久受理，尚无该动作的完成证据；继续按原号查询 |
| COMPLETED | 返回下表与原动作匹配的结果。复验返回该次实际结论 |
| FAILED | 仅在原操作有已落库的终态错误时返回 `{"code":"稳定错误码"}` |

网络超时、鉴权失败、存储不可读均返回独立错误。结果未知且原授权仍有效时，可精确补投同一正文、签名、密文及包。节点应从原动作检查点接续，已完成则交付原结果。授权过期先查原结果，重新签发写命令前须核对当前节点进度、原命令已无法迟到提交以及对应动作的接续条件。原查询只读，不以一次查无记录推断失败，不以最新健康结果推断上次成功。

| 原动作 | COMPLETED 的 result 字段与所需证据 |
| --- | --- |
| 创建 | `wallet_id, creation_id`。按 CreationID 找已提交的钱包候选和 W1 实际标识，后续首次验包与激活另行核对 |
| 生成备份 | `wallet_id, package_hash, package`。原操作产生的加密包及其 SHA-256，要求的目的地已有发布/回读记录 |
| 首验 | `wallet_id, creation_id, verification_id, package_hash`。核对同一份包的初始 readiness 检查点 |
| 解锁 | `wallet_id, lease_issued=true`。需本次租约实际发放的完成证据；只有管理 ACK 时给 ACCEPTED。后续节点重启或租约到期，查询保留原操作事实，当前解锁状态另查 |
| 已存包复验 | `wallet_id, package_hash, config_id, state, checked_at`。按原操作取验证记录；Local HD 的 config_id 为空字符串，MPC 为对应 Config ID 的小写 hex。checked_at 为 Unix 毫秒，state 为 VERIFIED、MISSING、VERIFY_FAILED 或 UNAVAILABLE |

A 在 SQLite 中保存 Local HD 首验与解锁的完成记录，供 Owner 按原操作号查询。A、B 分别提供本端的复验历史和健康查询。原包交付、历史验证记录和当前健康各有独立的数据来源。MPC CREATE1 仍按原任务号查询两端各自签名的提交回执。

**获取当前钱包版本。** A 另提供只读 POST `/v1/admin/wallets/W1:inspect`，只收 `body, proof`。沿用 Management Body 的 `wallet.admin.read` 正文，使用专用 BodyType `wallet.admin.snapshot.v1`。Owner 绑定同一实例、钱包和查询号，三个 ID 都等于查询号，序号 1、前序全零，有效窗最多 5 分钟。节点核对当前 Owner 和 Local HD 作用域，返回含本次查询号的 `management.Result`，公开当前 KeyRef、钱包版本、状态及租约，可供下一步填入预期版本。查询不占写入序号。

## 3. 互验

[vectors.json](vectors.json) 只含公开测试材料。Ed25519 Owner 种子为 32 个 0x07（代数 2），测试 Agent 为 32 个 0x2c。A/B 的 X25519 私钥原始字节分别为 32 个 0x1f / 0x20，收件版本 2。10 组样例覆盖表中 8 种动作及 MPC 两端，另含创建、B 复验的独立查询与四种回执。固定封套用于验证互操作；新请求独立随机加密，精确重投读取已落盘的封套。

在 `cli/` 用 Node 24 执行 `npm run build -w wallet-owner` 和 `node --test owner/tests/remote-management.test.mjs`。在 `walletd/` 执行 `go test ./internal/adapters/canonicalcbor -run TestOwnerRemoteManagementVectors -count=1`。TS 复算固定签名、验证回执与新封套；Go 使用节点的规范解码、动作权限、Ed25519 验签及标准库 HPKE 独立打开固定封套。负例覆盖错投节点、跨用途、包替换、Agent 身份和错代次回执。

A、B 各有一组 W1 换密、独立读取和历史版本回执向量，使用同一套测试身份。第二个秘密槽在换密动作中保存新密码。两个槽各限 1024 字节。见[换密提交、读取与回执定义](../../../docs/walletd-signed-messages.zh-CN.md#owner-逐节点钱包换密)及[版本检查测试](../../../cli/owner/tests/password-version.test.mjs)。
