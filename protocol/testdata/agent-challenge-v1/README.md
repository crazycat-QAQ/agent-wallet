# Agent 绑定交接 v1

本目录提供独立的 Python/OpenSSL 参考向量，见 [Agent 客户端测试](../../../cli/agent/tests/challenge.test.mjs)和 [Go 向量测试](../../../walletd/tests/agent_challenge_vectors_test.go)。整数为 Unix 毫秒或明确的版本；CBOR 均为定长、最短编码的整数键 Map，拒绝未知、缺失、重复和非规范字段。HTTP 中二进制使用带填充的标准 Base64，标明 hex 的字段使用小写十六进制。

## Owner 经 A 建草稿及读取

Owner 在本机先生成随机 128 位申请号（32 位小写 hex，向量中的 bind-W1 为便读的合法 token；线上申请号允许 1–128 字节 token）。先存原件再投递。下表的前缀为 A 的 /v1/admin/agent-bindings。仅 Admin Socket 或 Owner HTTPS 接收。载体为 JSON 的 body、proof，后者为现有 SignedOwnerCommand。Header 为当前 Owner 代数、目标 A 的钱包资源和指定 BodyType。命令沿用逐实例序号链、稳定操作号及对应幂等键。

| POST 后缀 | BodyType | 规范 body 从键 1 起依次为 |
| --- | --- | --- |
| :draft | agent.binding.draft.v1 | BodyType、1、环境、收件 A、W1、管理操作号、申请号、原 Manifest CBOR (bstr)、ManifestHash (bstr32)、Agent 公钥 (bstr32)、草稿到期毫秒、恢复上下文 |
| :read | agent.binding.read.v1 | BodyType、1、环境、收件 A、W1、管理读取操作号、申请号 |

BodyHash 为 SHA256(ASCII(BodyType) + NUL + body)。恢复上下文为 Map，普通申请为空，换 A 时键 1–4 为恢复号、来源 A、新 A、KeyRef；由新 A 用已核实的替换记录核对。清单作用域始终指向授权来源。A 重算摘要，比对清单的环境、钱包、公钥，不能接受单独的摘要代替原件。草稿最长 15 分钟且不能晚于清单到期；重投不会延展。相同申请号只允许同一份不可变草稿。创建返回 application_id、manifest_hash、expires_at、state。按原号读取返回这些字段和 manifest；已有证明时另含 proof、issued_at、proof_expires_at。返回状态为 DRAFT、PROVED 或 EXPIRED。读取只返回 Owner 已有权限查看的本环境记录。

## Agent 在本机 Socket 领取和回交

前缀为 /v1/agent/bindings，三步均 POST。拒绝错误版本、额外字段和非规范 Base64。申请号只定位，领取挑战不返回公钥、清单或钱包。挑战按 UID、A、环境、申请号绑定。服务器端数值为整数毫秒，JSON 的 key_id、manifest_hash 为 hex。

| 后缀 | JSON 请求 | 成功回复 |
| --- | --- | --- |
| :challenge | version、application_id、key_id | version、environment、instance_id、application_id、key_id、challenge（32 随机字节）、issued_at、expires_at |
| :claim | version、application_id、challenge、signature（64 字节） | application_id、manifest、manifest_hash、expires_at、恢复上下文（如适用） |
| :prove | version、application_id、manifest_hash、proof（完整 SignedAgentRequest） | application_id、manifest_hash、state、issued_at、proof_expires_at |

领取签域为 agent-wallet/agent-binding-claim/v1。规范 Map 的键 1–10 依次为签域、版本 1、用途 binding.claim、环境、当前 A、Key ID (bstr32)、挑战 (bstr32)、签发毫秒、到期毫秒、申请号。普通 Ed25519 签 SHA256(ASCII(签域) + 规范 Map)，无分隔符。客户端先核对已知 A、环境、原申请号和自己的 Key ID。A 从可信草稿取公钥并重建 Map，验签后原子消费。有效区间为 [issued_at,expires_at)，最多 60 秒并受草稿期限约束。A 重启使旧挑战失效；领取丢回复则按原申请再取挑战。未知、不匹配或已消费的挑战统一认证失败。

正式持有证明重算原 ManifestHash，签现有 agent.binding.v1，字节见相邻 policy-manifest-v1/binding_proofs.json。A 仅给已存在且摘要匹配的申请保存证明。完全相同的回交返回原回执；原证明过期且草稿仍有效、确认未安装时可换成签发时间较新的证明。迟到的旧证明不能覆盖新证明。安装结果不明时先按安装操作号核对，Owner 对改变后的安装正文重新签名。正式安装操作号、草稿操作号、申请号、ManifestHash 各自独立。草稿不会占用钱包名额或授予 wallet.read。

## 正式安装归属与断线核对

A 的归属主键为环境、A 实例、K1 的 Key ID，核对完整公钥。占用记录不可变地绑定安装端实例、W1、绑定代数、ManifestHash 和正式操作号。新 A 恢复时还绑定恢复号、来源实例和新实例。向 B 的确认用已配对的 A 设备身份签署，B 按现行配对和钱包绑定验签；Owner 的原安装签名与 K1 的证明仍由 B 单独验证。A 以安装端对同一操作号、摘要和版本的持久提交回执确认归属。未提交的终止证据必须来自安装端，需持久拒绝该旧操作之后的任何延迟投递，并核对当前策略 head；单次 NOT_FOUND、超时或持有证明到期均不足以释放占用。已提交时凭已生效的撤销或换绑版本释放。对同一 K1 的竞争请求在 A 的同一事务中裁决；A 失联时维持原占用。旧版节点无法验证占用确认时不提交新的绑定。

**正式入口**　Owner 向 A 签 `policy.reserve`，使用与 B 安装一致的操作号、清单和 Agent 证明。A 原子占用 K1 并返回设备签名的 `POLICY_RESERVATION` 回执。Owner 将回执和原持有证明编码为 JSON 的 `reservation, proof` 放入 B 的 `policy.install` 的 Possession，再签 B 命令。B 重算目标安装正文，核对 A 设备回执后在同一事务校验本地归属并安装。同步保留原持有证明。新 A 的恢复就绪回执带归属检查版本，B 完成和新 A 收尾均复核。结果未知保留占用。放弃尚未提交的普通安装时，Owner 向 B 签 `policy.install.abort`，Payload 为 A 的原回执，再将 B 的终止回执交 A 签 `policy.reserve.release`。旧安装与终止在 B 互斥，同一密钥的其他待办继续占用。已用公钥遵守历史凭据归属。A、B 须共同升级。

**同一公钥的归属检查**　[跨节点测试](../../../walletd/internal/bootstrap/composition/agent_binding_scope_audit_test.go)先在 A 的 Local HD 钱包激活 K1，再尝试用同一公钥安装两份分别授权的 MPC 清单。A 只应查到原钱包，B 不应有使用该公钥的活动策略。另见[凭据存储测试](../../../walletd/internal/adapters/storage/sqlite/identity_repository_test.go)和[绑定变更测试](../../../walletd/internal/application/policy/agent_binding_test.go)。

## 钱包发现 v1（A 的 Agent Socket）

两个 POST 均只在受信任的 A 本机 Agent Socket 开放。JSON 二进制和时间规则同上。每个请求最多 16 KiB；成功投影最多 256 KiB。一次结果完整返回。请求/响应只允许表内字段。未知、无效或曾成功消费的挑战均不能读取任何投影。

| 路径 | 请求 | 成功响应 |
| --- | --- | --- |
| /v1/agent/discovery:challenge | version=1、key_id | version、environment、instance_id、key_id、challenge、issued_at、expires_at |
| /v1/agent/discovery:list | version=1、key_id、challenge、signature | version、environment、instance_id、key_id、challenge、observed_at、wallets |

签域为 agent-wallet/agent-discovery/v1，用途 wallet.discovery。CBOR Map 键 1–9 与绑定领取对应（不含申请号）。签名为普通 Ed25519 对 SHA256(ASCII(发现签域) + 规范 Map) 的 64 字节结果。挑战来自 A 的安全随机源并绑定 UID、A、环境、Key ID 和用途。两端检查半开有效窗及最长 60 秒；收到响应时以原挑战比对实例、环境、Key ID 和随机数。A 只从可信登记材料取公钥，原子验明挑战并核对当前可读归属。签名只认证这次发现请求。A 的本地连接承载投影，本响应不作为交易授权。挑战过期、重启或丢回复均重新领取挑战。

wallets 为 0 或 1 项，只有身份已核实、绑定已完整核对且无可读钱包时才返回空数组。已锁定但仍有 wallet.read 的钱包可被发现，后续写入须核实租约。每项仅有 wallet_id、mode（local_hd / mpc_2of2）、agent_id、credential_version、binding_version、policy_version、actions、chains。三个版本为正十进制字符串（上限 2^63−1）。actions 按 ASCII 递增且含 wallet.read。chains 按规范 chain_id 文本递增，至多 8 项。每条含 namespace=eip155、chain_id（正 uint256 十进制字符串）、profile_id=evm/eip1559/v1、rules_version=1、fee_contract、native_unit、tokens。fee_contract 取清单字段（老策略为 ""）。单位为 decimals（0–255 的整数）与 version（同上版本格式）。tokens 为当前获准的合约单位投影，至多 64 项，按小写 0x 地址排序，每项仅 contract、unit。省略拒绝，不得包含 KeyRef、Seed、分片、密钥或未授权钱包。observed_at 在原挑战有效窗内，由 A 完成核对时记录。wallet_id 始终指钱包，派生地址不额外占项。

| 结果 | 处理 |
| --- | --- |
| 400 INVALID_ARGUMENT | 类型、字段、编码或大小错误；超限也可按现有 413 REQUEST_TOO_LARGE |
| 401 AUTHENTICATION_FAILED | 未知身份、错公钥/签域、无效/过期/已消费挑战，统一响应 |
| 409 BINDING_CONFLICT | 登记中出现多个有效归属，不返回钱包 |
| 503 POLICY_SYNC_PENDING | A 尚未核实 B 的现行策略或 B 不可达，稍后取新挑战 |
| 429 RESOURCE_LIMITED | 遵循 Retry-After；不披露注册信息 |
| 404 路由不存在 | CLI 报告节点版本不支持 |

独立参考给出相同 nonce 上的领取、发现两种签名以及空、单项、多项、错 A、夹带内部字段的 JSON 样本。运行 python3 reference.py 校验固定结果。Go 和 TS 分别重建 CBOR、核对 SHA256/签名，并测试篡改实例、环境、Key ID、挑战、签域和时间边界。正式节点复用 UID 限流和已授权的登记记录，发现后仍需按钱包为每笔业务签名。

### 安装结果核对

Owner 向原节点 POST /v1/admin/agent-bindings:installation，body 为完整旧 SignedOwnerCommand 的 Base64，proof 为本次新签查询。查询签 instance 资源、独立查询号、序号 1、全零前序和 agent.binding.installation.read.v1，正文摘要为 SHA256(该类型 + NUL + 旧签名封套字节)。节点先验证现任 Owner，再按原操作和完整签名证据查 Operation、Replay、幂等记录。返回 query_id、operation_id、command_hash、phase、original_expired、head_sequence、head_hash，COMMITTED 附原结果的 Base64。UNOBSERVED 时不会释放已占用的 K1。查询自身不消耗写命令序号。
