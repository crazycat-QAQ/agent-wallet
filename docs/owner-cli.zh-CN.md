# wallet-owner

[English](../cli/owner/README.md) · [客户端使用说明](cli.zh-CN.md) · [首次付款](getting-started.zh-CN.md) · [备份与恢复](recovery.zh-CN.md)

在可信的管理电脑上使用 Owner CLI。请勿让 Agent 访问 Owner 身份库、密码或恢复密钥。仅使用全新钱包和测试资产。

## 安装与初始化

使用 Node.js 24 和 npm。在 `cli/` 下打包，在管理电脑上安装生成的包。请将 `/path/to/owner` 换成实际安装目录。

```sh
npm ci
npm pack --workspace wallet-owner
npm install --prefix /path/to/owner ./wallet-owner-0.1.1-testnet.1.tgz
/path/to/owner/node_modules/.bin/wallet-owner --version
```

将安装目录下的 `node_modules/.bin` 加入 `PATH`。`wallet-owner init` 生成独立的 Ed25519 管理身份。重复初始化打开原身份。

手动输入的 Owner 口令、MPC 各分片和 Local HD 钱包密码、换密时的旧密码和新密码、迁移及恢复存档口令均需分别输入两次。终端不回显。两次不一致就重输这一项，已有身份仍需用原口令解锁。自动化通过 `--passphrase-fd N` 等专用描述符提供密码时，每个描述符仍只读一份。

## 节点首次登记

A 是 Owner 端的别名，`local-a` 是本例使用的实例 ID。在 Owner 电脑生成逐实例签名申请。

```sh
wallet-owner node init-request A --instance local-a --role local --environment test > A.init.json
```

重复运行原命令会输出同一份已保存申请。节点操作者核对 Owner 公钥后，在目标节点本机将文件交给 `walletd init --config ... --request ... --password-fd 3`。节点实例密码只在相应主机输入。

在节点本机用 `walletd owner-pin` 导出公开材料，通过可信渠道传回管理电脑，独立核对原文件的 SHA-256 指纹并赋给 `A_PIN_SHA256`，再登记端点。

```sh
wallet-owner node register A --environment test --instance local-a --role local \
  --pin A.pin.json --fingerprint "$A_PIN_SHA256" --endpoint https://a.example:9444 --ca owner-ca.pem
```

B 使用自己的 policy 角色、实例、pin 和端点。Owner HTTPS 核对服务器证书和主机名，同机也可指定绝对 Unix Admin Socket。节点配置位于 XDG 配置目录下的 wallet-owner，Owner 身份、命令序号和待投递记录位于 XDG 数据目录下的 wallet-owner。SQLite 事务分配逐实例命令，记录按用途以 AES-256-GCM 加密，本机口令通过 scrypt 派生密钥。

## 在 Owner 电脑上创建 MPC 钱包

先完成 A、B 的登记和本机解封。A 需要能通过配置的 Peer 端点访问 B。首次创建时，CLI 在内存中为 A/W1、B/W1 各生成一把独立的 32 字节随机恢复密钥。首次创建示例使用本机备份、5 分钟启动授权和 30 天的钱包节点绑定。若要使用 S，请先完成本节的远程备份登记。

```sh
wallet-owner mpc create W1 --local A --policy B --task CREATE1
wallet-owner task status CREATE1
wallet-owner task events CREATE1
```

终端会分别提示 Owner 管理口令、A/W1 钱包密码和 B/W1 钱包密码。在自动化中可用三个独立描述符 `--passphrase-fd`、`--password-a-fd`、`--password-b-fd`。默认只在本次使用钱包密码。创建时可单独加 `--remember-a` 或 `--remember-b`，将所选端的密码加密暂存，待后续核对节点的密码包装版本。两端恢复密钥始终以二进制分别加密保存在 Owner SQLite，和原任务、签名、节点密文同事务提交后才投递。

已有自管密钥时，可在新任务上按端显式传入 `--recovery-a FILE`、`--recovery-b FILE`，每份原始文件必须为 32 字节。指定端使用文件中的值并加密入库，其余端自动生成。重试旧任务始终使用原授权和原密文。

**离机灾备。** 用 [recovery-keys export、check 和 import](cli.zh-CN.md#离线保存恢复密钥) 单独保管恢复密钥。先导出并校验，再做 Owner 交接。节点生成的分片加密备份包仍需按代次保管。

**终端阅读。** 直接执行 `wallet-owner local show HD-Q3 --wallet "$HD_WALLET" --local A` 查看钱包 ID、版本与锁定状态。策略编译会分行展示有效期、授权、收款地址和各项上限。加 `--json` 在终端查看缩进的完整字段，管道和文件中的 JSON 保持单行。等待 Agent 证明的进度写到标准错误。

备份回执在终端摘要中保留包摘要，省略加密包正文。`wallet backup-health` 分别显示各节点的检查状态和返回的本地、远程副本可读性。目录中的目的地只说明备份登记位置，当前可读性以检查结果为准。

**远程备份。** 向导会按钱包逐端登记。手动部署时先用同一 Owner 签发 S 的初始化申请，在 S 上运行 `backup` 实例并独立核对其公开连接文件指纹。把相同的 S 备份配置装入 A、B 后，分别运行以下命令。

```sh
wallet-owner backup register W1 --node A --server "$S_FILE" --fingerprint "$S_SHA256"
wallet-owner backup register W1 --node B --server "$S_FILE" --fingerprint "$S_SHA256"
```

`backup register` 默认 `--local-copy yes`，保留源节点和 S 两处的独立恢复包。指定 `--local-copy no` 时恢复包只放 S。两者分别对应 A、B 的 `backup_endpoints` 中 `LocalAlso` 为 true、false 的配置，摘要不同。选定的配置必须已在源节点启用。两种配置可共用同一 S 的身份、证书和地址，切换新任务的选项不会覆盖原任务的授权。

将回执的 `profile` 分别传给首次建钥的 `--backup-a` 和 `--backup-b`。若 KeyRef 不同于钱包 ID，登记和建钥时都需带 `--key-ref`。Local HD 在 A 创建后用返回的钱包 ID 和实际 KeyRef 登记，仅向 A 的 `local backup` 传入 `--destination PROFILE`。登记只是签发上传、回读权限，成功备份还需通过节点的实际回读验证。

如需指定钱包 KeyRef、绑定有效秒数或逐端备份目的地，首次创建时传 `--key-ref`、`--binding-ttl`、`--backup-a`、`--backup-b`。目的地填 `local` 或节点已配置的备份 profile 摘要。默认 KeyRef 取钱包 ID。省略 `--task` 时程序生成并返回任务号。

`create` 返回逐端受理情况。某端未确认时进程退出码为 2，stdout 的 JSON 仍含任务号与两端结果。用 `wallet-owner task submit CREATE1` 按原授权和原密文补投，再用 `status` 查原任务。只有两端的提交回执通过验签、且会话和活动 Config 一致，才显示 `CREATE_COMMITTED`。超过启动授权窗且另一端尚未受理时，使用 `wallet-owner task renew CREATE1` 按原任务续约。

任务查询断线后可重复原 `task status` 或 `task events`。若读命令已过期，Owner 向对应端签发只读进度查询，核对已提交的原命令摘要，或核对原命令已过期且节点仍在前一序号。核对通过后按上次验签成功的事件游标重新查询；命令头冲突时保留待处理记录。创建和续约授权不会通过此流程重新签发。

也可先执行 `wallet-owner mpc bind W3 --local A --policy B --task BIND3`。用 `task status BIND3` 核对两端达到 `BINDING_COMPLETED` 后，对 W3 执行 `mpc keygen`，节点、自动生成恢复密钥和钱包密码的用法同上。此处的 bind 为钱包指定 A、B 两个参与节点。Agent 的付款权限由后续策略授权授予。

## 给 W1 正式绑定 K1

Owner 为 W1 编制策略，再登记申请。策略输入是可审阅的 JSON。可参照[公开样例](../protocol/testdata/policy-manifest-v1/vectors.json)第一组的 `input` 填写：省去 `environment, instance, wallet, policyVersion, previousHash`，增加 K1 实际的 `agentPublicKey`（32 字节小写 hex）。钱包根引用填真实的 `keyRef`，时间填 Unix 毫秒，数字用十进制字符串。链、地址和 Scope 按协议升序排列。

`recipients` 是允许的收款地址，`nativeValue` 和每个 Token 的 `amount` 分别是单笔和窗口额度，以最小单位填写。`gasBudget` 约束费用，`trusted` 授权该链指定合约的全部方法，只检查外层交易。编制命令输出清单摘要和供 Owner 核对的完整规则，并以独占创建方式写入 Base64 文件。

```sh
wallet-owner policy compile W1 --local A --spec W1.json --manifest W1.b64
wallet-owner binding draft APP1 --local A --policy B --wallet W1 --manifest W1.b64 --wait-install
```

Owner 看到 APP1 后，将申请号交给能连接 A 的 Agent。在另一个 Agent 终端执行下列命令。`--instance` 请填 A 的实际实例 ID。若存在多个身份，在 `wallet-cli` 后加上 `--profile 名称`。

```sh
wallet-cli agent prove-binding --application APP1 --environment test --instance local-a --wallet W1
```

等待中的 Owner 每两秒拉取一次。申请号和续签提示写到 stderr，最终安装回执写到 stdout。Local HD 只指定 A，首次激活给等待命令加 `--creation creation-w1 --verification first-verify --wallet-version "$VERSION" --package-hash "$BACKUP_HASH"`。MPC 在 B 完成安装，A 同步后 Agent 运行 `wallet-cli wallet list --json` 即可看到 W1。

中断后可重跑 `wallet-owner binding draft APP1 --wait-install`，首激活尚未准备时仍需带上上述备份参数。Owner 按原操作查已投递的安装。B 未提交且证明过期时，Owner 先让 B 拒绝迟到的原令，再让 A 释放预留，提示 K1 补签。草稿到期后需新建申请。手工逐步操作仍可用 `binding read|prepare|install|status|retry-proof`。

安装回复丢失时，`binding status APP1` 用新的只读签名向原节点核对原命令。节点确认已提交后，Owner 在同一事务保存回执、推进本机该节点的命令序号。MPC 中 A 的预留和 B 的安装分别核对。`binding retry-proof` 和原 `policy renew` 重试也会补记已提交的原操作。仅看到策略已更新、未查到原命令时，保留待核对状态。

换绑 K2 时用 `policy compile ... --previous W1.b64 --manifest W1-v2.b64`，填 K2 的公钥和新代数，用新申请号交 K2 签名。单纯更新规则、暂停或撤销时，保留 Agent 身份及其代数，更新规则或 `agentStatus`，Owner 可独立安装新版本。例如在 Local HD 上撤销 K1：

```sh
wallet-owner policy compile W1 --local A --spec revoke.json --previous W1.b64 --manifest revoked.b64
wallet-owner policy apply REVOKE1 --wallet W1 --local A --manifest revoked.b64
```

MPC 的 `binding draft` 和 `policy apply` 指定 `--policy B` 后，CLI 从 Owner 库读取对应环境和 A/B 的配对号。`wallet-owner task status CREATE1` 可查看 `pair_id` 和编制策略所用的 `key_ref`。本机尚无这对节点的创建记录时，可显式传入已核对的 `--pair "$PAIR_ID"`。

编制时会检查白名单、拒绝名单、Token 合约和受信合约中的混合大小写地址。校验不符会返回 `INVALID_POLICY_ADDRESS_CHECKSUM`。请从可信来源重新核对原地址。签署前核对终端列出的 Agent 公钥、状态和受信合约。受信合约可调用全部方法，内部 Token 支出不受外层转账额度限制。

CREATE1 的两端提交回执核对后，可分别为 W1 的活动 Config 申请两分钟的租约。

```sh
wallet-owner wallet unlock W1 --node A --operation U1-A --seconds 120
wallet-owner wallet unlock W1 --node B --operation U1-B --seconds 120
```

每条命令输入 Owner 库口令和该节点自己的 W1 密码，自动化也可用 `--passphrase-fd` 及对应的 `--password-a-fd` 或 `--password-b-fd`。需要指定创建记录时可加 `--task CREATE1`，或先运行一次 `task status CREATE1`。返回的 `LEASE_ISSUED` 带有当次租约的原到期时间。回包丢失时用同一个操作号重跑。若只能核实当次解锁授权已经消费，返回 `UNLOCK_AUTHORIZED`；需要新租约时换一个操作号。

**修改解锁时长。** Sepolia 示例配置的 `wallet_unlock_max_ttl` 是 10 小时（36000 秒）。两个节点各自校验上限。请求超限时可能收到 `NODE_REJECTED_INVALID_ARGUMENT`。CLI 会显示原请求的秒数及签名到期时间，JSON 对应 `error.pending_seconds` 和 `error.original_expires_at`（Unix 毫秒）。这是请求的有效期，钱包是否已解锁用 `wallet-cli wallet show --wallet W1` 核对。

例如 A 拒绝了 86400 秒的申请，到提示的时间后执行 `wallet-owner wallet unlock W1 --node A --seconds 36000`，省略 `--operation`。CLI 先核对原操作。若原签名仍有效，保留待处理请求并显示重试时间。若节点证实原请求已过期、未执行且命令进度一致，CLI 才使用新操作号申请 36000 秒。若节点已登记原授权，CLI 返回 `UNLOCK_AUTHORIZED`，不会自动续期。显式指定旧操作号时不能修改秒数。B 的请求在 B 单独处理。

## 从 Owner 电脑创建与解锁 Local HD 的 W1

先在 A 本机完成初始化、解封和收件公钥登记。下面的 C1、P1、V1、U1 是四个独立的管理操作号。CreationID 贯穿创建、首验和激活。将 A 在创建回执中返回的实际 `wallet_id` 赋给 W1：

```sh
wallet-owner local create C1 --local A --creation creation-w1
wallet-owner local status C1 --local A
wallet-owner local show READ1 --local A --wallet "$W1"
wallet-owner local backup P1 --local A --wallet "$W1" --wallet-version "$VERSION"
wallet-owner local verify V1 --local A --wallet "$W1" --wallet-version "$VERSION" \
  --creation creation-w1 --verification first-verify --backup-operation P1
```

`show` 返回当前的 `key_ref`、钱包版本、状态及租约状态。首验成功后再查一次版本，用 P1 的包摘要、CreationID 和 VerificationID 运行上面的 Local HD 首绑与激活。激活后再取当前版本，解锁两分钟：

```sh
wallet-owner local show READ2 --local A --wallet "$W1"
wallet-owner local unlock U1 --local A --wallet "$W1" --wallet-version "$VERSION" --seconds 120
wallet-owner local status U1 --local A
```

创建、备份、首验和解锁在需要密码时提示输入，自动化可单独传 `--password-a-fd`。Owner 在生成备份请求时产生独立的 32 字节恢复密钥。恢复密钥、原请求、节点密文与原加密包保存在 Owner 的加密任务库。首次验包只需引用 P1。远程目的地可在生成备份时传 `--destination` 选择 A 已配置的备份配置。日后复验已登记的备份时，先查询当前钱包版本，再使用 `wallet-owner wallet verify-backup "$W1" --operation V2 --wallet-version "$VERSION" --node A --backup-operation P1`。

写请求丢回包就用原操作号查询。查询只读。`UNOBSERVED` 表示 A 此刻还没查到原请求，授权仍有效可以重跑同一条写命令；Owner 复用原密文和签名。`ACCEPTED` 表示已受理；`COMPLETED` 返回原动作的结果。`U1` 的 `lease_issued` 表示这次解锁已发生，此刻还能否签交易看 `show` 的 `unlocked`。命令已过期又查无结果时保留原记录，须核对节点进度方可另行签发。

## MPC 换 A 后的日常管理

Owner 保存 W1 的换机冻结申请后，即使 B 的回复还未收到，也停止向旧 A 投递 W1 的密码和恢复密钥密文，重试旧请求同样受限。旧 A 上的其他钱包不受影响。若出现 `RETIRED_WALLET_NODE`，请按原恢复号核对 B 的冻结与替换进度。

新 A 和 B 都完成恢复后，原创建任务号仍用于查询。Owner 按已核验的替换记录选择新配对、活动 Config 和双端备份包。备份复验从原创建任务的密钥记录取对应端的恢复密钥，按当前收件公钥封装。后续绑定续期、刷新、解锁、备份核对和通知读取均随新配对继续。原创建回执保留历史设备和代次。

暂停、撤销或更新策略时，`policy compile` 和 `policy apply` 均指定新设备 `--local A2`，编制时用 `--previous` 传入恢复时安装的清单，安装时指定 `--policy B`。清单保留来源实例 A 和原 KeyRef。新 Agent 需要逐笔取消授权时，`grant inspect` 指定 `--local A2 --binding APP2`，Owner 核对 B 与新 A 的完成回执和 APP2 原清单后读取交易。

恢复完成后再换绑 Agent，Owner 给新 A 发起普通 `binding draft`。Agent 运行 `wallet-cli agent prove-binding` 时，除申请号、环境和钱包外，还须指定 `--instance A2 --source-instance A --key-ref KEY`，分别将 A2、A 替换为新旧实例的实际 ID，将 KEY 替换为原 KeyRef。此时省略仅供恢复阶段使用的 `--recovery`。

## 为一笔待确认交易签发取消授权

新付款绑定默认允许 K1 在 Gas 额度内取消自己发出的交易。同时具备 `transaction.prepare` 和 `transaction.confirm` 才会自动获得这项权限。需要逐笔审批时，在 `wallet-owner policy compile` 加 `--require-cancel-grant`。同一付款绑定使用 `--previous` 续约时沿用原选择；要显式恢复自主取消，使用 `--allow-cancel-own`。已有绑定按已安装清单执行。

逐笔授权时，Owner 使用自己的管理身份和 A 的登记地址。用实际的钱包 ID 和本机已安装的绑定申请号替换 W1 和 APP1。将 A 返回的原 `request_id` 赋给 `REQUEST_ID`，不能用付款业务键 R9 代替。G1 由 Owner 命名，重试沿用同一个 G1。

Owner 换钥后，先用当前管理钥续签策略并等 A 同步。原 APP1 的 Agent 绑定不变且原清单仍在有效期内时，可以继续用 APP1 核对原交易。CLI 用本机已核验的换钥记录核对旧清单的签名身份，用 A 当前登记的 Owner 版本签署读取、创建新授权和查询命令。原授权仍按原登记查询，换钥后失效的授权不会自动重签。三个命令都支持 `--json`。

```sh
wallet-owner grant inspect G1 --local A --wallet W1 --request "$REQUEST_ID" --binding APP1
```

核实原付款，把 `inspect` 返回的 `plan_hash`（含 `0x`）赋给 `PLAN_HASH`，然后签发授权。

```sh
wallet-owner grant cancel G1 --plan-hash "$PLAN_HASH" \
  --max-fee-per-gas-wei 5000000000 --max-priority-fee-per-gas-wei 2000000000 \
  --gas-budget-wei 200000000000000 --seconds 180
wallet-owner grant status G1
```

`inspect` 展示原付款的链、发出和接收地址、原生币金额（wei）、转账接收方和最小单位金额、合约 calldata、Nonce、费率、K1 及其绑定版本。本例只允许 21,000 Gas 的同 Nonce 零金额自转，费率上限 5 gwei、优先费上限 2 gwei，整个 Grant 的预算为 0.0002 ETH，180 秒内可准备 1 个取消版本。可用 `--max-variants` 指定 1～16 次；有效期最长 1800 秒，并受所选绑定到期时间约束。

A 登记完成后，Owner 将 `REGISTERED` 结果中的 `grant_id` 和 `grant_hash` 交给 Agent。Agent 使用原付款身份和请求号。先核对取消计划，再用它返回的新请求号和摘要确认，确认可能触发广播。

```sh
wallet-cli tx cancel "$REQUEST_ID" --on-chain --grant-id G1 --grant-hash "$GRANT_HASH" --idempotency-key cancel-R9 --json
wallet-cli tx confirm "$CANCEL_REQUEST_ID" --plan-hash "$CANCEL_PLAN_HASH" --json
wallet-cli tx reconcile "$REQUEST_ID" --json
```

`tx confirm` 使用取消计划返回的新请求号和新摘要。Owner 本机加密 SQLite 保存原签名、授权条件、摘要和已核验的回执。丢回包后重跑相同的 `grant cancel`，或用 `grant status G1` 查询 A。若 A 从未收到、原证明已过期且 A 仍在前一序号，CLI 释放该序号并返回 `GRANT_NOT_REGISTERED`。仍要授权时重新核准并使用新的 Grant ID。[逐笔取消授权协议](walletd-signed-messages.zh-CN.md#owner-cancel-grant)

## 按节点更换钱包密码

例如 W1 在 A 换密后记住新密码，用受保护描述符 3、4、5 分别提供 Owner 口令、旧密码和新密码。B 可另用操作号和 `--once`。首次默认仅本次，此后可显式改变选择。密码通过终端或描述符读取。

```sh
wallet-owner wallet change-password W1 --node A --operation P1 --remember --passphrase-fd 3 --old-password-fd 4 --new-password-fd 5
wallet-owner wallet password-status W1 --node A --operation P1 --passphrase-fd 3
```

断线后第二条命令核对原回执。需要补投且原签名仍有效时，再运行第一条命令并省去旧、新密码描述符。原请求过期且已核对节点仍在其前一序号时，CLI 返回 use_new_operation_id。收到 P1 的生效版本并核实仍为现行版本后，记住的密码才供普通解锁使用。

## 更换主控电脑

先结束旧电脑上所有会发令的 Owner CLI 进程。在旧机导出后，Owner 库会记录停发状态。迁移包用独立口令保护。新机导入到空的 Owner 数据目录，用新机本地口令重新加密。已有库只接受同一包的重复导入。灾备恢复密钥需另行保管。

如果 W1 已从 A 恢复到 A2，旧 A 仍在主控的节点登记中，可能还管理其他钱包。首次导出或首次轮换管理钥前，CLI 会先向这些旧节点发送短时签名的只读查询，核对身份、凭据版本和命令进度。旧 A 离线或进度无法对齐时返回 `REPLACED_LOCAL_UNCONFIRMED`，保留当前主控的发令能力。请在原节点恢复可核对状态后重试。旧节点永久丢失时，现有协议仍要求全节点核对，请保留当前主控和独立灾备密钥。预检后节点仍可能离线，新机接手和轮换完成仍需逐端核对。

未发生设备替换的节点允许离线导出。已停发的旧库可重新导出，已开始的轮换按原操作号继续。这些重试沿用原流程。

迁移包上限为 128 MiB，独立恢复密钥包上限为 16 MiB。超过上限时拒绝导出，迁移包超限不会触发停发。旧版本导出的较大文件可能内容不完整，保留原库直至新机核验完成。若旧版迁移包无法解码，可在已停发的旧库上换一个新文件名重新导出。

```sh
# 在旧电脑导出
wallet-owner handover export --archive /private/path/owner.migration --migration-fd 4 --passphrase-fd 3
# 将迁移包安全转移到新电脑后，在新电脑导入并核对
wallet-owner handover import --archive /private/path/owner.migration --migration-fd 4 --passphrase-fd 3
wallet-owner handover check --passphrase-fd 3
```

check 以短时 Owner 读取证明查每端的命令序号及摘要。已保存但丢回复的换密命令按原操作核对。B 离线时保留 A 的核对结果，再次 check 即可接续。出现无法解释的链头时保留本地资料并返回待核对。两端均已对齐后恢复业务发令。

### 逐节点轮换 Owner 管理钥

先结束其他 Owner 进程，处理在途任务授权，再执行 `wallet-owner owner rotate O2`。命令覆盖这台主控登记的所有节点。若返回 `PENDING`，恢复离线节点后重跑同一个 O2。每个节点的 `VERIFIED` 表示当前 Owner 已核对原操作和本端命令头。节点本机重新解封后，再逐端解锁 W1。

恢复 Agent 授权前，用当前 Owner 续签每个钱包的策略。MPC 执行 `wallet-owner policy renew W1 --local A --policy B --operation E1 --expires-at UNIX_MS`。Local HD 省略 `--policy B`。新期限须晚于当前时间和原期限。遇到 `AWAITING_LOCAL_SYNC` 或安装回包丢失，按原参数重试 E1，直到收到 `COMPLETE`。

MPC 安装回执会显示钱包、策略版本、已安装的策略节点和仍待核实的本地节点。例如「W1 策略 v2 已在 B 安装，A 同步待核实」。可从 A 查询钱包的当前策略版本核实同步。
