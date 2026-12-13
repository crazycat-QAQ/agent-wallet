# Ethereum Sepolia 部署模板

[English](../examples/docker-sepolia/README.md) · [中文首页](overview.zh-CN.md) · [首次付款](getting-started.zh-CN.md) · [备份与恢复](recovery.zh-CN.md)

请在 Git 检出目录的根目录执行命令。新部署使用空数据卷和测试资产。所有脚本和模板都在 [examples/docker-sepolia](../examples/docker-sepolia/) 下。

Sepolia 的 A、B 模板默认按 3 个确认结算。交易入块算第 1 个确认，再出 2 个区块，节点核对回执和区块哈希后即可结算。此设置适合测试，仍有区块重组风险。需要等待链上最终确认时，将各节点对应网络的 `finality` 设为 `"finalized"`，`confirmations` 设为 `0`。向导仅在首次生成节点配置时读取模板，重跑会沿用已有的 `config.json`。

手动部署时，复制 [A](../examples/docker-sepolia/walletd-a.example.json)、[B](../examples/docker-sepolia/walletd-b.example.json) 的 JSON 到各自受保护的部署目录，容器内使用 `/etc/walletd/config.json`。每端独占一个挂到 `/var/lib/walletd` 的数据卷。实例 ID 和 `peer_endpoints` 的键须与 Owner 签署的初始化申请一致。Local HD 只用 A，移除其 `peer_endpoints`。填写各端实际可访问的 Sepolia RPC，链 ID 是 11155111。A 的 `max_outstanding` 预填 1。修改配置后先核对 Docker 的实际挂载来源，再用同一数据卷重新启动该端并输入实例口令。

Agent 使用的配置位于 `$XDG_CONFIG_HOME/agent-wallet/config.json`，默认是 `~/.config/agent-wallet/config.json`。私钥和配置权限设为 0600。HTTPS 模式填写 A 的服务地址、可信 CA 和客户端证书路径。在已共享 A 的 Agent Socket 的环境运行向导时，登记 A 后选择 `socket`，填写本机可访问的 Socket 绝对路径。向导会写入连接配置并用本机 CLI 自检。Mac 连接 Docker 内的 A 默认选 HTTPS。手动配置 Socket 时将整个 `agentHttps` 对象替换为 `"agentSocket": "/absolute/path/agent.sock"`。Agent 的 RPC 独立填写。

两份策略分别允许 [Sepolia ETH](../examples/docker-sepolia/sepolia-eth-only.example.json) 和 [Sepolia ETH + USDC](../examples/docker-sepolia/sepolia-eth-usdc.example.json)。填写实际钱包 keyRef、Agent 公钥、收款白名单和授权起止时间（Unix 毫秒）。ETH 单笔 0.001、滚动 24 小时 0.005；USDC 单笔 2、滚动 24 小时 5。Gas 上限为 200000，原生币与代币金额按基础单位填写。首次编译带 `--require-cancel-grant`，升级时用 `--previous` 引用旧清单并写入新文件。USDC 合约取自 [Circle 的测试网清单](https://github.com/circlefin/cctp-go/blob/main/chains.go)。

初次测试时，把测试 ETH 和 USDC 充到 Agent 查出的同一个付款地址。策略中的收款地址是最终转账目的地。领测试币可使用 [Circle 测试网水龙头](https://faucet.circle.com)，回执可在 [Ethereum Sepolia 浏览器](https://sepolia.etherscan.io) 核对。

## 首次安装

在仓库根目录运行以下命令。向导和两个 CLI 的终端提示、帮助和报错使用英文。Mac 和 Linux 需要 Python 3.8+ 和 OpenSSL，运行 CLI 的机器先启用 Node 24 和 npm，部署节点的机器需要 Docker。

**手动输入密码时，请连续输入两遍。** Owner、Agent、A/B/S 实例、钱包和离线恢复存档各自的口令都要单独确认。终端不回显，两次不一致就重输当前这一项。Owner 口令在本轮向导中确认一次后可复用。RPC 地址虽隐藏输入，仍只填写一遍。追加钱包使用原部署目录中的 CLI，已有部署请一并更新两个客户端。

```sh
python3 examples/docker-sepolia/setup.py
```

| 角色 | 在哪里运行、会得到什么 |
| --- | --- |
| `local-hd` | 本机部署 A，使用 A 返回的钱包 ID 生成并验证备份，绑定本机 Agent。 |
| `local-mpc` | 本机部署 B 和 A，以独立数据卷运行，共同创建 W1。两个 CLI 都装在本机。 |
| `add-hd` | 在已有部署的管理电脑上，使用原来的 A 追加 Local HD 钱包和新 Agent。 |
| `add-mpc` | 在已有部署的管理电脑上，使用原来的 A 和 B 追加 MPC 钱包和新 Agent。 |
| `add-backup` | 为已完成本机部署的 A 或 A、B 加装备份节点 S。需要重启的节点会逐个提示确认。 |
| `node-s` | 在独立备份主机上部署 S，将公开连接文件和指纹交给管理电脑及 A、B。 |
| `restart-s` | 在 S 所在机器用原配置和数据卷重启 S，重新输入实例口令。 |
| `prepare` | 在管理电脑准备原 Owner 签发的初始化申请和 Agent 客户端公有证书。 |
| `node-b`、`node-a` | 在各 Linux 节点分别运行。先装 B，将 B 的公开连接文件交给 A。在 A 填入 Agent 客户端信任证书。两端都把公开连接文件交给 Owner，并单独核对指纹。 |
| `owner` | 回到运行过 prepare 的管理电脑，用相同目录和 Owner 身份，导入连接文件或手填 HTTPS 地址、CA 和公开身份。登记、建钥后由本机 Agent 经 mTLS 证明持钥。 |
| `launcher` | 在已装好客户端的向导目录补装或更新 Agent 命令入口。沿用现有身份，不启动节点或重新建钱包。 |

默认工作目录是 `~/.local/share/agent-wallet-sepolia-setup`，可以用 `--dir` 指定另一个权限为 0700 的目录。下文的 `$LAB` 指本次工作目录。用同一工作目录重跑向导时，即使新终端的 XDG 环境变量变了，向导也会从初次安装的目录读取 Owner 和 Agent 身份。安装已有节点时，客户端证书与密钥需位于工作目录的 `client-tls/cert.pem` 和 `client-tls/key.pem`，A 端要信任该证书的签发者。

### 终端输出

向导按阶段展示进度。默认折叠 npm 文件清单和 Docker 构建明细，保留警告和出错时的构建输出。需要实时查看完整构建过程时，在原命令末尾加 `--verbose`。节点检查会逐项显示 RPC 和对端连接结果。

输入 `INSTALL` 前，请逐项核对收款地址、代币合约、有效期、并发数、交易及手续费上限。策略预览展示授权上限，安装后的额度取自节点的实时查询。手动查看时可以直接运行 `wallet-cli --profile personal wallet list` 或 `wallet-cli --profile personal quota --wallet W1`。需要完整数据时再加 `--json`。

### 加装备份节点 S

S 保存加密恢复包和签名回执，不参与钱包签名或交易。MPC 的 A、B 分别向 S 上传自己的密文，再下载解密核对。Local HD 由 A 完成同样的操作。S 不能替代 Owner 库、恢复密钥或钱包密码。三台节点共用一台电脑适合测试，整机损坏时还需要独立介质或独立主机上的备份。

已有本机向导部署时，在仓库根目录使用原来的 `LAB`。下面以首次部署的默认目录为例。先确认 A、B 没有进行中的操作。向导会按当前源码更新客户端和镜像，并核对容器标签、挂载和已有配置。首次加载 S 时按提示分别输入 `RESTART B`、`RESTART A` 和各自的实例口令。重启保留数据卷，钱包分片需按需重新解锁。中途退出可用原命令续办。

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-setup"
source "$LAB/env.sh"
python3 -B examples/docker-sepolia/setup.py add-backup --dir "$LAB" \
  --recovery-archive "$HOME/wallet-keys-01.bin"
```

**每个新钱包单独选择。** 接入 S 后，首次建钱包及后续 `add-mpc`、`add-hd` 都在 Owner 端询问是否额外保留本地恢复包。直接回车选 `yes`，保持原有双备份行为。也可以在建钱包命令中指定以下参数。

| 选择 | MPC | Local HD |
| --- | --- | --- |
| `--local-copy yes` | A、B 各保留自己的恢复包，S 存两份 | A 和 S 各一份 |
| `--local-copy no` | 仅 S 存两份恢复包 | 仅 S 存一份恢复包 |

选择仅 S 后，源节点仍保留在线工作数据。S 不可用时没有独立的本地恢复包可取。两种模式均需成功从 S 回读核验。未接入 S 时只做本地备份，不问此项。原钱包和中断任务保留原位置，续办不再询问，指定与原选择冲突的参数会被拒绝。向导不会移动或删除历史备份。

若已有部署只配置了双备份，追加钱包时选择 `no`，向导会在创建新 Agent 前暂停。用原目录运行上面的 `add-backup`，按提示确认更新配置及重启 A、B，然后续办原命令。重启会结束相应钱包的解锁会话。分机部署依次更新相关的 `node-b`、`node-a` 和 `owner`，都加 `--with-backup` 并核对原 S 文件。

首次本机安装可直接加 `--with-backup`，省去后续重启。下列两个例子各自使用独立的部署目录，按需选一个。省略此选项的首次部署继续使用本地备份。

```sh
python3 -B examples/docker-sepolia/setup.py local-mpc --with-backup --dir "$LAB" --profile personal
```

或者选择 Local HD。

```sh
python3 -B examples/docker-sepolia/setup.py local-hd --with-backup --dir "$LAB" --profile personal
```

**分机部署。** 按表中顺序在对应主机上运行 `python3 -B examples/docker-sepolia/setup.py` 加上表中的参数。各主机使用各自的 `--dir`，管理电脑始终使用原 Owner 的目录。公开文件需通过独立渠道核对 SHA-256。不要传输节点私钥或口令。

| 顺序 | 主机与参数 | 操作 |
| --- | --- | --- |
| 1 | 管理电脑 `prepare --with-backup` | 签发 S、B、A 各自的初始化申请。若某端申请过期，先确认该端从未初始化，再加 `--renew-uninitialized S` 等对应参数。 |
| 2 | S 主机 `node-s` | 使用 S.init.json，填写 A、B 和 Owner 都能访问的 HTTPS 地址。将 S/connection.json 交给后续主机。 |
| 3 | B 主机 `node-b --with-backup` | 核对 S 的文件后写入 B 配置。Local HD 单节点部署跳过 B。 |
| 4 | A 主机 `node-a --with-backup` | 核对同一份 S 文件，按原流程配置信任证书和 B 的 Peer 地址。 |
| 5 | 管理电脑 `owner --with-backup` | 核对同一份 S 文件，登记 A、B。向导按钱包向 S 提交 Owner 签名的设备授权，再把备份配置摘要写入创建或备份请求。 |

S 使用 [独立模板](../examples/docker-sepolia/walletd-s.example.json)，无需 RPC。本机默认只在 127.0.0.1 发布 9448，A、B 经 Docker 内网的 `https://walletd-s:9444` 访问。分机默认使用 9444。S 的实例默认解封 1 小时，过期后用 `python3 -B examples/docker-sepolia/setup.py restart-s --dir "$LAB"` 在 S 主机上重新解封，然后续办原命令。

登记出现 `BACKUP_SERVER_UNAVAILABLE` 时先核对 S 的解封状态。出现 `BACKUP_GRANT_CONFLICT` 时先核对 S 上的原授权和 A、B 的设备身份，重启不会改变已有授权。分机部署可显式指定 HTTPS 的 443 端口，需将同一份连接文件交给各端，以便核对原始地址和配置摘要。

**离线恢复密钥。** 创建或追加钱包、加装 S 时可指定 `--recovery-archive FILE`。备份口令不能与 Owner 身份口令相同。如果相同或两次输入不一致，向导会提示重新设置备份口令，无需重跑安装。写入文件后会单独校验，按提示再输入两遍刚才设置的备份口令，验证文件能否解开。已有文件只做校验，不覆盖。新建钱包后请用新文件名再次导出，将文件和口令分开放到安全的离线位置。单独导出、校验及换机后导入见 [Owner 操作说明](cli.zh-CN.md#离线保存恢复密钥)。

### 在原节点上追加钱包

先完成首个钱包的部署和绑定。保持原节点运行，在管理电脑上使用原来的向导目录和支持 Profile 的客户端。追加 Local HD 只需要已解封的 A。追加 MPC 需要已登记且已配置对等连接的 A 和 B。只装有 A 时，`add-mpc` 会提示缺少 B，不会自动扩容。

在仓库根目录运行，按需选其中一条追加命令。将 `LAB` 换成首次部署时使用的目录。

```sh
export LAB="$HOME/.local/share/agent-wallet-sepolia-setup"
source "$LAB/env.sh"

# Local HD 的钱包 ID 由 A 分配
python3 -B examples/docker-sepolia/setup.py add-hd --dir "$LAB" --profile savings

# MPC 可以指定未用过的 ID，省略 --wallet 时向导会提示输入
python3 -B examples/docker-sepolia/setup.py add-mpc --dir "$LAB" --profile trading --wallet W2
```

1. 选一个未使用的 Profile。若原身份还没有名称，向导会先请你给它取名，默认 `primary`。从第二个身份起，每条 Agent 业务命令都要指定 `--profile`。
2. 设置新 Agent 口令并解锁。新身份使用单独的加密私钥和请求库，共用原来的 A 连接配置。输入原 Owner 口令和新钱包密码，MPC 需要分别设置 A、B 的钱包密码。已有节点、客户端、Owner 身份和其他钱包的策略保持原样。
3. 按提示选资产、填写收款白名单和有效期。确认策略后输入 `INSTALL`。Owner 向 A 提交签名草稿，新 Agent 经 A 证明持钥。Local HD 由 Owner 在 A 上完成备份核验后的激活。MPC 由 Owner 向 A 预留后交给 B 安装，A 同步策略。向导会核对新 Agent 可见的钱包和额度，并提示 Owner 按需解锁钱包。
4. 中断后原样重跑命令。每个 Profile 的请求、建钥进度、策略和绑定回执保存在 `$LAB/wallets/<profile>/`。向导会沿用原操作号和有效申请，已安装时按原申请补取回执。完成后重跑只核对原钱包，不重复创建或重发策略。请勿删除记录来重试。

```sh
wallet-cli --profile savings wallet list --json
wallet-cli --profile trading wallet show --wallet W2 --json
```

追加钱包沿用运行中节点的确认规则。新策略使用当前模板，Sepolia 示例默认并发名额为 1。追加不会把原节点切换到新版配置，也不会为其他钱包调整额度。

### 同一台电脑使用多个 Agent

首次运行 `local-mpc`、`local-hd` 或 `owner` 时可加 `--profile personal` 给本部署的原身份命名。只有一个身份时仍可省略参数。多个身份共用命令时，重进首次部署流程要明确指定原 Profile。首个钱包仍使用向导工作目录下的原始记录，追加钱包用各自的 Profile 续办。

已有两套绑定的用户可直接登记，下面的第二个数据根目录需替换为实际路径。第一次登记沿用原身份。第二次登记引用现有身份，两者默认共用 A 的连接配置。

```sh
wallet-cli profile add personal
wallet-cli profile add business --data-home "$LAB/local-hd/data"
wallet-cli profile list
wallet-cli --profile personal wallet list --json
wallet-cli --profile business wallet list --json
```

多个身份时，下文每条 `wallet-cli` 业务命令都要加同一个 `--profile NAME`。可在新会话直接说“用 business 身份只读查询 Sepolia 钱包和额度”。[独立配置和新身份的登记方式](cli.zh-CN.md#一条命令使用多个-agent-身份)

### 在新终端或 AI 会话使用客户端

`local-hd`、`local-mpc` 和 `owner` 会生成 `$LAB/clients/wallet-cli`，调用安装时的 Node 24，并只为该命令设置本次部署的 XDG 配置和数据目录。向导尝试创建 `~/.local/bin/wallet-cli` 链接，保留已有同名命令，不改 Shell 启动文件。该链接在 PATH 中生效时，新会话直接运行 `wallet-cli agent status`。有多套部署或 PATH 不包含该目录时，用 `"$LAB/clients/wallet-cli" agent status` 指定部署。使用 `wallet-owner` 前仍需执行 `source "$LAB/env.sh"`。

已安装客户端的向导目录可单独补装入口。更换 Node 安装路径后，也可先启用新的 Node 24 再执行同一命令。

```sh
python3 -B examples/docker-sepolia/setup.py launcher --dir "$LAB"
```

### 中断后续办

中断后用原角色、原目录重新运行。实例启动所需的口令在该端交互输入，重新启动同一数据卷时再次输入。运行中可用 `docker logs CONTAINER` 查日志，用 `docker exec CONTAINER walletd config-check --config /etc/walletd/config.json` 从节点验证实际挂载的配置、RPC 链 ID 以及配置的 Peer TCP 端口。配对时再核对 Peer 身份。节点申请超时且节点操作者已经核实从未初始化时，在管理电脑运行 `python3 examples/docker-sepolia/setup.py prepare --renew-uninitialized A`，把原意图的新签名交给 A。已初始化的节点沿用原数据卷和公开连接文件。

每端都有自己的 `-data` 数据卷和 `-recovery` 恢复包卷。恢复包目录为 `/var/lib/walletd.recovery-packages`，由 `31001:31003` 持有，权限为 `0700`。手动部署也应独立挂载这个目录。向导会检查挂载和权限。卸载保留这些卷，确认擦除对应节点时才会移除向导管理的卷。

如果建钥时只有 A 收到 `CREATE1`，恢复 B 的连接后用原目录重进。向导续交 Owner 已签的同一任务，再核对两端的建钥回执。两端都已受理时，重进先查询原任务进度。若节点返回 `RECONCILING`，向导会补交一次原签名和逐端加密输入，让已保存候选分片的节点继续备份验证。只有两端提交回执一致，向导才进入绑定。

首个钱包保留原任务号和操作号。其他钱包按各自的创建请求分配独立编号。MPC 续办时核对任务号及钱包 ID，Local HD 沿用 A 返回的钱包 ID、备份时的钱包版本和原验证编号。请保留向导记录，避免把其他钱包的备份或绑定申请用于本次操作。

恢复包卷未挂载时，可能在 `KEYGEN_RUNNING` 后出现 `KEYGEN_FAILED`。先核对两端数据和配置都在原命名卷内，并确认旧容器可写层没有需要保留的恢复包。用 `docker stop` 停止对应的向导容器，保留原目录和卷，用相同角色及 `--dir` 重跑向导。原节点用各自的实例口令重新解封。不要执行 `purge` 或另建任务。

新建 Agent 时，向导在两遍口令一致后才创建身份，并用刚确认的口令立即解锁。已有身份处于锁定状态时，输入两遍原口令。若仍报 `IDENTITY_UNLOCK_FAILED`，请检查所选 Profile 和该身份的原口令。向导会复用已解锁的本机 Agent。签名进程在关闭终端后仍可用，直到执行 `wallet-cli agent lock` 或进程退出。能访问签名 Socket 的同账户程序也能使用该身份。W1 分片解锁和 Owner 策略仍各有到期时间。

绑定时仔细核对生成的策略文件。若等待 Agent 证明时退出，重进会沿用有效草稿的申请号。若 B 已安装而向导尚未保存结果，重进会按原申请补取安装回执，再从 A 查询 W1 的策略和额度。完成后，换终端可运行 `wallet-cli agent status --json` 或 `wallet-cli wallet show --wallet W1 --json` 查看本机签名身份或各节点的钱包状态。Local HD 请将 W1 换成向导显示的钱包 ID。

节点自检的 `RPC_DNS_FAILED` 表示应在报告该错误的 A 或 B 检查 RPC 域名解析；`RPC_TLS_FAILED` 表示检查该端访问的证书、主机名和受信 CA。两处都读取本端的 `evm_rpc_profiles`。Agent 的 `wallet-cli config check --chain sepolia --json` 检查管理电脑自己的 `chains.sepolia.rpcUrl`。链 ID 不符会单独报告 `RPC_CHAIN_MISMATCH`。

## 按本机角色清理

预览先列出可卸载、永久擦除和保留的数量，再按角色列出具体资源。终端里的 `./` 相对于清单标明的部署目录。外部路径始终完整显示。加 `--verbose` 可显示所有绝对路径和逐项移除记录。默认执行时按批次报告进度，原有的确认步骤保持不变。

在部署所在机器的仓库根目录运行。默认只读预览。清理脚本使用英文提示，`Remove` 表示计划移除，`Keep` 表示保留，`Purge only` 表示仅在擦除时移除。A、B 各在一台服务器时，在各自服务器上分别选择 `a` 和 `b`。Owner 和 Agent 在另一台电脑时，在那台电脑选择对应角色。同一台机器可一次选择多个角色。

```sh
# 现有手动部署：查看这台机器上的钱包资源和容器间共享的挂载
python3 examples/docker-sepolia/cleanup.py list --manual

# 向导部署：使用当时传给 setup.py 的同一目录，预览本机 A 和 B 的卸载范围
python3 examples/docker-sepolia/cleanup.py uninstall --dir /path/to/deployment --roles a b

# 只查看 S 的容器、配置和恢复包卷
python3 -B examples/docker-sepolia/cleanup.py list --dir "$LAB" --roles s

# Agent 在 Docker 里：预览单独卸载 Agent
python3 examples/docker-sepolia/cleanup.py uninstall --manual --roles agent --docker-only

# Owner 在另一台机器：仅查看本机客户端，不需要安装 Docker
python3 examples/docker-sepolia/cleanup.py list --roles owner --host-only
```

| 操作 | 会处理的资源 |
| --- | --- |
| `list` | 显示机器、Docker 端点、容器、已识别的卷、客户端程序和本机数据。 |
| `uninstall` | 停止并移除选中的容器、卸载选中的 npm 包。卸载本机 Agent 时，一并移除本部署未被修改的启动脚本和仍指向它的用户命令链接。容器内未挂载的可写层会随容器移除，节点和客户端的持久化卷继续保留。 |
| `purge` | 另行确认后移除已核实的卷、向导创建且已无其他使用者的网络、对应角色已知的凭据、数据库、配置及向导检查点。 |

`uninstall`、`purge` 都先打印计划。看完清单后，在**同一条命令末尾加上 `--apply`**，并按终端提示输入确认文字。执行时必须明确给出 `--roles`。擦除前，先核对未决付款、钱包及身份备份能否恢复，并退出相关客户端；本机 Agent 若仍解锁，请在它原来的环境运行 `wallet-cli agent lock`。想保留旧钱包用于现场调查时，选卸载或停机即可。

**多身份部署。** 预览时逐个核对 Profile 和目录。卸载或擦除 Agent 前，逐个执行 `wallet-cli --profile NAME agent lock`。卸载保留清单和数据。擦除会移除清单、原身份和本部署新建的身份文件及请求库。`--data-home` 登记的外部身份数据和额外指定的配置目录保留。若外部身份共用本部署的连接配置或证书，擦除前请先安排独立连接。

**追加钱包记录。** `list` 会列出本部署 `wallets/<profile>/` 下可核实的创建进度、策略和绑定回执。普通卸载保留这些文件。擦除 Owner 时，清理脚本只处理具有匹配创建请求的目录中的已知文件，保留手动备份、其他文件和符号链接。擦除 Agent 时仍按 Profile 清单处理身份。清理范围按角色覆盖本部署的所有钱包，不能用来删除某一个钱包。

**备份节点。** S 是独立角色。`--roles a b` 保留 S 和它的恢复包卷。`uninstall --roles s` 保留持久化卷，可用 `restart-s` 恢复服务。`purge --roles s` 会列出向导管理的 S 恢复包卷，擦除后已登记的 A、B 无法再从原 S 回读。清理 Owner 时会列出 S 的公开登记文件和钱包备份位置记录。清理脚本不搜索或删除另行导出的离线密钥包。

**手动安装的路径。** 默认查找 `walletd-a`、`walletd-b`、`walletd-s`、`wallet-agent`。可通过 `--container s=NAME` 等选项指定其他名字。脚本核对容器的挂载目标，未识别的布局会在清单中说明。Agent 借用的 A 数据卷只属于节点，在其他容器（含已停止的容器）仍引用时保留。宿主机绑定挂载默认只展示。要一并擦除手动节点实际挂载的配置或 TLS 文件，可在 `purge` 时加 `--bind-root /path/to/dedicated-node-config`，只处理该目录中核对过的文件。自定义绑定的数据目录、源码挂载、导出的备份、Docker 镜像和未知文件留存。

**客户端和共享身份。** `--docker-only` 限定容器资源，`--host-only` 限定本机客户端。向导安装的客户端按其独立 npm prefix 和 XDG 记录定位；旧向导读取 `env.sh` 中的 XDG 路径。手动安装请先进入原 Node/XDG 环境。npm 全局安装可按包卸载；专用 prefix 安装可传 `--npm-prefix /path/to/prefix`。若多个部署使用同一 XDG 身份，擦除该身份会影响所有使用方。脚本只删除识别的文件，保留目录内其他内容。

向导首次创建 Owner 的节点登记文件时，会记录内容的 SHA-256，以及文件系统返回的设备号、inode 和变更时间。擦除 Owner 时，脚本会核对创建记录、节点身份和当前文件。例如，移走原来的 `A.json` 后用相同参数重新登记，旧部署会保留新建的 `A.json`。沿用已有登记、从备份还原、修改过连接配置或权限，以及旧版向导只有内容摘要或缺少创建记录的文件，也会保留。

**卸载后再擦除。** 实际卸载前，在 `--dir` 中登记所选容器的卷和节点挂载文件，供下次核对。手动部署未指定时，记录位置也是 `~/.local/share/agent-wallet-sepolia-setup`。再次运行时沿用同一目录、容器映射和本机 Docker 引擎。先前已自行删除容器、又没有向导标签或卸载记录的卷，需要另行核实归属。新装向导会给节点卷和网络写部署标签。
