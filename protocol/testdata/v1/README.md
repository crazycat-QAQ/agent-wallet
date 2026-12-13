# Canonical v1 共用向量

本目录是 Go 与 TypeScript 共用的公开测试输入和参考答案。最初迁入的六份 JSON 保持原始 SHA-256 指纹，适配器和应用层目录不再保存副本。Go 测试从仓库源树读取这些文件，通过独立 Go 编解码与 Python/OpenSSL 交叉验证。walletd 不打包公开测试 seed。客户端用例见 [Agent 身份测试](../../../cli/agent/tests/identity.test.mjs)和 [Owner 初始化测试](../../../cli/owner/tests/bootstrap.test.mjs)。

## 数据集与连接关系

| 文件 | 内容和用途 |
| --- | --- |
| [canonical_messages_v1.json](./canonical_messages_v1.json) | 14 组 Agent/Owner/Recovery/Peer 输入、Message/Signed CBOR、SigningHash；另有 6 个 Domain sentinel |
| [ed25519_v1.json](./ed25519_v1.json) | 3 组 RFC 8032 公开测试 seed/公钥/KeyID/原始签名，以及 14 组 Python/OpenSSL 真实消息签名 |
| [instance_init_v1.json](./instance_init_v1.json) | local/policy × test/production 的 4 组初始化 Body CBOR/Hash |
| [credential_rotation_v1.json](./credential_rotation_v1.json) | Owner/Agent/Device/Statement/Resolve 的 5 组 Body CBOR/Hash；Statement 含旧、新 Device 两份签名 |
| [authenticated_proofs_v1.json](./authenticated_proofs_v1.json) | 与 ed25519.messages 按 name/kind 对应的 14 组完整 ProofHash |
| [replay_bindings_v1.json](./replay_bindings_v1.json) | 6 组重放主体 CallerID 和稳定 RequestHash |
| [body_inputs_v1.json](./body_inputs_v1.json) | 9 组明确 Body 输入，通过 expectedFile/expectedIndex 连接上述初始化/轮换答案，SDK 无须抄 Go 测试里的常量 |
| [rejection_vectors_v1.json](./rejection_vectors_v1.json) | 104 组拒绝样例，明确区分 decode、verify、key 阶段 |
| [manifest_v1.json](./manifest_v1.json) | 八份数据文件的 SHA-256、历史文件标记、消息家族及 Hash/签名模式说明；不包含自身校验值 |

canonical_messages 的 Signature 是公开 `00..3f` 合成字节，只用于封套格式。真实签名在 ed25519 文件：它沿用同名输入，但 Header.KeyID 替换为对应 RFC 公钥的真实 KeyID，因此 CBOR 和 SigningHash 也不同。Agent 使用 RFC TEST 1，Owner/Recovery 使用 TEST 2，Device 使用 TEST 3。ProofHash 必须接真实 ed25519 封套，不能接同名的合成封套。

样例 BodyHash 是公开合成承诺；向量不证明实际业务 Body、权限或当前时效有效。固定消息时间不随当前时钟更新，测试编码和数学验签时不要额外套用实时过期检查。Audit/Policy 只有 Domain sentinel，sentinel `{1:0}` 不是合法应用消息，不表示已提供 Audit/Manifest Schema。

## 二进制与整数规则

```text
SigningHash = SHA-256(ASCII(domain) || CanonicalCBOR(Message))
BodyHash    = SHA-256(ASCII(typedBodyDomain) || CanonicalCBOR(Body))
ProofHash   = SHA-256(ASCII("agent-wallet/authenticated-proof/v1") || NUL
                     || ASCII(messageDomain) || NUL || CanonicalCBOR(SignedEnvelope))
KeyID       = SHA-256(ASCII("agent-wallet/ed25519-key-id/v1") || NUL || publicKeyBytes)
```

Message/Body Hash 前缀没有 NUL；ProofHash/KeyID 有明确 NUL。Hash 使用原始字节，不能 Hash 十六进制文本。普通 Ed25519 签署 32 字节 SigningHash，不能替换为 Ed25519ph/ctx；Signature 不进入自身的 SigningHash，必须进入完整 ProofHash。

CBOR 使用固定编号的整数 Map Key、RFC 8949 length-first 顺序、最短整数/长度和明确空字段；拒绝 float、Tag、重复/未知字段、非法 UTF-8、非规范顺序和尾随对象。合法输入经 Encode→Decode→Encode 必须字节完全相同。消息计数上限与 uint64 原语上限分别检查，不把可解析 uint64 都当作合法凭证版本。

canonical_messages 中协议整数、body_inputs 中代数/CAS/绑定版本及 expectedIndex 都是十进制字符串，加载后使用 uint64/BigInt。不要经过 JavaScript Number，已有 `9007199254740993` 和最大允许计数的样例。历史 JSON 的 formatVersion/version、keyIndex 及 replay_bindings.credential 保留原有小整数表示（credential 仅为 1/2），不改变原文件；metadata 数字不是 HTTP/CBOR 协议格式。二进制使用小写 hex，读取后恢复 bytes。

TypeScript 可以按下面的方式读取序号和原始字节。

```ts
const sequence = BigInt(vector.input.replay.sequence);
const wire = Buffer.from(vector.signedCborHex, "hex");
// sequence 作为 CBOR unsigned integer，wire 作为原始 bytes 使用。
// 对比完整 bytes、SigningHash、真实 Signature 和 ProofHash。
```

## Body 输入契约

每个输入含 name/kind/expectedFile/expectedIndex/input。expectedIndex 是答案文件中 vectors 数组的下标；初始化答案本身就是顶层数组。轮换的 kind 必须与答案 name 相等，每个答案恰好被引用一次。

- init：instanceId、operationId、nodeRole、environment、ownerPublicKeyHex；协议固定 Owner 初代 1。
- owner：instanceId、operationId、expectedCredentialVersion、expectedRecordVersion、publicKeyHex。
- agent：owner 的同类字段，加 walletId、agentId、expectedBindingVersion、scopes；scopes 按字典序排列。新凭证代数和 Binding 都是旧值 +1。
- device：instanceId、operationId、deviceId、expectedCredentialVersion、expectedRecordVersion。
- statement：device 字段，加 previousPublicKeyHex、publicKeyHex、ownerCommandHashHex。
- resolution：instanceId、operationId、targetWalletId、targetOperationId、principalKind、bodyHashHex。

各 kind 只允许上述字段。这里只固定已经存在的 Body Encode/Hash 合约，没有给生产 Port 增加任意对象或任意 Domain 的接口。

## 拒绝阶段

| stage | 样例数量 | 断言 |
| --- | --- | --- |
| decode | 84 | 四类公开 Decoder 拒绝，并返回零消息；canonical=true 只表示合法的 CBOR 子集，仍可违反消息 Schema |
| verify | 16 | CBOR/消息结构解码成功；篡改签名/BodyHash、非规范 S、错误公钥必须验签失败 |
| key | 4 | 短公钥、零点编码、单位元、非规范点编码在严格公钥准入时拒绝 |

canonical=false 包括重复/无序 Map、非最短整数键、不定长、Tag、浮点、非法 UTF-8、尾随和截断；canonical=true 的解码失败包含未知/缺失/null 字段、短/零签名、计数为零/越界/错误类型、错误 Domain 和算法。不同语言错误文本不要求相同，但必须在对应阶段拒绝，不能把未经验证的部分消息交给业务层。

## 只读核对与维护

```sh
# 仓库根；使用工程锁定的 Go 工具链、Python 3、支持 Ed25519 的 OpenSSL
make vectors-check

# 单独运行独立 Python/OpenSSL 路径，可从任意工作目录以脚本绝对路径启动
python3 -B protocol/testdata/v1/reference/verify.py
```

`make check` 自动执行全部 Go 核对，CI 另执行 vectors-check。Go 的 reference_cbor_test.go 只在测试中使用标准库，独立实现本语料使用的 uint/text/bytes/bool/null/array/uint-key Map 子集；从 JSON 输入构造独立 Map、编码至冻结字节、解析冻结字节再核对字段，与生产 Codec 往返交叉检查。真实封套还由此路径重算 SigningHash/ProofHash 并使用标准库验签；不是通过被测 Codec 自动产生期望值。

reference/ 中旧六套参考脚本只修改了文件位置，仍从独立 Python CBOR/hashlib/OpenSSL 计算原有答案。所有 seed 都来自公开 RFC 测试材料，不能用于真实身份。OpenSSL 仅是离线测试依赖，不进入生产程序；临时 PKCS#8 文件只装这些公开测试 seed，并随临时目录清理。

正常核对不写数据。脚本的 --write 只用于明确评审后的维护，不能让不兼容改动通过。shared_reference.py 固定校验六份历史文件的原指纹，--write 也不改旧答案；只生成新增输入、拒绝样例和 manifest。已有 v1 字段/域/算法变化应建立新版本目录。Go 测试依赖正常仓库布局；单独复制测试二进制时需一并保留源树/向量目录。
