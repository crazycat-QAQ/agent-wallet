# EVM 互操作语料 v1

2026-10-28，固定独立参考工具 **ethers 6.17.0**，本地运行 Node.js 22.23.1 / npm 10.9.8。首次对照使用 Go 1.26.10 / Geth v1.17.7，当前 walletd 工具链与依赖见 [go.mod](../../../../../../go.mod)；这里的 npm 项目仅用于公开测试向量，不是 CLI 或 Go 的生产依赖。所有助记词、Passphrase 和私钥都是公开测试数据，禁止用于资金。

## 来源与可复核性

- [固定 ethers 标签](https://github.com/ethers-io/ethers.js/tree/v6.17.0)、[官方 Transaction API](https://docs.ethers.org/v6/api/transaction/)、[HD Wallet API](https://docs.ethers.org/v6/api/wallet/)。实际 API 行为以安装的固定版本为准。
- 官方 npm tarball：`https://registry.npmjs.org/ethers/-/ethers-6.17.0.tgz`；SHA-512 integrity 为 `sha512-BpyrpIPJ3ydEVow8zGaz1DuPS7YU8DcWxuBnY9a0UA/lvAPwrMr+EPXsfrul628SRaekPNeIM4UFh/91GWZang==`，已与 tag/package metadata 核对。
- reference/package-lock.json 锁定 ethers 及 8 个间接包，临时目录 `npm ci --ignore-scripts` 校验 tarball 完整性，安装/audit 报告已知告警 0。原许可证声明保存在 [THIRD_PARTY_NOTICES](reference/THIRD_PARTY_NOTICES.txt)，其中 tslib 为 0BSD，其余 8 个包为 MIT。没有复制第三方 JS 实现或把 node_modules 纳入仓库。
- manifest.json 固定输入/答案、npm 清单/锁和两个只读检查脚本的 SHA-256。检查不写回或自动更新答案，旧 Plan/签名/交易向量不改动。

reference_verify.mjs 使用未连接 Provider 的 HDNodeWallet，派生压缩公钥/地址，固定 ABI 生成 ERC20 transfer；其余受信调用保持任意有界 Data。ethers 计算九字段 unsignedSerialized/Signing Digest、R/S/yParity、Raw Signed Transaction、Sender 与 TxHash，再重新解码核对。整个检查离线，没有 RPC/广播。

reference_verify.py 用既有独立 Python PBKDF2/BIP-32/点运算/RFC6979/恢复/RLP/Keccak 再算同一份 ethers 答案；默认 CI 的 `make vectors-check` 只需要 Go/Python，不下载或运行 npm。Go 对全部 12 组执行公共 Profile/能力检查→明确 Typed Intent→语义 Plan/CBOR→摘要→公开签名适配→组装→输出，并逐字节比较固定答案。

## 覆盖与限制

12 组包含三类真实钱包对照、不同 Chain ID、超过 uint64 的 Chain ID、uint256 最大链/Value/Token Amount、零值、空/短/任意方法/64 KiB Data、RLP 数值边界、自定义 HD Path 和非空 BIP-39 Passphrase。ethers 的 Nonce API 使用 JS Number，因此本语料最大 Nonce 为 2^53-1；Go/既有 Python 向量继续覆盖 2^64-2，不声称外部工具覆盖其不能表达的范围。

ethers 的 unsignedSerialized 是九字段签名前像，区别于带零 V/R/S 的 [SDK 未签名存储编码](../eip1559-unsigned-v1/README.md)；这里核对摘要及完整已签名编码，不把两种字节当作相同对象。

前三组 runtime-native/runtime-erc20/runtime-trusted 使用[加密钱包签名测试](../../../../../application/keyruntime/evm_signature_test.go)中的公开参数，核对 Go 签名、输出字节和 TxHash 是否与 ethers 一致。该测试对激活、审批及 Gate 使用测试替身，验证范围不含生产交易 API 和授权账本。其余适配器用例使用公开的 Source 测试输入，不验证数据库登记或授权。

测试网发布复核时，独立工具保留 ethers 6.17.0，将根项目的 ws 固定到 8.23.0。两份 npm 清单的来源摘要随之更新。十二组交易向量沿用原文件。

## 复核命令

```sh
# 从仓库根目录执行；默认全离线。
make vectors-check

# 可选：安装固定独立工具到临时目录，再离线复核。
mkdir -p /tmp/walletd-evm-reference
cp walletd/internal/adapters/chain/evm/testdata/interop-v1/reference/package.json /tmp/walletd-evm-reference/
cp walletd/internal/adapters/chain/evm/testdata/interop-v1/reference/package-lock.json /tmp/walletd-evm-reference/
npm ci --prefix /tmp/walletd-evm-reference --ignore-scripts --no-fund
make evm-reference-check EVM_REFERENCE_RUNTIME=/tmp/walletd-evm-reference
```

[互操作测试](../../interop_test.go)离线核对固定答案，不执行链上交易、估计实际 Gas 或验证合约业务结果。只读 RPC 和链上证据另见 [RPC 测试](../../rpc_test.go)和[回执验证测试](../../chain_evidence_test.go)。
