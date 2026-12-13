# Contract call v1：独立 ABI 语料

2026-10-27。本目录只保存公开数学输入/答案，不涉及真实资产。`vectors.json` 的 8 组 transfer Calldata 按固定 Selector、地址左补零及 uint256 大端 32 字节分别构造，不调用 Geth/Go/生产组件。覆盖显式零、普通值、6 位精度示例、超过 JSON 精确整数/uint64 的数量、uint256 最大值与前导零地址。

规范来源：[ERC-20 transfer](https://eips.ethereum.org/EIPS/eip-20#transfer)、[Solidity ABI Selector/参数编码](https://docs.soliditylang.org/en/latest/abi-spec.html#function-selector)。transfer 的签名为 `transfer(address,uint256)`，4 字节 Selector 为 a9059cbb，后接两个 32 字节静态参数。测试另用固定 Geth ABI/Keccak 核对该签名，不把 SDK 自身往返作为独立答案。零 Token 数量可表达，是否允许付款仍由业务决定。

`reference_verify.py` 仅用 Python 标准库只读核对上述字节布局，不写回 fixture、不依赖安装额外包；已加入 make vectors-check。历史 Plan v1 的 ERC20/Trusted 三类 Data 答案仍从原 corpus 读取，不复制到本目录。生产 ABI 编解码由 Geth 完成，参考脚本不作为生产实现。

[受信合约调用](../../trusted_contract_call.go)保留有长度限制的任意 Data。编码器不要求 ABI，也不负责方法白名单授权。这里的向量只验证外层交易，不推断合约内部的 Token 转移或 Allowance 变化。见[合约调用和 ERC-20 编解码测试](../../contract_calls_test.go)。
