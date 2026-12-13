# Canonical 向量位置

Canonical Message、初始化和正常轮换向量保存在仓库级[共享 v1 目录](../../../../../protocol/testdata/v1/README.md)。Go 与 TypeScript 测试直接读取共享答案，本目录不再保留这些 JSON 或脚本的副本。

在仓库根运行 `make vectors-check`；独立脚本入口为 `python3 -B protocol/testdata/v1/reference/verify.py`。大整数、Hash 前缀、合成/真实签名与拒绝阶段规则见共享说明。
