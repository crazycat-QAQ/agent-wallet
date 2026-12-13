# Ed25519 向量位置

三组公开 RFC 测试 Key、14 组真实签名及参考脚本保存在仓库级[共享 v1 目录](../../../../../protocol/testdata/v1/README.md)。公开测试 seed 不用于生产身份，生产程序不打包这些数据。

独立签名核对入口：`python3 -B protocol/testdata/v1/reference/ed25519_reference.py`，仓库根 `make vectors-check` 同时核对全部共享数据。OpenSSL 的空输入限制仍由 Go 的 RFC TEST 1 已知答案测试补足，14 组协议摘要签名均交叉验证。
