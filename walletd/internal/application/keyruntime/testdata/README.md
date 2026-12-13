# 身份 Proof / Replay 向量位置

第四章第 13 项将 ProofHash、Replay Caller/RequestHash 与参考脚本原样迁入[共享 v1 目录](../../../../../protocol/testdata/v1/README.md)。Application 测试直接读取共享文件，避免与未来 TypeScript 维护两份答案。

在仓库根运行 `make vectors-check`，或单独运行 `protocol/testdata/v1/reference/` 下的 authentication_reference.py / replay_reference.py。旧目录不保留 JSON/脚本副本。
