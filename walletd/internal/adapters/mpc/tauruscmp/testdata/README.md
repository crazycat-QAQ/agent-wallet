# 公开测试材料

`public-primes.json` 取自固定 Taurus 官方仓库的 Paillier/Pedersen 单元测试。两端的私有测试标量由公开多项式 `f(x)=7+3x` 给出。此处所有数字均公开，只用于测试。生产 Keygen 从上游密码学随机源采样。

`v0.7.0-alpha/config-a.cbor`、`config-b.cbor` 是使用标签 `v0.7.0-alpha-2025-01-28` 的 Config.MarshalBinary 对这两份公开样本的原始输出。SHA-256 依次为 `98deb8b18680e5df7c8aa5e1f51e69c7517458e5cc15d4acb99d087d1b0add0d`、`492beb9396c318c4386802a76f35de3daa97efcf46601703c0e605687d15e9e9`。回归测试核对当前写出的原生字节和恢复后的公开结果。产品外层格式单独绑定协议、固定提交、编码版本和本端归属。

`verify_fingerprint.py` 复用项目的独立测试曲线运算，计算两个公开测试分片对应的根公钥和公共配置 ID。[上游样本来源](https://github.com/taurushq-io/multi-party-sig/tree/d489e309bba491d9cfb565dee14d76900948e497/pkg)

`recovery-v1-a.bin` 由提交 8336fe5 的原始 Seal 实现生成，仅使用本目录公开素数与测试分片。CREATE1/W1、local、重复 ab 的 Session、时间 25、32 个 0x0b 字节的测试恢复密钥。用于逐版本验证完整 Config 还原。
