# Policy Manifest 公开测试输入

仅测试使用，加载仓库唯一的 [Policy Manifest v1](../../../protocol/testdata/policy-manifest-v1/README.md) 语料。期望 CBOR/Hash/签名由独立 Python/OpenSSL 产生；此包只将 JSON 输入构造成项目 Domain，不调用生产 Codec 来计算期望值。

整数以十进制字符串加载，公开字节为 hex。Owner/Agent 私钥种子仅为 RFC 8032 已公开测试材料。生产代码禁止导入 tests，架构守卫持续检查该边界。
