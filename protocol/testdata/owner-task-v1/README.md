# Owner 任务互操作向量

`reference_verify.py` 独立核对历史 v1、protected 和 sealed 三种规范 CBOR 正文及摘要。`hpke-vector.json` 包含同一个 CREATE1 的两端收件信息、HPKE info、密文、公开测试明文和任务摘要。可运行 `node hpke_reference.mjs` 作只读校验；Go 测试直接解密两端向量并核对身份。固定的临时私钥仅属于测试，生产每次加密使用独立安全随机数。
