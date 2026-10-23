# T03：API Key 和 Client Secret

- [x] 生成包含 Public ID 和 32 字节随机 Secret 的前缀格式；
- [x] 只保存并验证带密钥的 HMAC 摘要；
- [x] 实现 API Key 和 Client Credential 适配器；
- [x] 测试生命周期、过期、篡改、查询和脱敏。

验收标准：明文只返回一次，不进入记录、事件或错误；适配器不执行持久化。
