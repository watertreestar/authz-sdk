> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T03：API Key 和 Client Secret

- [x] 生成包含 Public ID 和 32 字节随机 Secret 的前缀格式；
- [x] 只保存并验证带密钥的 HMAC 摘要；
- [x] 实现 API Key 和 Client Credential 适配器；
- [x] 测试生命周期、过期、篡改、查询和脱敏。

验收标准：明文只返回一次，不进入记录、事件或错误；适配器不执行持久化。
