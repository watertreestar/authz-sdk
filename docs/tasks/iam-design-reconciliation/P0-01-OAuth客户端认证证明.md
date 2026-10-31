> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# P0-01 OAuth 客户端认证证明

- [x] Confidential Client 必须消费可信验证器结果，不能信任方法枚举。
- [x] Public Client 保持 PKCE S256 路径。
- [x] 旧 Confidential 入口失败关闭并提供迁移说明。
- [x] 覆盖错误 Client、伪造方法、验证失败、过期证明和成功兑换。
- [x] Secret、Assertion、证书材料不进入状态或审计。
