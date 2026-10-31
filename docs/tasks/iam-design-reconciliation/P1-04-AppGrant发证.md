> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# P1-04 AppGrant 发证

- [x] Active AppGrant 约束 Provider/Consumer、Permission、Audience 和客户端身份。
- [x] Token TTL 不超过 Grant 剩余寿命。
- [x] 发证与 Token 使用阶段都对撤销、过期和越租户请求失败关闭；缺少 AppGrant 状态验证器时拒绝 Token。
- [x] 不引入超级租户或隐式授权。
