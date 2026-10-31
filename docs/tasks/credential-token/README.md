> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# 凭证与 Token 实现任务

任务按依赖顺序执行：

| 任务 | 范围 | 状态 |
|---|---|---|
| T01 | 通用凭证模型和状态机 | 已完成 |
| T02 | Argon2id 密码校验 | 已完成 |
| T03 | API Key 和 Client Secret | 已完成 |
| T04 | Keyring 和非对称 JWT | 已完成 |
| T05 | Refresh Token Family | 已完成 |
| T06 | 集成审查和验收 | 已完成 |

所有任务均保持纯 SDK 边界，不允许明文进入状态/事件，覆盖安全失败路径，并通过格式化、单测、Race、Vet 和覆盖率验证。

验收证据见[凭证与 Token 实现审查](../../security/implementation-review.md)。
