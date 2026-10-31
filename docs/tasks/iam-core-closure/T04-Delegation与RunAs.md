> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T04 Delegation 与 RunAs

## 验收标准

- Grant 支持申请、审批、激活和撤销。
- RunAs 支持开始、结束、父 Session、理由、有效 Scope 和资源范围。
- 禁止跨租户、越 Scope、越资源、过期或撤销的委托。
- 同时适配 Token Exchange 和逐请求授权校验。

## 实现

`delegation.Machine`、`delegation.Evaluate`、`delegation.Validator` 和旧 `appreg.Delegation` 投影完成闭环。
