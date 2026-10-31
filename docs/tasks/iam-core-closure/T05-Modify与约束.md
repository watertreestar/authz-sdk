> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T05 Modify 与约束

## 验收标准

- Tenant Policy 支持 EffectModify，且 Modify 必须携带合法约束。
- 约束支持规范化、验证和 AND 合并。
- Subject/Actor 约束冲突时拒绝。

## 实现

`authz/constraint.go` 提供构造器和合并规则；`tenant.Evaluator` 与 `AuthorizationPipeline` 统一返回约束；数据访问仍由宿主执行。
