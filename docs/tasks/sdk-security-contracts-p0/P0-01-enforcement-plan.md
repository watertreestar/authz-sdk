# P0-01 Typed EnforcementPlan

状态：已完成（2026-11-01）

## 目标

把 `EffectModify` 携带的通用 `[]Constraint` 转换成只读、强类型、可由 Repository 强制执行的 `EnforcementPlan`。

## SDK 交付

- Tenant/Project 唯一边界与冲突检测。
- Attribute Filter 的强类型表示和 AND 语义。
- Field Allow 交集、Field Deny 并集、Limit 最小值。
- 未知约束默认失败关闭；显式扩展约束保留为不可变扩展项。
- `Decision` 到 Plan 的严格转换。
- `net/http` context 传递 Plan；Modify 缺少执行器时阻断请求。
- 新的 Plan 执行接口，同时保留旧 `ConstraintApplier` 兼容入口。

## 宿主职责

- 把 Plan 转换成 SQL、ORM、搜索条件或下游 API 参数。
- 在 Repository 和响应字段裁剪中实际执行全部约束。
- 对具体执行适配器进行集成测试。

## 验收

- [x] 类型与转换器完成：`authz.EnforcementPlan`、`AttributeFilterPlan`、Clone/Validate/Build。
- [x] 冲突、未知类型、空 Modify 失败关闭。
- [x] `EnforcementPlanApplier`、`net/http`/Gin 入口和隔离 context 完成。
- [x] 旧 `ConstraintApplier` 继续可用，作为迁移兼容入口。
- [x] 单元测试和全量验证通过。
