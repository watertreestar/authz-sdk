> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# IAM 核心闭环任务清单

本目录记录 2026-10-25 实施的七项任务。全部任务遵循纯 SDK 边界：无 HTTP Server、无存储写入、无秘密明文进入状态或事件。

| 任务 | 状态 | 主要交付 |
|---|---|---|
| T01 | 已完成 | Account、IdentityBinding、PasswordAuthenticator |
| T02 | 已完成 | ApplicationAuthPolicy 与防降级认证编排 |
| T03 | 已完成 | Session 生命周期状态机 |
| T04 | 已完成 | Delegation/RunAs 完整状态机 |
| T05 | 已完成 | EffectModify 与 Constraints |
| T06 | 已完成 | 统一审计事件 |
| T07 | 已完成 | 稳定错误码、映射和全量验收 |
