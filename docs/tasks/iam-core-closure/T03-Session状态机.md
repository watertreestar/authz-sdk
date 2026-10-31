> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T03 Session 状态机

## 验收标准

- 支持创建、轮换、触碰、单个撤销、按主体撤销和应用 SessionEffect。
- 轮换建立父子链并撤销旧 Session。
- 状态不包含 Cookie 或 Token 明文，ID 由宿主生成。

## 实现

`authn/session.Machine` 返回新状态与统一审计事件；`SnapshotStore` 适配现有 SessionAuthenticator。
