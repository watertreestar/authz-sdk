# T06：退出、踢下线与全端版本屏障

已提供 `PlanRevokeSession`、`PlanRevokeGroup`、`PlanRevokeApp`、`PlanRevokeOthers`、`PlanRevokeAllOthers`、`PlanRevokeSubject`、`ValidateRevokePlan` 和 `CommitRevocation`。不启动管理/退出 Endpoint，不实现数据库，不替宿主做实际管理员授权或 MFA。

## 显式范围

- Session：必须同时指定 AppID 与 SessionID。未知或 App 不匹配拒绝，空字段不能扩大为全端撤销。
- Group：必须同时指定 AppID 与可信 PlatformClass；仅作用于该应用的平台组。
- App（`revoke_app`）：必须指定合法 AppID，撤销目标主体在该应用下的全部活跃 Session、关联 Refresh Family 与 Token（不区分 ClientID 或 PlatformClass），保留其他应用的会话；不推进全账号 `AuthVersion`、不冻结账号。
- Others（`revoke_others`）：指定 AppID 与 KeepSessionID，保留有效的当前会话，原子撤销本应用其他会话；额外守卫保留会话的 ClientPolicy 和提交时 ReadGuard。见 [会话管理](../docs/security/会话管理终端查询与记住我.md)。
- AllOthers（`revoke_all_others`）：指定当前有效会话的 AppID 与 KeepSessionID，通过 `ReadGuard` 与 `ClientPolicy` 版本守卫保留该会话，原子撤销该主体其余所有应用的全部会话；不推进 `AuthVersion`、不冻结账号。适用于“退出其他所有终端但保持当前会话在线”的场景；若改密/风险处置要求当前端一并强制重登，应使用 `PlanRevokeSubject`。
- Subject（`revoke_subject`）：作用于完整 `(issuer, tenant, internal subject)` 命名空间的所有应用，原子提升 AccountVersion 和 AuthVersion。不是跨组织/跨 issuer 的全局退出。
- Subject 的 Freeze 可以禁用账号；撤销命令不能重新启用账号。密码重置可将本计划与宿主密码凭证变更置于同一个实际事务中，但本 API 不直接修改密码。

Session/Group 重复撤销不再次产生业务撤销事件。Subject 的同 OperationID 重试幂等；新 OperationID 是新命令，会再推进版本屏障，以覆盖期间发生的新登录。

## 操作者授权

`RevocationAuthority` 由宿主完成身份认证、管理权限/所有权、必要 Step-up 后加载，绝不能从请求 JSON 构造。Self 仅允许 Actor 与 Target 内部身份相同；Manage 允许同租户、同 issuer 的授权管理，默认禁止跨租户。

Authority 包含 ID、Version、Actor、Target、权能及 ExpiresAt。计划包含 `revocation_authority` 版本守卫和到期条件。宿主须在原子提交中再次校验这些事实，**即使重复操作已成功，也必须重新检查当前操作者权限和期限**。无实际授权存储的宿主也需提供等价可原子验证的短时内部授权记录，不能仅相信一个客户端自报的布尔值。

被撤销的目标 Session 不要求仍活跃；否则已超时、冻结账号的清理会无法执行。Others 命令要求被保留的会话有效；其他命令没有该要求。操作者授权始终必须有效。

## 提交边界

宿主接收 SDK 可信规划器生成的 Plan，在一个事务内比较账号、整份 Session/Family/Token 状态、Authority、并发组守卫：

1. 所有选中 Session 与真实 Refresh Family 撤销；根元数据和关联 Access/Refresh 跟踪同步撤销。
2. 受影响组版本推进；当前完整用户命名空间实现保守推进全部已有组，避免用单一 App 规则遗漏其他应用。
3. Subject 命令同步保存 `Changes.AccountSecurity`，账号版本和认证版本精确递增。后续登录/刷新对同一账号版本执行 CAS，不允许扫描完成后旧版本新登录插入。
4. 状态、审计、Outbox 和操作结果全有或全无提交。通知未交付不影响本地撤销。
5. 同 Scope+OperationID+Fingerprint 已成功时返回 Replayed 回执，不重新施加修改。不同 Fingerprint 拒绝。`CommitRevocation` 不返回秘密，可以接受经宿主验证的成功重放结果。

Authority 和账号版本由宿主权威存储决定。SDK 的 Plan/Validator 不是用于接收恶意客户端计划的边界。多个独立 CAS 或仅异步发送撤销消息不能实现立即失效。

成功撤销提交之后开始的新在线判定必须拒绝。已经通过中间件的在途请求不会自动取消；支付等需要在业务提交时原子比较 Evaluation 栅栏。测试明确区分这些保证。

## OIDC/Logout 衔接

`LocalLogoutAdapter` 实现 `oidc.LogoutCommitter`，可传入 `LogoutService.Complete`。它只接受 `logout.Planner` 的精确本地 `revoke_session + revoke_tokens` 对，复核 tenant/account/app/session 后转成完整撤销计划，包含真实 Family，不止 Token 副本。

适配器不接受额外外部效果、扩大范围或部分退出结果。Tenant/Global/IdP 退出不自动映射到它；由宿主显式调用 Subject 计划并通过 Outbox 编排远端效果。Snapshot/Authority 应在完成真实 Hint 验证后加载。提交失败时 OIDC Complete 不返回成功跳转。

## 测试与限制

- `revoke_test.go`：范围/权限/时效拒绝、Manager、幂等、回滚、未知结果、冻结、平台隔离、真实 Family 撤销、Logout 适配。
- `revoke_race_test.go`：Session 撤销与刷新、Subject 屏障与新登录两种先后顺序；冲突后重载覆盖新增 Token/Session。
- `revoke_online_test.go`：真实 JWT 在线校验在提交后拒绝，以及在途请求栅栏边界。

内存宿主只是可执行契约示例；真实数据库、多节点和账号/凭证跨聚合原子性仍需宿主验收。跨 issuer/租户全局账号退出、远端 IdP 完整退出不在此阶段范围。
