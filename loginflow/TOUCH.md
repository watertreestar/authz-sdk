# T07：活动续活与条件 Touch

提供 `PlanTouch`、`ValidateTouchPlan`、`CommitTouch`。仅生成并提交活动更新，不提供后台任务、缓存节流或业务请求重试。

## 信任与活动分类

`TouchRequest.Activity` 来自服务端路由/业务准入规则，不能从客户端的 Header、`active=true` 或设备自报状态推导为可信事实。

- `InteractiveActivity`：认证、必要 Step-up、权限检查通过的前台交互；启用 SlidingExpiration 且 IdleTTL 大于零时可产生 Touch。
- `BackgroundActivity`：后台同步、轮询、Push 等，不写活动时间。
- `RefreshActivity`：不写活动时间。
- 未知分类拒绝。零值不是 Interactive。

`TouchSnapshot.State` 必须是权威一致完整命名空间，`Record` 是成功签发时持久化的 Access 记录投影，不是把请求 Claims 原样回填。`TouchRequest.Access` 来自真实 JWT 校验，PlanTouch 再次匹配凭证和当前生命周期；不能以该函数替代签名校验。

后台/刷新无写入返回 nil Plan，但仍检查所提供凭证/当前状态。调用方如不需要续活，可直接走原有只读验证入口。

## 调用顺序

```text
真实验证 JWT
  -> Step-up / 业务权限准入
  -> 宿主加载 TouchSnapshot 并确定 ActivityKind
  -> PlanTouch（可信当前时间）
  -> 如有 Plan：CommitTouch
  -> 只有成功后才进入不可逆业务 Handler
```

Touch 成功只表示合格交互通过准入，不要求业务操作最终成功。SDK 不会因后续业务失败回滚用户活动时间。业务请求的幂等与支付提交栅栏仍由宿主实现。

提交失败时停止业务执行，不能先执行转账再尝试 Touch；不得因迟到 Touch 失败自动重放业务。CommitTouch 不自动重试任何冲突、未知提交或成功重放回执。已提交但响应丢失需要查询操作结果/重新在线验证，历史成功不能被当作现在仍可访问的证明。

## 状态变化及守卫

只修改目标 Session 的 LastSeenAt、Session Record.Version、SessionRoot.Version 和 Session State.Version。AuthTime/AMR/Assurance、Scope/Audience、Session/Family 固定截止时间以及 Token 全部不变；不生成新 JWT。

计划包含 Account、ClientPolicy、整份 Sessions/Refresh/Tokens 版本守卫，且包含 TouchIntent：

- 精确 Binding；
- ObservedSessionVersion；
- 服务端 At；
- 原 Session、Family、Idle 截止时间。

ReadGuard.NotAfter 是这些截止时间与 Access.exp 的最小值。截止为排他条件，提交时恰好到期即拒绝。At 不得来自客户端，不能早于当前 LastSeenAt、不能晚于提交时间。

宿主在同一个原子提交中：

1. 比较所有版本和当前启用/AuthVersion/策略事实；
2. 确认 Session/Family/Token 仍有效、未撤销且提交时间未到原期限；不能先写 LastSeenAt 再用新期限验证；
3. 确认只有目标活动时间和必要版本变化，其他 Session/Family/Token 和认证证据不变；
4. 原子提交状态、Touch 审计和操作记录，成功后才进入业务 Handler。

核心 `session.Machine.Touch` 是通用底层状态转换，不会独自完成这些在线/期限检查，严格模式不得绕过本计划直接续活。

## 并发与精度

默认配置（`TouchInterval == 0`）下每次合格交互都条件写入。SPA 等高频并发请求场景可在 `authn/lifetime.Policy` / `ResolvedPolicy` 中配置 `TouchInterval`（须满足 `0 < TouchInterval < SessionIdleTTL`）作为写入节流窗口：当 `now < LastSeenAt + TouchInterval` 时，`PlanTouch` 在完成全部在线有效性、撤销状态与 `IdleDeadline` 检查后返回 `(nil, nil)` 跳过本次存储写入，从而消除并发请求的写放大与整用户聚合 CAS 冲突；节流不会放松任何过期或撤销校验。

并发 Touch/刷新/撤销仍可能产生保守的整用户聚合冲突；失败方需先重载真实事实，不得重复使用旧候选来覆盖新状态。

Touch 与撤销同时发生：先 Touch 后撤销时，旧撤销计划冲突，重载后撤销；先撤销后 Touch 时，Touch 冲突，不会恢复会话。空闲超时后迟到的已规划 Touch，即使没有版本变化，也必须因原 NotAfter 失败而拒绝。

普通中间件不能取消已准入的在途操作。强业务提交仍需比较账号和 Session 栅栏，与业务写入具有有效的共同原子边界。

## 验收与当前限制

`touch_test.go` 覆盖前台更新、后台/刷新不保活、滑动策略关闭、认证证据/固定寿命不变、恰好到期、未来时间、提交失败/未知结果、Touch 与撤销两种顺序、必要守卫、失败不进业务和旧成功不重复触发业务。

内存事务示例仅验证契约，不替代实际数据库/多节点/网络故障测试。尚不提供 HTTP 活动分类中间件或自动拼装业务路由，宿主必须按上述顺序接线。
