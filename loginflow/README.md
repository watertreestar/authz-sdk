# 用户登录生命周期：当前实现与接入

当前完成模型/提交契约（T01）、JWT 严格模式贯通（T02）、Access 在线校验（T03 大部分）及登录准入与原子提交编排（T04，本地单次授权记录路径）。T05 的 Public Client 原子刷新、重用撤销已实现，见 [刷新接入](REFRESH.md)。T06 的 Session/平台/Subject 撤销及版本屏障已实现，见 [撤销接入](REVOKE.md)。T07 活动续活已实现，见 [Touch 接入](TOUCH.md)。T08 的完整 SDK 内存集成与本地发布检查已完成，见 [迁移与发布检查](RELEASE.md)。Confidential Client 刷新、Refresh 内省和 OAuth Code 原子适配已补齐，见 [适配接入](ADAPTERS.md) 与 [审查记录](../docs/review/mobile-session-adapters-review.md)。真实数据库和多节点不在本轮范围内。 完整清单见 [任务](../docs/tasks/mobile-session-lifecycle/README.md)。

需要较少接线时，可用按账号体系/App/Client 绑定的 `Service`；新增 Remember Me、终端查询和原子退出其他设备见 [会话管理接入](../docs/security/session-management.md)。该入口仍使用同一 `Committer` 原子契约。

## 依赖方向

```text
authn/loginstate -> sdkerr + 标准库
jose -> 根包/authn + authn/loginstate
loginflow -> authn/loginstate + session + refresh + oauthflow + oidc + audit
```

`loginstate` 不依赖 `authn`，因此 `authn` 可显式携带在线 Evaluation，不通过 Context Key 或全局变量传递。`loginflow` 只负责跨聚合契约，领域包不反向依赖它。

## 严格 JWT 入口

服务端创建 `jose.IssuerConfig{RequireUserSession:true, ...}`，验证端创建：

```go
jose.VerifierConfig{
    RequireUserSession: true,
    LifecycleResolver: resolver, // 宿主实现 loginstate.Resolver
    // 另需正常的 issuer、算法、密钥、最大寿命、时钟配置。
}
```

Resolver 必须一次返回权威一致的 Token/SessionRoot/FamilyRoot/账号与 Client/App 状态和策略。`Snapshot` 是现有记录的严格投影，不应另建一个靠异步同步更新的授权副本。Resolver 不能把请求的 Claims 原样回填成 Token 记录；Token/绑定必须来自成功签发时原子持久化的事实。

- 缺 Provider 在构造时失败；缺 profile/sid/family/auth_version 的 Token 无法在严格入口降级为普通 JWT。
- 非严格 Verifier 遇到带用户 profile 的 Token 仍须在线检查，不会忽略它。
- 新模式仅支持无 Actor/Delegation/AppGrant 的用户 Token，混合模式拒绝。
- Resolver 返回明确 unauthenticated 错误表示身份失效；未分类错误或 unavailable 视为基础设施故障，不伪装成普通 401。
- `VerifyToken` 成功后 `TokenIdentity.Lifecycle` 携带当前版本栅栏；Bearer 适配投影到 SecurityContext。普通合并认证结果会清除栅栏，避免将某一凭据的版本事实归给整个组合证明。
- `oidc.NewUserSessionBackend` 只接受服务器强制严格模式的 Verifier，Access 内省与 UserInfo 使用同一生命周期检查；Refresh 内省由独立 RefreshIntrospector 完整验证秘密，不能用 Hint 放行。

严格模式的只读在线验证不隐式 Touch、不会刷新认证时间。合格交互通过 T07 的 PlanTouch/CommitTouch 显式条件提交，后台/刷新不能保活。

## 签发校对与秘密发布

`jose.FinalizeUserAccess` 接收预先固定的 `loginstate.Access` 候选和可信 TokenIssuer 的返回值，比较绑定、时间、认证证据、Scope/Audience 和实际序列化 Claims，并返回不含明文的摘要记录。它不是验签接口，不可用来认证客户端提供的任意 Token。

调用方应在签名前固定 jti/iat/nbf/exp；签发器或外部 Provider 的最终结果不一致时拒绝。完整登录计划由 `PlanLogin` 装配，经 `FinalizeLogin` 跟踪 Access/Refresh 摘要，再通过 `CommitAndPublishLogin` 提交；Finalize 本身仍不保存状态。

`CommitReceipt.CheckPublication` 只接受与完整计划摘要绑定的确定成功结果；冲突、未知结果、重放回执都不能发布候选秘密。`DigestPlan` 对完整最终计划生成 SHA-256；`ValidateLoginPlan` 检查登录所需守卫覆盖。不能把公开可构造的 Plan 当成认证证明，宿主仍需与权威当前状态比较。

## 错误与宿主边界

新错误码统一为 `login.*`；无绑定、撤销、到期及版本失效对外隐藏具体账号/设备详情。诊断事件需要单独授权。提交接口不提供 Begin/Commit/Rollback，也不实现数据库。独立的 Session/Family/Token CAS 顺序调用不满足 `Committer`。

旧 Token/Family 缺乏可信绑定时推荐重新登录；严禁将客户端提供的 sid/family 与旧 JWT 随意拼成可信记录。普通 M2M 等路径不自动启用用户模式。

真实生产还必须验证权威读、多节点原子事务、授权证明消费、分组空集锁/版本、未知提交结果恢复，以及支付业务提交栅栏。SDK 单元测试不能证明宿主满足这些条件。

## 当前测试证据

- `authn/loginstate/*_test.go`：绑定全部字段、空值、版本转换/溢出、稳定根、不可逆撤销、守卫/回执、期限与在线状态拒绝矩阵。
- `jose/user_session_test.go`：真实 EdDSA 往返、字段遗漏拒绝、禁止降级、状态撤销/不可用、Bearer 上下文、Finalize 替换拒绝。
- `oauthflow/login_binding_test.go`：Intent 投影及跨 Client/App 拒绝。
- `oidc/user_session_backend_test.go`：真实验签下 UserInfo/内省共用在线状态、Caller 隔离、故障不伪装 inactive。
- `loginflow/plan_test.go`：计划快照与事件克隆隔离。
- `loginflow/login_test.go`：可执行内存宿主原子提交契约，含真实 JWT、空组并发单赢家、签名/审计失败、版本冲突、未知结果查询、禁止重放发布。
- `loginflow/admission_test.go`、`validate_test.go`：多组确定性淘汰、RejectNew 优先、淘汰与新建共同回滚、必要守卫覆盖。
