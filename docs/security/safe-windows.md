# 场景化二次验证窗口

`safewindow` 借鉴 OpenSafe / CheckSafe 的场景窗口：用户完成一次真实二次验证后，可在短时间内重复执行该场景的操作。SDK 提供 `OpenSafe`、`CheckSafe`、`CloseSafe` 和授权装饰器，沿用纯状态转换与宿主原子提交边界。

窗口绑定完整登录链 `(issuer, tenant, internal subject, app, client, session, family, auth_version)` 与明确的 Scene。`password-change`、`withdraw`、`export-sensitive-data` 分别授权；没有隐式默认场景。账号体系的完整内部 ID 保留在 Binding 中，同名用户端/管理端账号不能串用窗口。

## 策略与真实证明

```go
policy := safewindow.Policy{
    Issuer: "https://issuer.example", TenantID: "tenant",
    AppID: "bank", ClientID: "web", Scene: "withdraw",
    Version: 1, Enabled: true,
    WindowTTL: 10 * time.Minute,
    ProofMaxAge: 2 * time.Minute,
    MinimumAssurance: 2,
    RequiredMethods: []authn.AuthMethod{authn.MethodTOTP},
}
```

`WindowTTL` 是一次验证后最多可复用多久；`ProofMaxAge` 是开启窗口时允许验证证据距当前时间多久。二者都必须为正，最低强度必须为正，必需方法必须有效且不重复。每次策略变更，包括禁用再启用，都需推进 Version。已有窗口的策略版本不再匹配时，需要重新验证。

宿主先实际验证密码、TOTP 或 Passkey，并完成相关挑战/一次性验证码消费，随后创建持久化的 `VerificationProof`：

```go
proof := safewindow.VerificationProof{
    ID: localProofID, Version: 1,
    Binding: verifiedAccess.Binding,
    Scene: policy.Scene, PolicyVersion: policy.Version,
    VerifiedAt: verifiedAt, ExpiresAt: verifiedAt.Add(time.Minute),
    Evidence: verifiedEvidence,
}
transition, err := safewindow.OpenSafe(snapshot, verifiedAccess, proof, now)
```

Proof 是内部记录，不是客户端可提交的 JSON；Evidence 必须来自这次真实验证，含方法、强度、VerificationID 和认证时间。已有登录 Token 的 Evidence 不能被复制并改时间来充当新验证。SDK 要求证据不早于该会话创建、不来自未来、未超过 ProofMaxAge，并使用已有 `authn.EvaluateStepUp` 检查强度和方法。

窗口期限从提交证据中最早的真实认证时间计算，最多为 `AuthenticatedAt + WindowTTL`，再受会话和刷新链绝对期限限制。延迟调用 OpenSafe 不会重新获得完整 TTL。多个必需方法都需要新证据时，可以要求 Password + TOTP；不需要重输密码的场景可以只要求 TOTP 或 Passkey。

## 原子提交

`OpenSafe` 返回的是**未提交**的 Transition。宿主在一个事务中完成：

1. 按完整 Binding 比较 `ExpectedStateVersion`，版本 0 表示必须仍不存在；按 issuer/tenant/app/client/scene 比较 `ExpectedPolicyVersion`。
2. 比较 Proof ID、绑定、Scene、版本、未消费状态与期限；保存 `transition.Proof` 中已消费且版本递增的记录。
3. 根据 `transition.Access` 的**确切 TokenID 和已验证 Claims**重新加载权威 Token/Session/Family/Security/Policy，执行生命周期检查，并比较 `transition.Login` 的各版本。不能用同一 Session 下另一个有效 Token 代替原 Token。
4. 用真实提交时间校验 `NotAfter`，并保证提交时刻不早于计划的 `Login.CheckedAt`；账号/客户端资格必须仍有效。
5. 原子保存 `transition.State`、Proof 消费和 `AuditEvents`，确定成功后才向用户报告窗口已开启。

多个独立写入不能满足该契约。审计失败时不得只写成功标记，两个并发开启不能重复消费同一 Proof。宿主只接受本进程可信规划器输出的 Transition，并管理请求幂等、未知提交结果和操作记录；不能提供客户端提交任意 Transition 的 Endpoint。外部验证器与本地数据库间的事务由宿主编排，SDK 不将外部网络消费伪装成本地原子写入。

`State` 保存一个登录链的全部场景。明确无窗口时，返回 `State{Binding: binding}`；读取故障必须返回错误。关闭后保留版本化状态，避免删除重建绕过旧版本检查。存储键使用结构化元组，不直接拼接不受控分隔符。

## 检查与关闭

```go
evaluation, err := safewindow.CheckSafe(snapshot, verifiedAccess, now)
// err == nil 表示该场景窗口有效；仍须进行原业务权限检查。

transition, err := safewindow.CloseSafe(snapshot, verifiedAccess, now)
// 使用同一宿主提交契约保存；只关闭 snapshot.Policy.Scene。
```

`CheckSafe` 每次使用权威生命周期记录检查 Token、Session、Refresh Family、账号版本、启用状态和空闲期限。退出、踢下线、账号冻结、认证版本推进后，旧窗口立即失效，即使窗口记录尚未物理删除。

过期边界为排他：`now == ExpiresAt` 已失效。缺失、关闭、到期或策略版本变化返回带 Scene 的 `RequiredError`；它同时匹配 `safewindow.ErrRequired` 与 `authn.ErrStepUpRequired`，便于宿主发起对应场景的二次验证。Provider 故障使用 `ErrUnavailable`，不要转成“无窗口”或放行。

窗口使用稳定会话绑定，不绑定每次轮换的 Access Token ID，因此同一会话正常刷新后仍能复用原有剩余窗口；每次请求仍验证当前 Token。Refresh、Remember Me、Touch 和重复 CheckSafe 都不延长窗口。窗口也不会修改全局 `AuthenticatedAt`、AMR 或 Assurance，其他场景继续使用原认证证据。

`CloseSafe` 只关闭当前场景，重复关闭不重复生成事件。之后要重新开启需要有效的新一次性证明；已有消费记录不能复用。关闭与较早的开启计划并发时，State 版本检查会使旧计划冲突。策略禁用后仍可以关闭已有窗口。

`Evaluation` 返回精确 TokenID、窗口/策略版本、生命周期版本、ExpiresAt 和 NotAfter。ExpiresAt 表示窗口截止时间，NotAfter 额外包含本请求 Token 和当前空闲期限。支付等要求提交时仍处于窗口内的业务，应在业务事务中复核这些事实；请求开始时通过检查不会取消后来发生的撤销，也不会自动中止在途请求。

## 接入现有鉴权管线

```go
guarded, err := safewindow.NewAuthorizer(safewindow.AuthorizerConfig{
    Base: existingSecurityPipeline,
    Provider: currentSafeWindows,
    Scenes: map[string]string{
        "money.withdraw": "withdraw",
        "password.change": "password-change",
        "report.export-sensitive": "export-sensitive-data",
    },
})
```

`Provider.ResolveSafeWindow(ctx, query)` 按完整 Binding、TokenID 和 Scene 返回一致的 `Snapshot`，包括当前策略、全部窗口以及从权威签发记录加载的 Token 投影。不能把传入 Claims 直接回填成数据库事实，也不能用过期缓存代替当前撤销状态。

把 guarded 传入现有 HTTP/Gin `RequireSecurityWithConstraints` / `RequireSecurityWithEnforcementPlan`、应用服务，或 `AuthorizationChecker` 即可。必须同时通过基础权限和 Safe 检查；成功时保留原 `Modify` 约束、关系证明与审计。场景不足时返回 401，可由宿主引导二次验证；约束缺少执行器时仍拒绝。

若由 Safe 窗口承担此路由的二次验证要求，中间件的 `StepUpRequirement` 使用普通登录基线或空值；额外配置全局 MFA 时效会成为另一项独立要求。Safe 窗口有效不会提升原 Token 的 Evidence，因此不会自动满足那项全局要求。

Scenes 映射由服务端决定，同一保护业务的所有入口和权限别名都需配置。这个适配器面向严格模式的普通用户会话，受保护操作拒绝 M2M、RunAs/Actor 和 AppGrant 凭证。通过另一个分支的普通权限不能掩盖已执行 Safe 分支返回的二次验证错误。

窗口在有效期内可重复使用，适合短时间的敏感设置操作。要求一次授权只执行一笔交易的业务，应另外绑定具体交易并在业务事务中消费，不能把可复用窗口当作单次交易凭证。

可执行示例和测试位于 `safewindow/*_test.go`：

```bash
go test ./safewindow -v
go test -race ./safewindow
```

覆盖固定期限、场景和账号绑定、证据/Proof 重放拒绝、刷新不升级全局 MFA、退出失效、原子回滚、并发单赢家、旧计划冲突以及 HTTP 数据约束。测试宿主模拟可串行化事务，生产数据库隔离与多节点能力由宿主验收。
