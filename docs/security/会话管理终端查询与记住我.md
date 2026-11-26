# 会话管理、终端查询与 Remember Me

`loginflow.Service` 将已有登录生命周期组合成按账号体系、应用、客户端绑定的入口。Remember Me 通过服务端策略选择固定期限；终端查询返回不含 Token/摘要的元数据；退出其他设备使用一次原子撤销计划。

## Remember Me 配置

```go
policy := loginflow.LoginPolicy{
    // 实际项目先用 lifetime.Resolver 求租户、应用、风险等层级的交集。
    // 这里的值是硬上限；普通登录期限另外由 NormalTTL 指定。
    Lifetime: lifetime.ResolvedPolicy{
        SessionAbsoluteTTL: 30 * 24 * time.Hour,
        RefreshTokenTTL:    30 * 24 * time.Hour,
        AccessTokenTTL:     5 * time.Minute,
        SessionIdleTTL:     24 * time.Hour,
        AllowRefresh:      true,
        SlidingExpiration: true,
    },
    RememberMe: &lifetime.RememberMePolicy{
        NormalTTL:     8 * time.Hour,
        RememberedTTL: 30 * 24 * time.Hour,
    },
    Rules: []loginflow.AdmissionRule{
        {ID: "all", Limit: 5, Mode: loginflow.RejectNew},
    },
}
```

宿主验证密码、Passkey 或外部登录后，在内部一次性 `LoginProof` 上设置 `RememberMe`。HTTP 请求可以表达“记住我”的意愿，但不能直接提交 Proof、TTL、认证时间或强度。Proof 的选择、范围和版本必须随登录事务一起验证、消费。

| 行为 | 普通登录 | Remember Me |
|---|---|---|
| 选定期限 | `NormalTTL` | `RememberedTTL` |
| Session / Refresh | 与服务端上限取最小值 | 与服务端上限取最小值 |
| Access Token | 短期，且不超过链的剩余期限 | 相同 |
| 空闲超时 / 交互 Touch | 使用既有策略 | 相同 |
| MFA / `AuthenticatedAt` | 来自真实认证 | 相同，刷新不会变新 |

`RememberMe == nil` 保留原普通登录行为，并拒绝带 `RememberMe=true` 的 Proof。`RememberedTTL == 0` 禁用记住我；`NormalTTL` 必须为正，启用的 `RememberedTTL` 不得小于它。禁用时返回 `lifetime.ErrRememberMeDisabled`，不静默改成普通登录。

注意配置之间的作用：硬上限为 8 小时时，即使 `RememberedTTL` 设置成 30 天，也只能登录 8 小时。上例空闲期限为 24 小时，所以连续 24 小时无合格交互仍会退出。需要支持更长时间不使用后返回，应由宿主明确调整空闲策略。Remember Me 不自动绕过该限制。

选定结果写入 `SessionRoot.RememberMe`、Session 固定截止时间和 Refresh Family 截止时间。Refresh、Touch 都不会升级该选择，也不会滚动延长绝对截止时间。策略变更须推进 `ClientPolicyVersion`；收紧当前硬上限会影响已有会话，修改普通/记住我选择期限只影响后续登录。需要立即撤销已有记住我会话时，使用撤销计划。

存储适配器须保存 `LoginProof.RememberMe` 和 `SessionRoot.RememberMe`，所有刷新、Touch、撤销写入都应保留该字段。已有不含该标记的普通会话按 false 读取；不能依据客户端 Cookie 或剩余天数回填 true。部署时同步升级相关读写节点，避免旧适配器丢弃标记。

`refresh.Config.MaxFamilyTTL` 也必须允许目标期限；它仍是独立上限。JWT 签发器只需允许短期 Access TTL，不必允许 30 天 Access Token。现有直接 `PlanOAuthLogin` Code 适配默认采用普通登录；本次 Remember Me 入口是持久化的本地 `LoginProof`，不会从 Token Endpoint 参数推导授权选择。

## 浏览器持久化

宿主在**确定提交成功后**设置 Cookie。可复用 `httpauth.DefaultSessionCookiePolicy` 和 `NewSessionCookie`：

- 普通登录：`MaxAge=0`，`expiresAt=time.Time{}`，生成会话 Cookie。
- 记住我：从已提交的 Session/Family 固定截止时间取较早值作为 `Expires`，`MaxAge` 不超过剩余秒数。不能直接采用浏览器传来的天数，也不能在刷新时从当前时间重新加 30 天。
- 保持 `Secure`、`HttpOnly`、适当的 `SameSite` 与 CSRF 校验；不同账号体系使用不同 Cookie 名。
- 退出成功后使用 `ExpireSessionCookie` 清除浏览器凭证。服务端撤销才决定凭证能否继续使用。

浏览器可能恢复会话 Cookie，因此“关闭浏览器”不是可靠的服务端撤销信号。移动端由宿主应用决定是否将刷新凭证保存到系统安全存储。SDK 不保存密码，也不采集设备指纹。

## 绑定服务入口

```go
service, err := loginflow.NewService(loginflow.ServiceConfig{
    AccountSystem: users, // *accountsystem.System，已配置实际认证器
    Issuer:        "https://issuer.example",
    AppID:         "community",
    ClientID:      "web",
    Dependencies: loginflow.LoginDependencies{
        Issuer: strictJWTIssuer, Refresh: refreshMachine,
        Committer: hostCommitter, Clock: clock,
    },
    Snapshots:   hostSnapshots,
    Sessions:    hostCatalogs,
    Authorities: hostRevocationAuthority,
})
```

`Dependencies.Clock` 必须显式提供，并与 Refresh Machine、Issuer 在一次操作中使用同一个可信整秒时刻。可在请求开始固定时刻并创建本次请求的依赖与 Service；不要在不同请求之间修改共享时钟变量。提交者使用实际提交时间重新检查期限，不能固定成计划时间。

| 方法 | 输入与范围 |
|---|---|
| `Login(ctx, principal, proofID, request)` | 已验证账号对应的一次性内部 Proof；宿主生成随机 SessionID/JTI |
| `Refresh(ctx, principal, request)` | Public Client；principal 仅用于宿主定位，刷新秘密仍会验证实际所有者 |
| `RefreshWithClientVerifier(...)` | Confidential Client；当前登记、可信客户端验证器缺一不可 |
| `Sessions(ctx, security, query)` | 当前账号在本应用下的终端列表 |
| `Logout(ctx, security, request)` | 退出当前会话 |
| `RevokeSession(ctx, security, sessionID, request)` | 撤销本账号、本应用内指定会话 |
| `LogoutOthers(ctx, security, request)` | 保留当前认证会话，撤销本应用其他会话 |
| `LogoutAll(ctx, security, request)` | 本内部账号跨应用退出，同时推进认证版本；不冻结账号 |

管理端踢出其他账号仍使用底层 `PlanRevoke*` 和宿主授予的管理 Authority；上述 Service 是当前账号自助入口。`SecurityContext` 必须来自本次请求的严格在线认证，不可反序列化客户端 JSON，也不能把裸 `Principal` 当作登录证明。

宿主实现三个协议：

1. `SnapshotProvider.LoadLoginState`：根据完整 Scope、App、Client、可选 ProofID 一致加载完整用户命名空间。刷新时的 `ClientType` 来自当前注册；Confidential Client 同时提供 `Client`。服务会复核返回值的账号/应用/客户端绑定。
2. `SessionCatalogProvider.LoadSessionCatalog`：加载同一读点下的完整终端目录。每条 `SessionEntry` 使用自己的 App/Client 当前 Security/Policy，不能把当前终端的策略复制给其他客户端。
3. `RevocationAuthorityProvider.AuthorizeRevocation`：完成请求路由权限、所有权、必要 Step-up，返回可在提交时复核的版本化 Authority。已有 Token 不会让 SDK 自动制造撤销权限。

Provider 故障原样返回；不将失败解释为空列表或授权通过。Service 不自动重试。冲突、提交未知或秘密响应丢失，需要宿主先核对操作记录，之后按重新认证策略处理；不能从新生成的候选中返回 Token。

## 查询与分页

`QuerySessions(catalog, query, now)` 是可单独使用的纯投影。它校验所有条目后再过滤，支持 App、平台、仅活跃、偏移和页大小；默认 50，最多 200。排序为最近活动降序，同时间按 SessionID 升序。第二页传回第一页面的 `Version`，目录修订改变时返回冲突。

`SessionCatalog.Version` 是宿主覆盖终端及当前账号/客户端策略的读修订，不能只使用一份永远不变的 Session 计数。即使空目录，也必须提供明确 Scope 和正修订号。每次查询会重新判断当前时间，因此在分页过程中到期的会话可能改变 `ActiveOnly` 的结果。

结果包括平台、客户端、设备展示信息、活动/认证时间、有效截止时间、Remember Me 和当前会话标记。状态包括 `active`、`revoked`、`expired`、`stale`（认证版本失效）、`disabled`。`active` 表示登录链仍可用，不代表实时在线。设备名、设备 ID、UserAgent 和 IP 由宿主记录，不能用作可信设备证明。

## 原子退出其他设备

底层新增 `PlanRevokeOthers` / `loginstate.RevokeOthers`（序列化值 `revoke_others`）。必须指定 AppID 和 `KeepSessionID`，并加载保留会话对应客户端的当前策略；不存在、失效或跨应用的保留会话会被拒绝。

宿主适配器需接受新操作并原子保存完整 Session / Refresh / Token / Audit / Outbox。该计划包含保留会话的 ClientPolicy 版本守卫和 `ReadGuard`，提交时也必须验证账号/应用/客户端资格及有效截止时间。不能循环提交多个单会话撤销。

完整聚合 CAS 让先提交的新登录与旧撤销计划冲突。若其他设备撤销先成功，之后发生的新登录仍可按正常策略登录。该操作不冻结账号，不承诺阻止未来登录。

## 可执行验证

```bash
go test ./authn/lifetime -run 'Remember|ExampleRemember'
go test ./loginflow -run 'Remember|RevokeOthers|SessionCatalog|Service'
```

覆盖期限上限、刷新/Touch 不升级记住我、精确到期、跨客户端查询、账号体系隔离、原子回滚、并发登录顺序、Confidential Client 证明和未知提交不发布。内存宿主是事务契约测试，真实存储与多节点事务由宿主实现。
