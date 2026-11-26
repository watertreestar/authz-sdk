# 按业务、应用和等级封禁

`restriction` 表达“允许登录和阅读，但禁止评论/提现/导出”等业务限制。它叠加在既有授权结果上；账号冻结、角色权限、MFA 仍由已有模块处理。

## 状态与变更

```go
userID, err := accountsystem.SubjectID("user", "1001")
// 省略 err 处理；实际接入须逐一检查。
subject := restriction.Subject{
    Type: authn.PrincipalUser, TenantID: "tenant", ID: userID,
}
next, err := restriction.Disable(currentState, restriction.DisableRequest{
    AppID: "community", Service: "comment", Level: 2,
    Duration: 24 * time.Hour, Reason: "spam",
    Actor: authorizedAdministrator,
}, now)
```

`currentState.Subject` 必须等于目标主体；没有历史封禁时，宿主返回 `State{Subject: subject}` 表示已确认不存在，不能用零值或吞掉存储异常。`Subject` 是存储所有者引用，认证与授权继续使用 `authn.Principal`；可通过 `restriction.SubjectOf(principal)` 投影。身份键必须保留账号体系编码，不能截成 `1001`。

规则键是 `(AppID, Service)`。空 AppID 明确表示该租户中此主体的所有应用；Service 精确匹配。Level 必须为正；封禁等级 L 会阻止所需检查等级小于等于 L 的操作。例如评论业务检查 Level=1，高影响发布检查 Level=2，则 Level=1 的封禁仅阻止前者，Level=2 同时阻止两者。等级由业务统一约定，不等于角色等级。

`Duration=0` 表示永久；负数拒绝；有限封禁在 `now == ExpiresAt` 时失效。过期规则可以保留用于审计。`Disable` 替换相同键的规则，允许经授权降级或缩短期限；`Remove` 只删除精确键，解除应用规则不会解除所有应用规则。

宿主先验证管理员权限，再计算 Transition，并用 `(Subject, ExpectedVersion)` 执行 CAS，将 `State` 和 `AuditEvents` 放入同一事务。Actor 只是审计归属，不授予变更权限。删除最后一条规则后仍保留递增版本，避免删除重建使旧写入通过。重复请求的幂等 OperationID 由宿主处理。

## 授权接入

```go
guarded, err := restriction.NewAuthorizer(restriction.Config{
    Base:     existingSecurityPipeline,
    Provider: currentRestrictions,
    Permissions: map[string]restriction.Requirement{
        "comment.create": {Service: "comment", Level: 1},
        "comment.edit":   {Service: "comment", Level: 1},
        "money.withdraw": {Service: "withdraw", Level: 1},
    },
})
```

将 `guarded` 传给现有 `RequireSecurityWithConstraints` 或应用服务层。也可将它作为 `accountsystem.Config.Authorizer`，让账号体系同时保留命名空间检查。

- 先执行已有授权管线；基础拒绝不能被封禁装饰器放行。
- 根据**服务端权限映射**确定业务和等级，使用目标 Resource 的 TenantID/AppID 匹配规则。目标租户必须与主体一致，AppID 不得为空。
- 对 Subject 和整条 Actor 链查询当前限制，避免受限操作者通过代办绕过。跨租户、循环或异常身份链会被拒绝。
- 无封禁时原样保留 `EffectModify`、数据约束、关系证明与审计。宿主仍须执行数据约束。
- Provider 不可用、身份不匹配或快照损坏时拒绝受保护操作。`ErrUnavailable` 与明确 `ErrDenied` 可分别映射为服务不可用和权限拒绝。

未配置的权限仍走原授权结果，因此同一受保护业务的所有入口、权限别名都需要映射。不要让请求中的 Service 或 Level 决定检查目标。查询不到封禁记录与无法读取封禁状态必须区分。

只需业务判定时，使用 `Check(state, appID, service, level, now)`，返回 `Restricted`、最强命中规则的副本及 `Version`。多个匹配规则取最强限制；无关应用或业务不受影响。

封禁检查不会中止已获授权的在途业务。提现等操作若要求提交时仍未被封禁，应在业务事务内复查规则或比较相同主体的限制版本；不能只依赖请求开始时的判断。

## 可执行示例

```bash
go test ./restriction -v
```

`restriction/example_test.go` 演示 24 小时禁言、阅读不受影响和精确到期；测试还覆盖永久封禁、分级、跨应用、解除、账号体系隔离、Actor 检查、故障拒绝和原授权约束保留。
