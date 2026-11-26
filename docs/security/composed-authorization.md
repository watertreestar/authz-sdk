# 组合与批量鉴权

`AuthorizationChecker` 复用完整 `SecurityAuthorizer`，支持同一资源上的嵌套 AND / OR，以及多个资源的批量判定。每个结果仍是 `authorization.Decision`，保留数据约束、关系证明和审计。

以下示例中的 `authz` 指根包 `authz-sdk`；`authorization.Decision` 来自 `authz-sdk/authz`。

## 组合权限

```go
checker, err := authz.NewAuthorizationChecker(authz.AuthorizationCheckerConfig{
    Authorizer: securityPipeline, // 可包含 restriction、safewindow 装饰器
})
if err != nil {
    return err
}

expression := authz.AllOf(
    authz.PermissionCheck("document.read"),
    authz.AnyOf(
        authz.PermissionCheck("document.own"),
        authz.PermissionCheck("document.admin"),
    ),
)
decision, err := checker.Authorize(ctx, security, document, expression)
```

简单场景可使用 `AuthorizeAll(ctx, security, target, "read", "export")`、`AuthorizeAny(ctx, security, target, "own", "manage")`。单权限的 `AuthorizeSecurity` 也满足既有中间件接口。

| 组合 | 判定规则 | 数据约束 |
|---|---|---|
| All / AND | 所有分支通过；首次拒绝或错误即停止 | 各允许分支取交集；冲突时拒绝 |
| Any / OR | 按配置顺序采用第一个允许分支 | 完整保留所选分支的约束 |
| 空组、混合形式、无效权限 | 调用后端前拒绝 | 不产生允许结果 |

OR 的结果是其中一个安全可执行的分支，不尝试计算多组数据范围的并集。例如第一项允许“读取本人记录”，第二项允许“读取部门记录”，先通过的分支会决定本次数据范围。它不会把多个 `Modify` 折算成不带约束的 `Allow`。

只有 `Deny + nil error` 会继续尝试 OR 的下一项。任何已执行分支返回的错误——包括 Provider 故障、二次验证未完成和返回错误的业务封禁——都会停止组合并返回拒绝，不能通过后续分支掩盖错误。后端应使用明确的普通 Deny 表示可继续尝试其他权限的判定失败。

表达式是宿主业务规则，不应由浏览器决定替代权限。例如提现接口不能让用户自行添加“拥有阅读权限即可”的 OR 分支。各分支使用同一 SecurityContext 和 Resource，并分别经过 Scope、Audience、租户、Actor 以及基础权限检查。

## 批量判定

```go
batch, err := checker.AuthorizeBatch(ctx, security, []authz.AuthorizationQuery{
    {ID: "preview", Resource: document, Expression: authz.PermissionCheck("document.read")},
    {ID: "download", Resource: document, Expression: authz.AllOf(
        authz.PermissionCheck("document.read"),
        authz.PermissionCheck("document.export"),
    )},
    {ID: "project-settings", Resource: project, Expression: authz.PermissionCheck("project.manage")},
})
```

结果与输入顺序一致，ID 必须非空且不重复。`batch.Results[i]` 提供 ID、Decision 和 Err；`Allowed()` 要求此项无错误且决策允许。普通拒绝保留为 `Deny`，不算接口错误；后端错误记录在相应条目，并汇总到整体返回的 error。调用方据此区分“无权限”和“暂时无法判定”，不要把内部错误文本直接返回浏览器。

`batch.AllAllowed()` 对空结果返回 false，任何一项拒绝/错误也返回 false。它包含有条件允许的 `Modify`，不表示数据约束已经执行。跨资源的限制分别附在每项 Decision 上，不合并成一个缺少资源归属的权限布尔值。

适合菜单、按钮、列表操作提示与服务端批量检查。前端展示结果不能替代实际操作时的后端鉴权。一个批次按顺序逐项读取后端，期间策略可能变化；若业务要求多资源原子授权，应由宿主提供同一事务读视图，并在业务提交时重新检查版本和期限。

整个批次会在第一次后端调用前校验：最多 100 项，所有表达式累计最多 256 个节点，深度最多 16。表达式循环、过深、无效的后续 OR 分支都会被拒绝。Context 取消时返回错误及空批次，避免把未完成的结果当作完整判断。

## 执行约束

SDK 不执行数据库查询。允许的 `Modify` 必须先转成 `Decision.EnforcementPlan()` 并由宿主 Repository 强制执行；`Allow` 携带约束、`Modify` 没有约束、未知 Effect、无效约束都会被 Checker 拒绝。

使用扩展约束时，向 `AuthorizationCheckerConfig.Constraints` 注入显式注册表，宿主执行器也必须支持这些约束。内置 HTTP/Gin 中间件默认支持内置约束；扩展类型需使用能够消费该注册表的宿主接入层。

代码与可执行示例：`authorization_checker.go`、`authorization_checker_example_test.go`。

```bash
go test . -run 'Compos|Batch|ExampleAuthorizationChecker'
```
