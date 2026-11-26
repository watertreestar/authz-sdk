# 管理授权：安全地修改角色与成员权限

`authz-sdk/signet`（授权之印）是纯 SDK 管理授权层，解决“能进入权限页面，但不应修改所有人的权限”。不提供管理 UI、HTTP Endpoint、数据库或组织层级系统。

## 1. 三道边界

一次变更必须同时满足：

1. **管理动作授权**：真实 `SecurityAuthorizer` 允许当前 `SecurityContext` 对目标执行 `iam:put_role`、`iam:assign_role` 或 `iam:revoke_role`。
2. **可信管理边界**：操作者可以管理目标成员、目标角色和项目范围，并有权授予或撤销本次变更涉及的权限。
3. **保护规则**：不能影响自己、受保护角色/成员，不能违反最少管理员直接分配数量。

菜单是否显示不能替代这些检查。可使用权限不等于可授予权限，可分配角色不等于可编辑角色。授予与撤销权限分别配置。

## 2. 安装位置

```text
HTTP / RPC / 后台用例
    ↓ 验证凭据，取得 SecurityContext
应用服务：加载当前 tenant.State、Authority、Protection
    ↓ Manager.Prepare
预览 Impact（可选；不是授权凭证）
    ↓ 在真实事务中重载最新状态、Authority
Manager.Apply：校验快照并重新执行全部授权
    ↓ 原子 CAS + 保存 State / Events / Audit
宿主持久化
```

底层 `tenant.Machine` 校验状态结构，其 `actorID` 用于事件归属，**不是管理员授权证明**。直接调用底层 Machine 或 `grant.Store` 不会自动触发本模块；宿主必须让所有不可信管理请求经过这个应用服务入口。

## 3. 配置 Authority

```go
authority := signet.Authority{
    ID:       "product-permission-admin",
    Version:  12,
    TenantID: "acme",
    Actor:    signet.Subject{Type: "user", ID: "alice"},
    ExpiresAt: time.Now().Add(5 * time.Minute),
    Operations: []signet.Operation{
        signet.PutRole,
        signet.AssignRole,
        signet.RevokeRole,
    },
    Subjects: []signet.Subject{
        {Type: "user", ID: "bob"},
    },
    EditableRoles:   []string{"product-reader", "product-editor"},
    AssignableRoles: []string{"product-reader", "product-editor"},
    RevocableRoles:  []string{"product-reader", "product-editor"},
    GrantablePermissions: []string{"document:read", "document:edit"},
    RevocablePermissions: []string{"document:read", "document:edit"},
    ProjectIDs: []string{"product-a"},
}
```

要点：

- Authority 必须由宿主认证后从权威存储加载，**不能直接从请求 JSON 构造**。
- 空集合表示不允许；不解释 `*` 通配符。`ProjectIDs` 中明确包含 `""` 才允许租户级分配。
- 不提供任意“忽略边界”的超级管理员开关。初始化所有者、紧急恢复等应走独立受控宿主流程，记录审计，不把后门开放给普通管理接口。
- 每次 Authority 变更必须推进版本；撤销 Authority 后不能继续提交旧计划。
- Authority 只约束管理员能做什么，不自动改变角色原有的业务资源策略。

## 4. 初始化管理器

```go
manager, err := signet.New(
    registry,
    securityAuthorizer, // 真实的完整授权管线，不是无条件 Allow
    signet.Protection{
        Roles: []string{"workspace-owner"},
        Subjects: []signet.Subject{
            {Type: "user", ID: "founder"},
        },
        MinimumAssignees: map[string]int{
            "workspace-admin": 1,
        },
    },
)
```

管理动作必须接入宿主自身的权限注册/策略及凭证 Scope、Audience、Step-up 等要求。传入的 `SecurityAuthorizer` 会在 Prepare 和 Apply 时各调用一次。返回拒绝、错误或需要执行约束的 Modify 决策都不能继续；本模块不提供管理操作 Constraint 执行器。

目标资源：

- 修改角色：`Kind=role, ID=roleID, TenantID=tenantID`。
- 分配/撤销：`Kind=role_assignment, ID=roleID, ProjectID=projectID`，Attributes 包含 `subject_type`、`subject_id`、`role_id`。策略必须考虑目标主体和范围，不能将 ID 单独当作唯一 assignment 身份。

保护规则是宿主可信配置。更改保护配置后，应重新创建 Manager；提交事务还需守卫宿主保护策略版本，不能用旧 Manager 绕过新保护规则。

## 5. 准备并提交变更

```go
change := signet.Change{
    Operation: signet.AssignRole,
    Assignment: tenant.RoleAssignment{
        TenantID: "acme",
        ProjectID: "product-a",
        SubjectType: "user",
        SubjectID: "bob",
        RoleID: "product-reader",
    },
}
plan, err := manager.Prepare(ctx, security, state, authority, change)
if err != nil {
    return err
}
impact := plan.Impact() // 防御性副本，可用于预览或审批
_ = impact

// 以下必须在宿主真实事务/一致性锁内：
// latestState/latestAuthority 必须重载，不能拿请求携带的快照充当真实状态。
result, err := manager.Apply(ctx, security, latestState, latestAuthority, plan)
if err != nil {
    return err
}
// 原子检查 State、Authority 和宿主保护策略版本，保存：
// result.State、result.Events、result.Audit。
// 任一冲突则整体回滚，重载并重新 Prepare；不可只保存一部分。
```

完整可执行 Go 示例见 [`signet/example_test.go`](../../signet/example_test.go)，运行：

```bash
go test ./signet -run ExampleManager -v
```

Plan 为进程内不透明对象，不可将客户端提交的“允许/Impact/nextState”视为授权证明。长时间审批或跨进程任务需要保存原始请求，执行时重新从可信存储取事实并 Prepare/Apply，而非持久化一个永久有效的允许结果。

## 6. 支持的操作和防护

### 修改角色 `PutRole`

`Change.Role` 是完整角色替换，不是部分字段 patch。角色必须位于 EditableRoles；新增角色也要由宿主事先确定并允许其 ID。

SDK 分析新旧图中的所有后代角色，检查：

- 目标和所有受影响后代角色都在 EditableRoles，且不是受保护角色；
- 旧、新父角色引用都在允许范围；
- 所有受影响 assignment 的成员及项目都可管理，包括过期 assignment（保守处理）；
- 不能通过共享角色或继承间接修改自己、保护对象或范围外成员；
- 展开权限依赖之后，新增动作属于 GrantablePermissions，移除动作属于 RevocablePermissions。

这不等于只检查角色直接 Policies。例如新增 `document:edit` 依赖 `document:read`，新增的两项都必须可授予。Authority 的上限列表不会自动展开；展开上限会悄悄扩大管理员可授予范围。

### 分配角色 `AssignRole`

要求目标位于 Subjects、角色位于 AssignableRoles、项目位于 ProjectIDs，且角色完整有效权限可授予。现有相同分配不允许隐式更新到期时间；需要显式撤销/重新授予，并具备对应边界。过期的新分配拒绝。

### 撤销角色 `RevokeRole`

目标、范围及角色分别检查；完整角色权限必须可撤销。不存在的分配返回错误，不以幂等为由绕过权限边界。宿主可在外围增加经过重新授权的幂等命令机制。

### 管理员数量

MinimumAssignees 统计指定角色的不同 `(subjectType, subjectID)`、未过期、租户级**直接分配**。不推断“具有某权限就是管理员”，不将项目级分配或角色继承计作管理员，也不读取账户停用状态。

这是一条变更提交时的不变量，不保证未来到期后仍有人可用。宿主应为恢复角色采用长期有效的非过期分配，并另行检查账号状态和到期风险。

## 7. 第一版明确不支持的模型

为避免把无法比较的策略误判为安全，涉及的目标/父角色/后代角色出现以下内容时拒绝：

- Module 或 Feature 授权；
- Deny、Modify、Condition、Constraint；
- 通配符权限；
- 缺失父角色或继承环。

另外，不支持委托/RunAs 管理操作、不支持通用资源范围策略的子集证明、不修改 ReBAC Tuple、不删除角色，不提供审批流。切勿因返回 ErrUnsupported 就回退到不受保护的 Machine 调用。

管理层为了安全比较会展开 Registry 依赖。这不改变 tenant evaluator 对直接 Policy 的既有语义；宿主仍应在业务角色创建时明确物化所需依赖，或使用其现有权限展开方案。

## 8. 错误与审计

可用 `errors.Is` 区分：

| 错误 | 处理 |
| --- | --- |
| `ErrDenied` | 管理动作、对象、权限差异或保护规则不满足 |
| `ErrUnsupported` | 当前策略模型无法安全分析，拒绝而不是降级 |
| `ErrConflict` | 状态/Authority 与计划不符，重新加载和规划 |
| `ErrInvalid` | 无效请求，如重复分配 |

下层 Registry/Machine/Authorizer 的错误也会原样返回。成功结果提供管理审计事件和 Tenant 事件；SDK 不做 IO。宿主应同时记录 Prepare/Apply 拒绝及失败审计，不应只记录成功，不应把真实 Authority 整体输出到不可信日志。

## 9. 最小验收清单

- 非管理者无法直接调用接口修改角色；菜单隐藏不是唯一防线。
- 不能给自己加权，也不能通过编辑父角色间接改变自己的授权。
- 不能撤销范围外或受保护人员的权限。
- 可使用业务权限但不可授予时，分配仍拒绝。
- 新角色父级权限、依赖权限和共享角色后代都不逃逸边界。
- 删除 Deny、改变资源条件等不支持变更不会默认通过。
- 准备后 Authority 撤销、凭证权限撤销、目标变化都导致提交失败。
- 真正的数据库事务守卫 Authority、授权快照及保护策略，无检查后写入竞态。

当前 `example/menu-demo` 的 SaaS 页面仍是交互示例，未自动改造成此模块的完整宿主。不能因 SDK 新增本包就认为旧的管理端点已被自动保护；接入必须替换其应用服务管理变更路径。
