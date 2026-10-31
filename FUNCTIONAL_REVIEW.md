# IAM 授权集成功能审查

> 最终复审（2026-10-29）：IAM 授权核心已完成闭环。在租户 RBAC/ABAC、`EffectModify`、Delegation/RunAs 基础上，当前还包括统一资源选择器、完整 ReBAC、Federation 账号链接/合并、OAuth Consent 范围约束和稳定审计。最终证据见 [IAM SDK 最终闭环说明](docs/security/iam-final-closure.md) 与 [实施清单](docs/review/IAM-SDK-设计方案剩余差异实施清单.md)。

复审确认：Modify 策略必须携带合法约束；Tenant/Project 冲突、Field Allow 空交集均关闭失败；Actor 与 Subject 的约束按 AND 合并；可选 `DelegationAccessEvaluator` 会在授权阶段再次检查 Grant 的 Scope 与资源边界。SDK 只返回 Decision 和 AuditEvents，不执行数据库查询或审计写入。

## 审查范围

本次审查覆盖已经合并到 SDK 的租户授权能力：

- 依赖图算法；
- Module 和 Feature 注册元数据；
- Tenant、Project、Role、Assignment、Policy、Application、Installation 和 Delegation 模型；
- 纯授权状态机和应用状态机；
- 有效权限投影和授权决策；
- 现有 `Authorizer` 和 `DelegationValidator` 协议适配器。
- `resource.Selector` 的结构化范围匹配、包含与交集；
- `relationship` 的 Schema、Tuple、Userset Rewrite、Caveat 和外部 Checker 契约；
- `AuthorizationPipeline` 对 Selector、Relationship Checker、Delegation 和 Constraint 的固定 AND 组合；
- Federation 账号链接/合并与 OAuth Consent 的最小权限约束；
- 合规效果和权限变更、高风险操作的审计聚合。

认证、凭证和 Token 能力的独立审查见[凭证与 Token 实现审查](docs/security/implementation-review.md)。

当前安全上下文设计还覆盖 `SecurityContext`、Step-up、凭证 Scope/Audience、Subject/Actor 双重授权和 Session 副作用意图；详细设计见[安全上下文与增强认证设计](docs/security/step-up-and-security-context.md)。

## 架构结论

实现遵循函数核心边界：

1. 宿主提供可序列化快照；
2. 状态机克隆快照并验证命令；
3. 命令被拒绝时返回原状态和错误；
4. 命令成功时返回新版本快照和领域事件，关键拒绝路径返回不含敏感材料的审计事件；
5. 宿主决定是否以及如何保存快照和事件；
6. 授权计算显式接收快照，不执行 I/O。

集成代码没有导入 `database/sql`、数据库驱动或缓存客户端，也不会启动 HTTP 服务。现有 middleware 只是请求适配器。

## 已审查的不变量

### 租户边界

- Tenant、Project、Role、Assignment、Installation 和 Delegation 都包含明确租户边界；
- Role 使用 `(tenantID, roleID)` 定位，不同租户可以使用相同 Role ID；
- Resource Tenant 必须与认证 Subject Tenant 一致；
- 委托 Actor 必须与 Subject 属于同一租户；
- Project 使用 `(tenantID, projectID)` 定位。

### 状态机原子性

- 成功修改前会深拷贝输入快照；
- 验证失败返回原快照；
- 每次成功转换只递增一次快照版本；
- 只有成功状态变更才产生领域事件。

### 依赖安全

- Module 和 Feature 依赖图拒绝自依赖和循环；
- 授权会包含全部传递依赖；
- 非强制撤销会报告依赖冲突；
- 强制撤销会包含全部受影响的依赖方；
- 撤销 Entitlement 时会同步移除受影响的 Role Module Grant 和直接 Feature Grant，防止重新授权后静默恢复。

### 授权语义

- 先检查 Tenant 和 Project 状态，再计算授权；
- 租户级 Assignment 适用于全部项目和租户级检查；
- 项目级 Assignment 只适用于指定项目，不参与租户级检查；
- 过期 Assignment 被忽略；
- Role 继承具备循环保护；
- Tenant Entitlement 会过滤 Module 和直接 Feature Grant；
- 显式 Deny 在 Feature Permission 和 Allow Policy 之前执行；
- ABAC Condition 使用确定性 AND 语义；
- 委托请求要求 Subject 和 Actor 都被允许；
- 缺少授权、未知 Tenant 或未知 Project 时默认拒绝。
- `AuthorizationPipeline` 在基础 Authorizer 外统一执行凭证过期、空 Audience、Scope 和租户边界；
- 存在 Actor 时必须有 `DelegationID`，Subject 与 Actor 都允许后才合并结构化约束；
- `order:read` 等凭证 Scope 不会因主体拥有更高权限而扩大为 `order:cancel`。
- 统一资源 Selector 同时限制 Tenant、App、Kind、Namespace、Project、ID 和类型化属性；不兼容交集失败关闭；
- ReBAC Schema 约束允许的 Subject/Subject Set，Union、Intersection、Exclusion 和 Computed Userset 均保留证明路径；
- Caveat 只对宿主传入的 Context 求值，未知 Caveat、缺失上下文、循环和超深路径拒绝；
- OAuth Consent 批准的 Scope/Audience 只能缩小，不能扩大原授权请求；
- Confidential OAuth Client 必须提交宿主验证器生成的短期证明，方法枚举本身不能完成认证；
- Refresh Token 与 ClientID 绑定，Scope/Audience 扩大失败，旧 Token 重放撤销 Family；
- Cookie Session 的非安全方法必须通过 Origin/Fetch Metadata 和 Session-bound CSRF Token 校验；
- Relationship Checker 不可用、映射越界或 Selector 无法匹配时统一失败关闭；
- Federation ClaimMapping 不直接授予本地角色、权限或 Scope。

### 应用生命周期

- Application State 不含凭证材料；
- Installation Scope 必须是 Application 注册 Scope 的子集；
- Installation Audience 必须是 Application 注册 Audience 的子集；
- Application Client 可投影为现有 M2M `Client`；
- Application Access Binding 可投影为 Tenant Role 和 RoleAssignment；
- 投影的 Application Policy 会展开 Permission 依赖；
- Delegation Approval 要求 Installation 有效，并校验 Tenant、App、Subject、Audience、有效期和请求 Scope 子集。
- AppGrant Token 绑定 Provider/Consumer/App/Client，Permission/Audience 只能收窄，TTL 不超过 Grant 剩余寿命；运行时状态验证拒绝撤销与过期 Grant。

## 审查期间修复的问题

1. Policy 深拷贝丢失：初始克隆实现在读取源切片前分配目标切片，导致 Policy 被清零。现已正确保留 Policy、Condition 和 Condition Value；
2. Entitlement 撤销残留：属于已撤销 Module 的直接 Feature Grant 可能残留。现已清除受影响授权，Evaluator 也会按当前 Entitlement 过滤；
3. Application Permission 依赖缺口：投影 Application Role Policy 前现会展开 Registry Permission 依赖；
4. 源项目跨租户 Role Key 冲突：当前模型使用包含 Tenant 的 Role Key，避免全局 Role ID 冲突。

## 宿主责任

宿主系统继续负责：

- 加载和保存快照；
- 使用 `State.Version` 或等效机制执行乐观并发；
- 原子保存新快照和领域事件；
- 选择事件留存与审计存储；
- 接受新快照后使宿主缓存失效；
- 将请求数据映射到 `Subject` 和 `Resource` 属性；
- 协调 Tenant State 与 App State 之间的跨聚合事务。

## 已知限制

- Snapshot 使用切片查找，优先保证清晰和确定性序列化，不针对超大内存数据集优化；宿主可以围绕快照建立索引；
- 状态机不能协调 Tenant State 和 Application State 的外部事务，应用安装投影到租户角色时应由宿主原子提交；
- Suspend 或 Uninstall 只产生应用事件，不能自动撤销已经签发的 Token；宿主应结合短 Token 生命周期和状态验证器；
- SDK 会验证自己执行的转换，但宿主仍可能反序列化手工损坏的快照，应只接受可信快照或重放已验证事件。

## 验证

测试覆盖依赖闭包和撤销、不可变性、失败原子性、租户隔离、项目范围、过期、Entitlement、Role 继承、显式 Deny、ABAC、Actor 权限交集、应用生命周期、Client 投影、委托审批、资源 Selector、ReBAC Rewrite/Caveat 和 Consent 收窄。

```powershell
gofmt -w .
go test ./...
go test -race ./...
go vet ./...
```

当前覆盖率以 CI 的 Coverage summary 与 coverage artifact 为准；本地使用 `go test -count=1 -coverprofile=coverage.out ./...` 和 `go tool cover -func=coverage.out` 重新生成。

后续安全边界修复及验收见 [安全边界复审与修复验收](docs/review/安全边界复审与修复验收.md)。
