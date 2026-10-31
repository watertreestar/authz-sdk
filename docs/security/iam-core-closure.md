# IAM 核心闭环设计与接入

> 2026-10-27 安全语义修订：本文件描述的“核心闭环”是能力基线，不代表《IAM-SDK-设计方案》的全部长期路线图已经完成。委托校验、RunAs 父会话、Session Rotate、Modify 强制执行、Audience、身份规范化、审计和错误契约的最新验收状态，以 `docs/review/IAM-SDK-设计方案复审与闭环清单.md` 为准。

## 目标与边界

本次闭环把账号、认证、会话、委托、授权约束、审计和错误契约统一为可组合的 Go SDK。所有状态机都接收宿主已加载的快照，返回新快照、领域结果和审计事件；SDK 不启动 HTTP 服务，不连接数据库、Redis 或文件系统，也不保存私钥、Pepper、密码、API Key、Session Cookie 和 Token 明文。

宿主继续负责快照持久化、事务/CAS、KMS、Endpoint、限流、防爆破和审计落库。

## 能力分层

| 层次 | 实现 | 职责 |
|---|---|---|
| 身份 | `identity` | Account、IdentityBinding、认证版本和密码身份快照投影 |
| 认证策略 | `authn.ApplicationAuthPolicy` | 应用级认证方法白名单、优先级、组合方式、强度和新鲜度 |
| 会话 | `authn/session` | 创建、轮换、触碰、撤销、按主体撤销和副作用意图应用 |
| 委托 | `delegation` | Grant 审批/激活/撤销、RunAs 开始/结束、Scope 与资源边界 |
| 授权 | `tenant`、`authz`、根包管线 | Deny/Allow/Modify、约束 AND 合并、Subject/Actor 双重授权 |
| 审计 | `audit` | 统一事件信封；状态机和决策只返回事件，不写 Sink |
| 错误 | `sdkerr` | 稳定错误码、错误分类、跨包和 HTTP 边界映射 |

## 关键不变量

1. `tenant_id` 是 Account、Binding、Session、Grant 和 Resource 的硬边界。
2. 无效但已携带的凭证会立即拒绝，不能降级到较弱方法。
3. 密码身份查找对不存在、停用和凭证不匹配统一返回模糊认证失败。
4. Session 轮换会撤销父 Session；RunAs Session 必须引用父 Session 和有效 Grant。
5. Delegation 的请求 Scope、Audience 和 Resource 必须是 Grant 的子集。
6. Subject 与 Actor 都必须被授权；两侧约束按逻辑 AND 合并，冲突时关闭失败。
7. `EffectModify` 必须携带合法约束；宿主必须执行约束后才能访问业务数据。
8. 事件和错误不能包含密码、Key、Token、Pepper 或私钥明文。

## 状态提交模式

```go
next, events, err := machine.Create(state, command, actorID)
if err != nil {
    return err
}

// 宿主在自己的事务中执行版本比较与原子提交。
err = repository.CompareAndSwap(ctx, state.Version, next, events)
```

SDK 的 `State.Version` 是乐观并发输入，不替代宿主事务。跨 Identity、Credential、Session 等聚合的修改仍由宿主协调。

## 认证链路

1. 宿主加载 `identity.State` 与 `credential.State`。
2. `identity.SnapshotPasswordResolver` 把绑定、账号和密码校验记录投影为 `authn.PasswordIdentity`。
3. `authn.PasswordAuthenticator` 使用注入的单向校验器验证密码。
4. `authn.Manager` 根据 `ApplicationAuthPolicy` 选择方法、拒绝禁用方法并检查必需证据。
5. 成功结果输出 `SecurityContext` 与 `audit.Event`。

`ApplicationAuthPolicy` 由宿主持久化和选择。请求中的 Tenant/App 必须与策略完全一致。

## Session 链路

`authn/session.Machine` 不生成 Session ID，不设置 Cookie。宿主使用安全随机数生成 ID，把返回快照持久化，再在传输层设置 Cookie。`SnapshotStore` 可把已加载快照投影为原有 `authn.SessionStore`。

`EvaluateSession` 产生的 Touch/超额撤销意图可交给 `Machine.ApplyEffects` 计算新状态，最终是否提交仍由宿主决定。

## Delegation 与 RunAs

Grant 经 `RequestGrant -> Approve（可选） -> Activate -> Revoke` 演进。`BeginRunAs` 校验同租户、Actor/Subject、有效期、Scope、资源和操作理由。`delegation.Validator` 同时适配 Token Exchange 与 `AuthorizationPipeline` 的逐次访问校验。

受限委托建议作为默认模式；管理员模拟用户仅在明确审计与审批制度下使用。委托 Token 继续禁止 Refresh，避免委托期限被 Refresh Family 延长。

## Modify 与约束

稳定约束种类包括：`tenant`、`project`、`attribute_filter`、`field_allow`、`field_deny`、`limit`。

- Tenant/Project：值必须相同，否则冲突；
- Field Allow：取交集；
- Field Deny：取并集；
- Limit：取最小值；
- Filter 和扩展类型：保留多条，由宿主按 AND 解释。

SDK 提供 `ConstraintApplier` 宿主边界，但不会生成 SQL 或操作数据库。

## 审计与错误

统一审计信封包含 Category、Action、Outcome、Code、Tenant/App、Actor/Subject、Resource、Credential/Session/Delegation ID、Permission、Reason 和状态版本。宿主必须在业务事务或可靠事件机制中落库。

`sdkerr.CodeOf` 和 `ClassOf` 支持包装错误；`middleware/httpauth.MapError` 提供 HTTP 边界参考映射，但核心包不依赖 HTTP。当前 sentinel error 支持 `errors.Is`；旧 insufficient-assurance 错误兼容匹配已删除，Step-up 统一使用 ErrStepUpRequired。

## 安全取舍

- SDK 提供 `net/http`/Gin 适配器，但它们只包装宿主 Handler，不监听端口。
- Snapshot 使用切片，强调确定性与可序列化；大规模数据由宿主建立索引。
- SDK 返回审计事件而不调用 Sink，避免状态提交失败但日志已成功的双写不一致。
- SDK 不直接应用业务数据约束，避免错误拼接 SQL；宿主的数据访问层必须理解并强制执行约束。
