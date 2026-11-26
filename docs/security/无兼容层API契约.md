# 无兼容层 API 契约

本文描述当前源码，取代历史兼容策略。SDK 不提供旧模型别名、转换器、Deprecated 拒绝桩或旧数据回填。

## 唯一模型

| 用途 | 类型 | 说明 |
|---|---|---|
| 认证/授权身份 | `authn.Principal` | Type、ID、TenantID、Actor、Attributes；不保存认证 Methods/Assurance |
| 完整认证事实 | `authn.SecurityContext` | Principal、Credential、CredentialEffects、SessionEffects |
| 认证证据 | `authn.AuthenticationEvidence` | Method、Provider、VerificationID、Assurance、AuthenticatedAt |
| 授权目标 | `resource.Resource` | 使用 Kind，不使用旧 Type；Attributes 为 map[string]any |
| 范围 | `resource.Selector` | TenantIDs/AppIDs/Kinds/Namespaces/ProjectIDs/IDs、类型化 Predicates |
| 授权决策 | `authorization.Decision`（import `github.com/watertreestar/authz-sdk/authz`） | Effect、Reason、Constraints、Source、RelationshipProof、AuditEvents；Allowed() 判断 |
| 委托 | `delegation.Grant` | 直接包含 resource.Selector；由 delegation.State 管理 |

根包 `github.com/watertreestar/authz-sdk`（包名 authz）负责 Registry、服务与组合协议；不再定义 Subject/Resource/Decision/Effect/Constraint，也不 re-export 别名。

`audit.Identity/Resource` 是审计信封；`credential.SubjectRef` 是凭证所有者引用；`restriction.Subject` 是业务封禁的存储所有者引用；`relationship.Subject/Object/Decision` 是关系图输入输出，不是授权旧模型别名，不提供相互桥接。

启用 `accountsystem` 时，`Principal.Type` 仍为 `user`，`Principal.ID` 使用 `accountsystem.SubjectID(system, localID)` 生成的规范内部 ID。账号体系通过身份 ID 贯穿现有状态和 Token，不新增平行 Principal 模型。所有账户引用及授权/撤销键必须保留完整 ID；`LocalID` 仅用于显示或受控的宿主映射。见 [多账号体系](多账号体系.md)。

## 认证结果

`AuthResult` 只含 Status、SecurityContext、AuditEvents、Err。使用 `AuthenticatedContext(security)` 构建结果，调用方必须提供真实 Evidence；Manager 不会依据认证器名称、旧 Principal 或额外强度参数制造证据。Manager 拒绝空 Evidence、空 Method、非正 Assurance、缺失/未来 AuthenticatedAt。

Session/Session Record 独立持有 Evidence，Rotate 深拷贝并保留证据。Step-up 与 EffectiveAssurance 只从 Evidence 推导，不回退 Principal。

## 边界的安全零值

`ScopeUnrestricted` / `AudienceUnrestricted` 为 true 才显式不限制对应维度。false（包括零值）表示使用集合：空集合拒绝所有。不存在 ScopeBound/AudienceBound 的旧字段或双格式解析。

密码、API Key、Session 记录和身份投影遵循该规则。新生成的 API Key 记录默认受限空集合，宿主必须授予范围。TOTP/WebAuthn 等附加证明及 mTLS/HMAC 认证器显式声明其证明本身不带 Scope/Audience 限制；业务权限仍需经过基础授权，多凭证合并不能扩大另一凭证范围。

## 授权接口

- 基础 `authz.Authorizer.Authorize(ctx, authn.Principal, permission, resource.Resource)` 返回 `authorization.Decision`。
- `AuthorizationPipeline` 仅实现 `SecurityAuthorizer.AuthorizeSecurity`，包裹基础 Authorizer 并校验凭证、租户、委托、Selector、ReBAC 和约束。
- Ladon/tenant.Authorizer 直接实现同一基础协议；无 LegacyAdapter 或 Principal/Subject 转换。
- `AuthorizationChecker` 围绕完整 `SecurityAuthorizer` 提供嵌套 All/Any 和批量决策，仍返回规范 Decision；Modify 的数据约束必须执行。见 [组合与批量鉴权](组合与批量鉴权.md)。
- `safewindow.Authorizer` 在原授权结果上增加当前场景窗口检查；不会修改全局认证时间或强度。OpenSafe 仅消费宿主真实验证后创建的内部 Proof，状态与审计由宿主原子提交。见 [场景二次验证](场景化二次验证窗口.md)。
- 逐请求委托只接受 `DelegationAccessEvaluator`，通过 `WithDelegationAccessEvaluator` 注入；Mode 必须显式 restricted/impersonation，不把空 Mode 当 restricted。
- `delegation.Validator.ValidateDelegation` 服务于 Token Exchange 的范围审批，是不同用途的真实协议，不是已删除的无 Mode 访问验证回退。

```go
import (
    "context"
    "github.com/watertreestar/authz-sdk/authn"
    authorization "github.com/watertreestar/authz-sdk/authz"
    "github.com/watertreestar/authz-sdk/resource"
)

// 可直接用作基础授权后端；实际实现必须校验权限和租户。
func deny(_ context.Context, _ authn.Principal, _ string, _ resource.Resource) (authorization.Decision, error) {
    return authorization.Deny("not granted", "policy"), nil
}
```

## HTTP、chi 与 Gin

底层适配器提供 `Authentication`、`OptionalAuthentication`（HTTP）、`RequireSecurity`、`RequireSecurityWithConstraints`、`RequireSecurityWithEnforcementPlan`。身份上下文使用 `WithSecurityContext` / `SecurityContextFromContext`；没有 WithPrincipal、PrincipalFromContext。

推荐通过 `security.New(Config)` 装配，再用 `httpauth.Bind`、`chiauth.Bind` 或 `ginauth.Bind` 声明 `security.Public()` / `Optional(system)` / `Require(system)` 路由策略。这里的 `security.Require` 是策略构造器；详情见 [声明式路由](统一装配与声明式路由安全.md)。Modify 必须经宿主数据执行器成功执行，否则拒绝；公开路由清除继承身份，Optional 只在凭证缺席时匿名。

`security.Embedded(profile, permission).Resource(resolver)` 使用独立的嵌入能力上下文，不创建 Principal 或用户登录。`embedded.Capability.Resource` 仍使用规范 `resource.Resource`，协议 JSON 通过私有字段投影使用 snake_case，禁止 Attributes。所有普通策略清除继承的嵌入授权。

`security.Anonymous(profile, permission).Publication(resolver).Resource(resolver)` 校验当前公开发布，`security.Shared(profile, permission).Resource(resolver)` 接受长期分享密钥或其短凭据；通过 `Config.Shares` 装配。二者默认只读，写操作需发布与路由 `.Write()` 双重明确批准。`sharing.Authorization` 是发布能力上下文，不是另一套身份模型；`sharing.Capability.Resource` 同样使用 `resource.Resource`。所有策略清除继承的分享授权。见 [匿名与分享](匿名访问公开发布与长期分享凭据.md)。

## 业务票据、设备与事件

`ticket.Binding` 以完整 Scope/Subject/Purpose/Resource 约束一次性业务票据；`embedded.Application/Launch/Grant` 是独立应用能力协议状态。`trusteddevice.Owner` 是持久化所有者键，保留账号体系规范 SubjectID；Verify 输出现有 `risk.Device`，不会制造认证 Evidence。

`sharing.Publication/Grant/Approval` 分别表示发布策略、衍生短凭据和宿主内部的单次管理批准。只有显式 `ticket.PersistentAccess` 允许无固定期限；`SingleUse` 与 `Access` 仍必须限时。分享检查必须经过 `sharing.Service` 复核当前发布，不能仅调用底层票据 Verify。不同用途的票据不互换，分享凭据不作为 Bearer/Embed 或用户登录证明。

新增服务的写入通过宿主原子 Store.Commit 返回 `transition.CommitReceipt`，绑定确切计划摘要及提交期限。`events.Dispatcher` 只读取已提交 `audit.Event`，按稳定订阅 ID 维护至少一次投递回执；业务安全状态不能异步等待订阅器更新。详见 [票据](通用业务票据.md)、[嵌入协议](受限嵌入票据协议.md)、[设备](可信设备.md)、[订阅](已提交事件订阅.md)。

## Token

所有 Access Token（用户与服务）都要求正数 assurance、非空 amr、非零且不晚于当前时间的 auth_time；用户保留真实登录/MFA 证据，M2M 保留客户端认证证据。JWT issuer/verifier 及 TokenIdentity.Validate 拒绝缺证据输入。Issuer 自动生成 jti/iat/nbf 是签发职责，不是旧格式回填认证事实。

## 委托和证明

appreg 仅管理应用/安装/AppGrant，不再保存旧 Delegation。宿主在批准/激活 delegation.Grant 时验证安装与 Scope/Audience，并在停用/卸载时协调撤销 Grant/RunAs Session。

MFA 只通过 ActivateTOTP / ActivateWebAuthn 激活；恢复只通过 PrepareCredentialReplacement / ConfirmCredentialReplacement 完成。不存在无证明 Activate/Complete 拒绝桩。

## 数据迁移

旧 JSON、旧 Token、下游旧字段不保证继续可用。上线前由宿主离线迁移可信快照、重建/撤销旧会话、重新签发凭证；不得在 SDK 增加旧格式接受分支。KMS 旧密钥保留窗口和 Refresh 重用检测是正常安全生命周期，不作为兼容代码删除。
