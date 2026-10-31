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
| 授权决策 | `authorization.Decision`（import `authz-sdk/authz`） | Effect、Reason、Constraints、Source、RelationshipProof、AuditEvents；Allowed() 判断 |
| 委托 | `delegation.Grant` | 直接包含 resource.Selector；由 delegation.State 管理 |

根包 `authz-sdk`（包名 authz）负责 Registry、服务与组合协议；不再定义 Subject/Resource/Decision/Effect/Constraint，也不 re-export 别名。

`audit.Identity/Resource` 是审计信封；`credential.SubjectRef` 是凭证所有者引用；`relationship.Subject/Object/Decision` 是关系图输入输出，不是授权旧模型别名，不提供相互桥接。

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
- 逐请求委托只接受 `DelegationAccessEvaluator`，通过 `WithDelegationAccessEvaluator` 注入；Mode 必须显式 restricted/impersonation，不把空 Mode 当 restricted。
- `delegation.Validator.ValidateDelegation` 服务于 Token Exchange 的范围审批，是不同用途的真实协议，不是已删除的无 Mode 访问验证回退。

```go
import (
    "context"
    "authz-sdk/authn"
    authorization "authz-sdk/authz"
    "authz-sdk/resource"
)

// 可直接用作基础授权后端；实际实现必须校验权限和租户。
func deny(_ context.Context, _ authn.Principal, _ string, _ resource.Resource) (authorization.Decision, error) {
    return authorization.Deny("not granted", "policy"), nil
}
```

## HTTP 与 Gin

仅提供 `RequireSecurity`、`RequireSecurityWithConstraints`；没有 Require/RequireWithConstraints、WithPrincipal、PrincipalFromContext。用 WithSecurityContext / SecurityContextFromContext。Modify 必须经宿主 ConstraintApplier 执行，否则拒绝。

## Token

所有 Access Token（用户与服务）都要求正数 assurance、非空 amr、非零且不晚于当前时间的 auth_time；用户保留真实登录/MFA 证据，M2M 保留客户端认证证据。JWT issuer/verifier 及 TokenIdentity.Validate 拒绝缺证据输入。Issuer 自动生成 jti/iat/nbf 是签发职责，不是旧格式回填认证事实。

## 委托和证明

appreg 仅管理应用/安装/AppGrant，不再保存旧 Delegation。宿主在批准/激活 delegation.Grant 时验证安装与 Scope/Audience，并在停用/卸载时协调撤销 Grant/RunAs Session。

MFA 只通过 ActivateTOTP / ActivateWebAuthn 激活；恢复只通过 PrepareCredentialReplacement / ConfirmCredentialReplacement 完成。不存在无证明 Activate/Complete 拒绝桩。

## 数据迁移

旧 JSON、旧 Token、下游旧字段不保证继续可用。上线前由宿主离线迁移可信快照、重建/撤销旧会话、重新签发凭证；不得在 SDK 增加旧格式接受分支。KMS 旧密钥保留窗口和 Refresh 重用检测是正常安全生命周期，不作为兼容代码删除。
