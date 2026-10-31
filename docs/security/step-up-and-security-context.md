# 安全上下文与增强认证设计

## 1. 目标与边界

本设计补齐“认证结果如何安全进入授权”和“敏感操作如何要求重新认证”两个闭环。实现仍是纯 Go SDK：不启动 HTTP 服务，不查询或写入数据库、Redis、文件，不生成 MFA 验证码，也不持久化 Challenge。

宿主负责加载凭证和授权状态、完成密码/TOTP/WebAuthn 等交互、提交 Session 副作用、保存 Refresh Family、发布 Endpoint 和执行事务。

## 2. 核心模型

`Principal` 只回答调用者是谁；`CredentialContext` 记录本次凭证允许使用的 Scope、Audience、过期时间、认证方式、认证时间、强度和委托标识；二者组成 `SecurityContext`。

边界显式建模：`ScopeUnrestricted` / `AudienceUnrestricted` 为 true 时不限制该维度；false（包括旧记录缺省零值）时集合生效，空集合拒绝所有。不存在旧记录隐式放宽。

多凭证指向同一主体时，Scope 和 Audience 取交集，过期时间取最早值，认证证据合并；主体、租户或 Actor 不一致时拒绝。

## 3. Step-up 规则

`StepUpRequirement` 同时支持：

- `MinimumAssurance`：操作要求的最低认证强度；
- `MaximumAge`：认证证据允许的最大年龄；
- `RequiredMethods`：必须出现的认证方式，例如密码加 TOTP。

配置 `MaximumAge` 后，最低强度和每个必需方式都必须由窗口内且不晚于当前时间的证据满足。Access Token 缺少认证证据时签发/验证直接拒绝。

失败返回可被 `errors.Is(err, ErrStepUpRequired)` 识别的 `StepUpChallenge`。Challenge 只包含当前强度、缺失方式和是否过旧，不包含凭证材料。

## 4. 统一授权顺序

`AuthorizationPipeline.AuthorizeSecurity` 固定执行：

1. 校验 Principal、Tenant 和 Permission；
2. 拒绝已过期凭证；
3. 拒绝受限但为空的 Audience；
4. 校验 Credential Scope；
5. 校验资源租户；
6. 对 Subject 调用基础 Authorizer；
7. 存在 Actor 时要求 `DelegationID`；
8. 校验 Actor 租户并再次授权；
9. Subject 与 Actor 都允许后合并 `Constraint`。

这保证角色权限不能扩大 Token/API Key 的 Scope，服务代表用户调用也不能只检查用户或只检查服务。

## 5. Token 与 Refresh

JWT 支持 `auth_time`、`amr`、`assurance`、`app_id` 和 `delegation_id` 往返。签发器可以补充 `iss`、`jti`、`iat`、`nbf`、认证版本并缩短有效期，但不得改写主体、Scope、Audience、认证证据或委托边界。

Refresh Token 创建优先使用 `IssueWithPolicy`。用户客户端必须同时满足 `AllowRefresh` 和 `RefreshTokenTTL`；Service/M2M 默认拒绝，只有显式配置 `AllowServiceSubjects` 才开放；带委托标识的 Token 拒绝刷新。

## 6. Session 副作用

`EvaluateSession` 是纯函数。滑动过期和超额 Session 不直接调用 Store 写接口，只在 `SecurityContext.SessionEffects` 返回 `touch` 或 `revoke_excess` 意图。宿主应在自己的事务和并发控制中决定是否提交。

## 7. 严格模型

- AuthResult 不再重复保存 Principal、Method、Assurance；只从 SecurityContext 获取。
- Principal 不包含 Methods/Assurance；认证证据只来自 Credential.Evidence，不回填或推测。
- HTTP/Gin 仅提供 RequireSecurity / RequireSecurityWithConstraints。
- Session 直接持有 Evidence；已删除 Store 写兼容接口，写操作通过 SessionEffects 交给宿主。
- 不自动把普通认证升级成 MFA，宿主必须完成真实认证并重新签发凭证。

## 8. 非目标

Account、IdentityBinding、PasswordAuthenticator、TOTP 核心验证、WebAuthn 注册/断言结果状态、管理员 RunAs 子 Session 均已在后续闭环中实现。本设计仍不负责 OIDC/SAML HTTP Endpoint、WebAuthn Ceremony Challenge 的生成和持久化、设备 UI、KMS/JWKS HTTP 发布或审计持久化；这些属于宿主交互和基础设施边界。

本文件聚焦 SecurityContext 与 Step-up。上述后续能力的最终状态以 [IAM SDK 最终闭环说明](iam-final-closure.md) 为准。
