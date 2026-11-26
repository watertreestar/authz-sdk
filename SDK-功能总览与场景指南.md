# SDK 功能总览与场景指南

> 2026-10-30 更新：已完成二次复审复验，包括 OAuth 真实 AuthTime/AMR/Assurance、Confidential Refresh 客户端证明、HTTP HMAC 真实请求绑定、Cookie/CSRF、统一组合授权、AppGrant 运行时撤销、主体生命周期策略和 Gin 权限路由失败回滚。设计与证据见 [二次复审审计](docs/review/IAM-SDK-设计方案二次复审审计.md)。

## IAM 核心能力与使用场景

| 场景 | 推荐组合 | 宿主职责 |
|---|---|---|
| 移动端 | Public Client + Authorization Code/PKCE + 短期 Access Token + Refresh Family | Authorization/Token Endpoint、安全存储 Refresh Token、设备风控 |
| PC Web | Password/OIDC 适配器 + `authn/session` + SessionAuthenticator + CSRF | 生成随机 Session/CSRF Token、选择 Cookie Policy 并提交 Session 快照 |
| 桌面端 | 系统浏览器登录结果 + Bearer/JWT，必要时设备 API Key | 回调协议、系统凭证库和 Token 安全保存 |
| 服务间认证 | Client Secret/API Key 或 mTLS + Client Credentials + JWT | KMS/HMAC Key Provider、客户端登记和限流 |
| 认证编排 | `ApplicationAuthPolicy` + `authn.Manager` | 为 Tenant/App 加载策略和凭证快照 |
| 多租户授权 | `tenant.Machine` + `tenant.Evaluator` + `AuthorizationPipeline` | 原子保存授权快照，把业务资源映射为 Resource |
| 客服代办/管理员 RunAs | `delegation.Machine` + Validator + RunAs Session | 审批流程、理由采集、父 Session、可靠审计落库 |
| 数据级授权 | `EffectModify` + Constraints | 在 Repository/查询构造层强制应用约束 |
| 外部身份登录 | `federation` 信任证据 + 供应/链接状态机；可选 `federation/oidcclient` 外部 OIDC 适配 | 浏览器绑定的单次尝试、回调、会话与事务提交；SAML 网络及密码学验证 |
| 关系授权 | `relationship.Snapshot` 或外部 Checker | 加载关系快照或接入关系引擎，提供 Caveat Context |
| 跨租户应用访问 | Active AppGrant + `AppGrantTokenService` + 状态验证器 | 验证 Consumer Client，原子加载 Grant 并在 Token 使用时复核状态 |
| 隐私与合规 | `compliance.Machine` + 宿主效果执行 | 法律保留数据、删除/导出任务、对象存储和完成证明 |

认证回答“是谁、如何证明以及凭证边界”，授权回答“能否对资源执行操作”。业务处理器应只接收已经验证的 `SecurityContext` 和 `Decision`，并在 `EffectModify` 时先应用约束。移动端、PC 端只是传输与凭证保存方式不同，共用相同的身份、策略、授权和审计模型。

## 1. 文档目的

本文是 `authz-sdk` 的总功能入口，回答四个问题：

1. SDK 已经提供哪些能力；
2. 这些能力适合哪些业务场景；
3. 移动端、PC/Web 端和后端服务应如何完成认证；
4. 认证成功后，业务服务应如何执行多租户授权。

本文描述的是当前源码已经实现的能力，不把长期规划当作已完成功能。

## 2. SDK 定位

这是一个服务端 Go SDK，不是独立认证服务器，也不是移动端或前端客户端库。

它采用“函数核心、命令外壳”的方式：宿主加载状态和密钥，SDK 执行纯计算或状态转换，然后宿主决定是否持久化结果、如何开启事务以及如何通过 HTTP、RPC 或消息系统暴露能力。

```text
移动端 / PC / 浏览器 / 第三方服务
              |
              | HTTPS、RPC 或消息协议（宿主负责）
              v
       宿主应用或认证服务
       - 加载账号、凭证和状态
       - 调用 authz-sdk
       - 原子保存新状态和事件
       - 返回 Session 或 Token
              |
              v
          authz-sdk
       模型 + 密码学 + 状态机 + 授权决策
```

SDK 不执行以下动作：

- 不监听端口，不提供登录、Token、Refresh 或 JWKS HTTP Endpoint；
- 不访问数据库、Redis、文件系统或远程 KMS；
- 不保存用户、密钥、Session、Token 黑名单或审计日志；
- 不决定移动端安全存储、可信代理、TLS 和 CORS 部署策略；SDK 提供 Cookie 安全策略与 CSRF 请求校验原语；
- 不替代宿主的限流、防爆破、在线风控、MFA/WebAuthn 交互、账号恢复通知和运营流程；SDK 只提供这些领域的验证与状态机核心。

## 3. 能力总表

| 领域 | 当前能力 | 主要包 |
|---|---|---|
| 认证主体 | User/Service Principal、Actor、属性；认证方式和强度位于 Evidence | `authn`、根包 |
| 认证编排 | First/Any/All、多凭证冲突、防认证降级、租户边界 | `authn.Manager` |
| 扩展认证 | HMAC canonical request/nonce、OIDC Callback、TOTP、WebAuthn、短信验证适配 | `authn` |
| 安全上下文 | Principal、凭证 Scope/Audience、过期时间、认证证据和会话副作用 | `authn.SecurityContext` |
| 增强认证 | 最低认证强度、认证时效、必需方式和结构化 Challenge | `authn.EvaluateStepUp` |
| 场景二次验证 | 绑定账号/会话/场景的固定窗口、一次性真实证明、开启/检查/关闭及授权装饰器 | `safewindow`；[接入](docs/security/safe-windows.md) |
| 业务票据与嵌入授权 | 一次性业务消费、外部应用资格和精确资源范围、短时 iframe 授权与逐请求撤销校验 | `ticket`、`embedded`、`security.Embedded`；[协议](docs/security/embedded-protocol.md) |
| 匿名公开与长期分享 | 默认只读的公开视图、长期分享密钥及缩权短凭据、暂停/恢复/轮换/撤销；无需外部应用后端 | `sharing`、`security.Anonymous/Shared`；[接入](docs/security/public-sharing.md)、[权限来源](docs/security/embed-permission-grants.md) |
| 可信设备 | 新鲜二次验证登记、设备秘密持有校验、在线失效、列表及撤销 | `trusteddevice`；[接入](docs/security/trusted-devices.md) |
| 事件订阅 | 已提交 Outbox、稳定订阅过滤、持久租约和至少一次重试 | `events`；[接入](docs/security/event-subscriptions.md) |
| 浏览器会话 | Session 加载协议、Cookie Policy、CSRF、绝对/空闲过期、版本和数量扩展点 | `authn`、`authn/lifetime`、`middleware` |
| 记住我与终端管理 | 普通/Remember Me 固定期限、账号体系绑定 Service、终端状态查询、原子退出其他设备 | `authn/lifetime`、`loginflow`；[接入](docs/security/session-management.md) |
| 业务封禁 | 按应用/业务/等级限制、永久或到期解除、Subject/Actor 共同检查 | `restriction`；[接入](docs/security/business-restrictions.md) |
| 密码 | Argon2id、随机盐、Pepper Provider、参数上限、重哈希判断 | `credential/password` |
| API Key | 一次性明文、Public ID、HMAC 摘要、过期/撤销验证 | `credential/apikey` |
| Client Secret | 与 API Key 隔离的前缀和摘要，适配 Client Credentials | `credential/apikey` |
| Access Token | Ed25519/EdDSA 和 RSA/RS256 JWT 签发与验签 | `jose` |
| 签名密钥 | Staged/Active/Retired/Revoked、原子轮换和时间窗口 | `keyring` |
| Refresh Token | 不透明 Token Family、单次轮换、旧 Token 重用整族撤销 | `credential/refresh` |
| mTLS | 只接受 Go `VerifiedChains` 中已验证的客户端证书 | `authn` |
| M2M | Client、Audience、Scope 降权、Client Credentials | 根包 |
| 委托调用 | Token Exchange、Subject/Actor、DelegationValidator、范围交集 | 根包、`delegation` |
| 统一安全授权 | Scope、租户、Subject/Actor、Selector、ReBAC、委托和约束的固定 AND 交集 | `AuthorizationPipeline` |
| 组合与批量鉴权 | 嵌套 AND/OR、约束交集或保留所选分支、逐资源批量决策和错误 | `AuthorizationChecker`；[接入](docs/security/composed-authorization.md) |
| 权限注册 | Capability、Permission、API、Module、Feature | 根包 Registry |
| 权限依赖 | DAG、闭包、拓扑排序、级联撤销分析 | `dep`、Registry |
| 多租户授权 | Tenant、Project、Role、Assignment、Entitlement、Policy | `tenant` |
| 授权语义 | RBAC、ABAC、项目范围、过期授权、Deny 优先、默认拒绝 | `tenant`、`authz` |
| 应用生命周期 | 应用注册、发布、安装、卸载、Scope/Audience、委托审批 | `appreg` |
| 身份联邦 | OIDC/SAML Provider、ClaimMapping、Issuer+Subject 身份和供应决策 | `federation` |
| 强认证 | TOTP 验证、Passkey 元数据与计数器、恢复码和账户恢复 | `mfa`、`recovery` |
| 客户端断言 | `private_key_jwt` 严格验证、算法白名单和 JTI 重放扩展点 | `clientassertion` |
| 登出协调 | Local/Tenant/Global Logout 纯效果规划 | `logout` |
| 跨租户应用授权 | Provider/Consumer/Client 绑定、AppGrant 状态机、短期发证与运行时复核 | `appreg`、`grant` |
| 关系授权 | Schema、Tuple、主体集合、并/交/差/计算 Userset、Caveat、证明路径和外部引擎契约 | `relationship` |
| 风险决策 | 设备可信、异常信号和 Allow/StepUp/Deny | `risk` |
| 轮换协调 | Signing Key、Pepper、Digest Key 的迁移和保留状态机 | `rotation` |
| OAuth 协议核心 | Public/Confidential Client、Consent、Authorization Code、PKCE S256 | `oauthflow` |
| 统一资源范围 | Selector 校验、匹配、包含、交集和 Delegation 适配 | `resource`、`delegation` |
| 合规工作流 | 数据保留、隐私删除、合规导出和审计聚合 | `compliance` |
| 请求适配 | `net/http`/Gin 凭证提取、认证、授权、CSRF 与 API 权限路由登记 | `middleware` |

## 4. 认证与授权的区别

认证回答“调用者是谁、用什么方式证明身份”。授权回答“这个身份能否对这个资源执行某个动作”。

```text
凭证
  -> Authenticator / TokenVerifier
  -> Principal
  -> Subject + Actor
  -> Authorizer
  -> Allow / Deny / Modify
```

认证成功不代表具有业务权限。JWT 签名正确只证明 Token 未被篡改，还必须继续检查租户、Audience、Scope、角色、项目、资源属性和显式拒绝策略。

## 5. 场景选择

### 5.1 移动端 App

推荐组合：短期 Access Token + 可轮换 Refresh Family + 稳定服务端 Session。需要立即撤销/空闲超时时启用严格用户模式，而非仅验签。

```text
移动端提交账号凭证
  -> 宿主登录 Endpoint
  -> password.Verify
  -> 宿主加载账号状态和认证策略
  -> 可信内部 LoginProof
  -> loginflow.PlanLogin（多平台准入与版本守卫）
  -> 签名与 FinalizeLogin
  -> 宿主原子提交 Session / Family / Token / Proof / 审计
  -> 提交成功后返回，移动端安全存储
```

后续请求携带 Bearer Token。业务服务通过 `jose.Verifier{RequireUserSession:true}` 验签并经权威 Resolver 检查在线生命周期，再通过授权管线授权。前台合格交互可显式条件 Touch；后台/Refresh 不保活。Public Client 刷新、踢出、全端版本屏障均有 `loginflow` 计划，事务由宿主实现。Confidential Client 新模式刷新证明适配、Refresh 内省及 OAuth Code 原子建链已补齐，见 [适配接入](loginflow/ADAPTERS.md)。

完整 SDK 内存旅程见 `loginflow/lifecycle_integration_test.go`（真实 JWT，非网络 E2E）；迁移及宿主多节点验收见 [发布检查](loginflow/RELEASE.md)。

移动端职责：

- 使用系统 Keychain/Keystore 保存 Refresh Token；
- Access Token 尽量只保存在内存；
- 遇到 401 时执行一次受控刷新，避免并发刷新风暴；
- 不在客户端内嵌 Client Secret、Pepper 或 JWT 私钥。

宿主职责：提供登录、Authorization、Token 与刷新 Endpoint，调用 `oauthflow` 校验 Public Client、PKCE、Consent 和授权码单次消费；同时负责设备风控、MFA、限流及原子保存状态。Go SDK 通常运行在服务端，不直接嵌入 iOS/Android 应用。

支付、修改安全设置等敏感操作应额外调用 Step-up 判断。服务端返回 401 和不含秘密的 Challenge 信息，移动端完成密码、TOTP、WebAuthn 等宿主流程后换取带新认证证据的 Token。SDK 不实现验证码或设备 UI。

### 5.2 PC 原生客户端

PC 客户端与移动端类似，优先使用短期 Access Token 和轮换 Refresh Token。凭证应放入操作系统凭证库，例如 Windows Credential Manager、macOS Keychain 或 Linux Secret Service。

如果 PC 客户端不能安全保存 Secret，应把它视为 Public Client，不应使用固定 Client Secret 证明客户端身份。SDK 的 `oauthflow` 可验证 loopback 回调、授权码和 PKCE S256；Authorization/Token HTTP Endpoint、浏览器跳转和实际 Token 签发仍由宿主实现。

### 5.3 浏览器 Web 与管理后台

服务端渲染或同域后台推荐不透明 Session：

```text
浏览器 Cookie
  -> 宿主提取 Session ID
  -> SessionStore 加载 Session
  -> authn.SessionAuthenticator
  -> authn.Manager
  -> Principal
```

宿主必须设置 `Secure`、`HttpOnly`、合适的 `SameSite`，并提供 CSRF 防护。SDK 只定义 Session 加载和生命周期扩展接口，不保存 Cookie 或 Session。

管理后台的导出、退款、角色变更等操作可使用 `RequireSecurity` 声明增强认证条件。Session 评估只返回 `touch` 或超额撤销意图，宿主在自己的事务中决定是否提交，不会由 SDK 写入 Session Store。

SPA 也可以使用 Bearer Token，但应慎重评估 XSS 风险。不要把长期 Refresh Token 放入可被普通 JavaScript 读取的存储中。

### 5.4 后端微服务与定时任务

推荐 Client Credentials：每个服务或工作负载拥有独立 Client Secret、API Key、mTLS 身份或 KMS 私钥。

```text
服务凭证
  -> ClientCredentialVerifier
  -> Registry.ResolveClientScopes
  -> 生命周期策略取最严格 TTL
  -> jose.Issuer
  -> 短期服务 Access Token
```

Client 的 `GrantedScopes` 是最大授权，单次请求只能申请其子集；`AllowedAudiences` 限制 Token 能发送给哪些服务。

### 5.5 多租户 SaaS

使用 `tenant` 状态机管理租户、项目、角色、角色继承、角色分配、订阅权益和策略。所有主体和资源都应明确携带 `TenantID`，项目资源还应携带 `ProjectID`。

SDK 会执行：

- 主体租户与资源租户一致性检查；
- 租户级授权向项目继承；
- 项目级授权只作用于指定项目；
- 过期角色分配过滤；
- Module/Feature Entitlement 过滤；
- 显式 Deny 优先；
- ABAC 条件 AND 计算；
- Subject 与 Actor 权限取交集。

### 5.6 第三方应用安装

使用 `appreg` 管理应用注册、发布、租户安装、Scope、Audience 和 AppGrant；委托独立使用 `delegation.Grant`。安装记录可投影为现有 M2M Client、租户角色和授权绑定。

应用凭证通过 `credential/apikey` 生成 Client Secret；应用状态本身不保存明文 Secret。宿主负责一次性交付和持久化摘要记录。

### 5.7 代表用户调用与 Token Exchange

当网关或第三方应用代表用户调用下游服务时：

- `Subject` 是最终用户；
- `Actor` 是实际调用服务；
- 必须存在有效 `DelegationApproval`；
- 新 Token 的 Scope 是源 Token、委托授权和请求 Scope 的交集；
- 新 Token 的有效期不得超过源 Token、委托有效期和平台策略；
- 授权结果要求 Subject 和 Actor 都允许。

## 6. 认证能力使用方式

多账号体系接入：同一应用需要用户端、管理端或商家端独立认证时，使用 `accountsystem` 注册命名的认证/授权入口。`SubjectID(system, localID)` 将同名本地账号映射为不同内部身份，贯穿账户、权限分配、Token、Session 和 `loginflow.Scope`；浏览器通过不同 Cookie 名同时登录。体系名称不授予权限。配置、存储边界和已有数据迁移见 [多账号体系](docs/security/account-systems.md)。

### 6.1 密码注册和验证

```go
hasher, err := password.NewHasher(password.DefaultParams, myPepperProvider)
verifier, err := hasher.Hash(ctx, []byte(rawPassword))

record := credential.Record{
	ID:       credentialID,
	Kind:     credential.KindPassword,
	Subject:  credential.SubjectRef{Type: credential.SubjectUser, ID: userID, TenantID: tenantID},
	Verifier: verifier,
}

next, events, err := credential.NewMachine().Register(state, record, operatorID)
```

登录时宿主按账号定位凭证记录，然后验证：

```go
result, err := hasher.Verify(ctx, []byte(rawPassword), record.Verifier)
if err != nil || !result.Valid {
	// 对外统一返回认证失败，禁止泄漏账号是否存在。
}
if result.NeedsRehash {
	// 使用当前参数和当前 Pepper 重新生成 verifier，再走凭证轮换。
}
```

SDK 不提供账号查询和登录 Endpoint。Pepper 由宿主 Provider 提供，不能写入数据库或事件。

### 6.2 API Key

```go
generator, _ := apikey.NewAPIKeyGenerator(myDigestKeyProvider)
issued, err := generator.Generate(ctx, credentialID, subjectRef, expiresAt)

// issued.Plaintext 只显示和交付一次。
// issued.Record 交给 credential.Machine 注册并由宿主保存。
```

请求认证时，使用 `apikey.NewAPIKeyVerifier` 注入宿主的记录解析器和摘要密钥 Provider，再传入 `authn.NewAPIKeyAuthenticator`。

### 6.3 JWT 签发

```go
issuer, _ := jose.NewIssuer(jose.IssuerConfig{
	Issuer:      "https://identity.example",
	Algorithm:   keyring.AlgorithmEdDSA,
	Keys:        mySigningKeyProvider,
	MaxTokenTTL: 15 * time.Minute,
})

issued, err := issuer.IssueToken(ctx, authz.TokenIssueRequest{
	Identity: authz.TokenIdentity{
		Subject:  subject,
		Scopes:   []string{"order:read"},
		Audience: []string{"order-service"},
	},
	TTL: 10 * time.Minute,
})
```

私钥只通过 `keyring.SigningKeyProvider` 临时返回，不进入 `keyring.State`。

### 6.4 JWT 验证

```go
verifier, _ := jose.NewVerifier(jose.VerifierConfig{
	Issuer:            "https://identity.example",
	AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA},
	Keys:              myVerificationKeyResolver,
	MaxTokenTTL:       15 * time.Minute,
	StatusValidator:   myTokenStatusValidator,
})

identity, err := verifier.VerifyToken(ctx, rawToken, "order-service")
```

验签会检查 `alg`、`kid`、issuer、audience、`iat`、`nbf`、`exp`、最大寿命、主体、租户、Actor 和密钥时间窗口。`TokenStatusValidator` 可连接宿主的 `jti` 撤销表或主体认证版本；含 `app_grant_id` 的 Token 必须配置 `AppGrantTokenStatusValidator`，否则失败关闭。

### 6.5 Refresh Token

```go
machine, _ := refresh.NewMachine(refresh.Config{
	Keys:         myDigestKeyProvider,
	MaxFamilyTTL: 30 * 24 * time.Hour,
})

transition, err := machine.Issue(ctx, state, refresh.IssueRequest{
	Subject:  subjectRef,
	Audience: []string{"mobile-app"},
	Scopes:   []string{"order:read"},
	TTL:      30 * 24 * time.Hour,
})
```

刷新时调用 `Rotate`。成功后必须原子保存新状态；如果 `Outcome == OutcomeReuseDetected`，同样必须提交返回的整族撤销状态。仅检查 `error` 而忽略 Outcome 是错误用法。

### 6.6 多认证方式编排

```go
manager, _ := authn.NewManager(
	authn.ModeAny,
	sessionAuthenticator,
	bearerAuthenticator,
	apiKeyAuthenticator,
	mtlsAuthenticator,
)

result := manager.Authenticate(ctx, request)
```

只要请求携带了某种无效凭证，Manager 就拒绝请求，不会降级到更弱的认证方式。

### 6.7 安全上下文与增强认证

认证结果只包含完整 `SecurityContext`；通过 `result.SecurityContext.Principal` 读取身份，强度和方式从 Credential.Evidence 派生：

```go
security := result.SecurityContext

err := authn.EvaluateStepUp(security, authn.StepUpRequirement{
	MinimumAssurance: 2,
	MaximumAge:       10 * time.Minute,
	RequiredMethods:  []authn.AuthMethod{authn.MethodPassword, authn.MethodTOTP},
}, time.Now())
```

JWT 可携带 `auth_time`、`amr`、`assurance`、`app_id`、`client_id`、`nonce`、`delegation_id` 和 `app_grant_id`。Access Token 必须包含非零 auth_time、非空 amr 与正数 assurance；缺少这些字段时签发和验证均拒绝，不再接受旧格式 Token。

### 6.8 Refresh 策略

优先调用 `IssueWithPolicy`，使 `AllowRefresh` 和 `RefreshTokenTTL` 在创建 Family 前生效。Service/M2M 和带 `DelegationID` 的请求默认禁止 Refresh；只有宿主明确设置 `AllowServiceSubjects` 才能为服务主体开放，委托 Token 始终不应刷新。

### 6.9 统一安全授权

```go
pipeline, _ := authz.NewAuthorizationPipeline(baseAuthorizer, registry)
decision, err := pipeline.AuthorizeSecurity(ctx, security, "order:cancel", resource)
```

管线先限制凭证 Scope 和租户，再计算 Subject 权限；存在 Actor 时还要求 `DelegationID`，并对 Actor 执行第二次授权。只有两者都允许才合并约束。`order:read` Scope 不能调用 `order:cancel`，即使主体角色本身拥有该权限。

## 7. 授权能力使用方式

### 7.1 注册业务能力与权限

```go
registry := authz.NewRegistry()
_ = registry.RegisterCapability(authz.Capability{Code: "order.manage", Name: "订单管理"})
_ = registry.RegisterPermission(authz.Permission{
	Code:       "order:read",
	Name:       "读取订单",
	Capability: "order.manage",
})
_ = registry.RegisterPermission(authz.Permission{
	Code:       "order:cancel",
	Name:       "取消订单",
	Capability: "order.manage",
	DependsOn:  []string{"order:read"},
})
```

权限依赖必须是无环图。授予 `order:cancel` 时可以展开为 `order:cancel + order:read`；撤销基础权限前可以分析所有受影响的依赖权限。

### 7.2 注册订阅模块和功能

```go
_ = registry.RegisterModule(authz.Module{Code: "reporting", Name: "报表模块"})
_ = registry.RegisterFeature(authz.Feature{
	Code:        "report.view",
	Name:        "查看报表",
	Module:      "reporting",
	Permissions: []string{"report:read"},
})
```

Tenant 必须先获得 Module/Feature Entitlement，角色中的对应功能授权才会生效。

### 7.3 构建租户授权状态

```go
machine, _ := tenant.NewMachine(registry)
state := tenant.State{}

state, _, err := machine.CreateTenant(state, tenant.Tenant{ID: "acme", Name: "ACME"}, "admin")
state, _, err = machine.CreateProject(state, tenant.Project{ID: "p1", TenantID: "acme", Name: "项目一"}, "admin")
// 后续使用 PutRole、AssignRole、EntitleModule、GrantRoleFeature 等转换。
```

每次成功转换返回新快照、递增版本和领域事件；失败返回原快照。宿主应使用 `State.Version` 做乐观并发控制。

### 7.4 执行授权

```go
evaluator, _ := tenant.NewEvaluator(registry)
decision, err := evaluator.Authorize(
	state,
	authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"},
	"order:read",
	resource.Resource{
		Kind:      "order",
		ID:        "o-1",
		TenantID:  "acme",
		ProjectID: "p1",
		Attributes: map[string]any{"owner": "alice"},
	},
)
```

业务代码应使用 `decision.Allowed()`，并处理 `Constraints`。无匹配授权、未知租户、租户不一致或状态异常都默认拒绝。

### 7.5 请求链路

宿主可以使用现有请求适配器：

```text
Request
  -> middleware 提取 Cookie/Bearer/API Key/mTLS
  -> authn.Manager
  -> Principal
  -> Authorizer
  -> Handler
```

这些包是适配器，不会启动 HTTP Server。宿主仍负责路由、响应格式、TLS 和服务生命周期。

## 8. 状态保存和事务

状态机返回值只有在宿主成功提交后才算生效。推荐流程：

```text
BEGIN
  读取 snapshot 和 version
  调用 SDK 转换
  UPDATE snapshot WHERE version = old_version
  追加领域事件
COMMIT
```

需要原子提交的典型操作：

- 凭证注册、轮换和撤销；
- Refresh Token 轮换或重用导致的整族撤销；
- 签名密钥激活与 Provider 切换；
- 应用安装状态与投影到租户角色的授权绑定；
- 角色、授权和 Entitlement 更新。

## 9. 密钥和敏感数据

| 数据 | SDK 中的形式 | 宿主要求 |
|---|---|---|
| 密码 | 调用参数 | 不记录、不持久化、尽快释放 |
| 密码校验值 | Argon2id 编码 | 可随凭证快照保存 |
| Pepper | Provider 返回的字节 | 放在 KMS/Vault，不写入状态 |
| API/Client Secret | 一次性结果 | 只展示一次，不记录日志 |
| API/Client 摘要 | HMAC-SHA-256 | 可随凭证快照保存 |
| Refresh Token | 一次性结果 | 仅客户端持有 |
| Refresh 摘要 | HMAC-SHA-256 | 随 Family 快照保存 |
| JWT 私钥 | `crypto.Signer` | KMS/HSM/Vault 管理 |
| JWT 公钥 | `crypto.PublicKey` | 宿主解析并按 `kid` 提供 |

## 10. 错误处理原则

- 对外统一返回模糊认证失败，避免账号和凭证枚举；
- Provider 或状态存储不可用应视为系统不可用，不得自动降级；
- 授权错误和业务拒绝分开处理；
- 认证失败通常映射 401，授权拒绝通常映射 403，宿主依其协议映射；
- 日志不能包含密码、Authorization Header、API Key、Client Secret 或 Refresh Token；
- Refresh 重用是需要提交新状态的安全领域结果，不是普通技术错误。

## 11. 包选择建议

| 需求 | 建议使用 |
|---|---|
| 用户密码验证 | `credential/password` + `credential` |
| 服务 API Key | `credential/apikey` + `authn.APIKeyAuthenticator` |
| 应用 Client Secret | `credential/apikey.ClientCredentialVerifier` |
| JWT 签发与验签 | `keyring` + `jose` |
| Token 刷新 | `credential/refresh` |
| 浏览器 Session | `authn.SessionAuthenticator` + 宿主 SessionStore |
| 认证方式组合 | `authn.Manager` |
| 服务 Token | `ClientCredentialsService` |
| 代表用户调用 | `TokenExchangeService` + `DelegationValidator` |
| 权限元数据 | 根包 `Registry` + `dep` |
| 多租户授权 | `tenant.Machine` + `tenant.Evaluator` |
| 应用安装 | `appreg.Machine` |
| 外部身份映射和 JIT/审批 | `federation.Machine` |
| TOTP、Passkey 和恢复码 | `mfa` + 宿主 Secret/WebAuthn Provider |
| 账户恢复 | `recovery.Machine` |
| private_key_jwt | `clientassertion.Verifier` |
| 多层登出 | `logout.Planner` |
| 跨租户 AppGrant | `appreg.Machine` + `appreg.ActiveAppGrant` |
| 关系授权 | `relationship.Snapshot` 或外部 `relationship.Checker` |
| 风险决策 | `risk.Evaluate` |
| 密钥材料轮换协调 | `rotation.Machine` |
| OAuth Client、Consent、授权码和 PKCE | `oauthflow.Machine` |
| 统一资源选择器 | `resource.Selector` |
| 数据保留、隐私删除与合规导出 | `compliance.Machine` |
| 本地通用策略 | `authz/ladon` |
| HTTP 请求接入 | `middleware/httpauth` 或 `middleware/gin` |

## 12. 当前限制

- SDK 提供 Authorization Code、PKCE、Client、Consent 及 OIDC Discovery/ID Token/UserInfo/退出/撤销/内省的纯协议核心，但不提供 OAuth2/OIDC、SAML 或社交登录 HTTP Endpoint；支持子集和宿主契约见 [OIDC 协议核心](docs/security/oidc.md)；
- 提供 TOTP 核心验证、Passkey 元数据和认证器计数器状态机，但不生成或持久化 WebAuthn ceremony Challenge，也不提供交互 UI；
- Step-up 评估证据并生成结构化 Challenge，实际认证交互和 Challenge 持久化由宿主完成；
- 提供公钥 JWK/JWKS 严格编解码及公私钥 Provider 协议，但不执行 HTTP 发布、远程获取和缓存；
- 不保存 Session、账号、凭证、状态快照或事件；
- Snapshot 使用切片查找，超大规模数据应由宿主构建索引；
- JWT 使用严格 Claim 配置，面向宽松第三方 OIDC Token 时可实现独立 `TokenVerifier`；
- 多状态机之间的跨聚合事务由宿主协调。
- API Key 边界零值为受限空集合，不能使用任何权限或 Audience；只有显式设置 ScopeUnrestricted/AudienceUnrestricted=true 才取消对应限制；
- 已实现 Account、IdentityBinding、PasswordAuthenticator、Federation 模型和 RunAs 子 Session；可选 [`federation/oidcclient`](federation/oidcclient/README.md) 封装外部 OIDC Discovery/JWKS、授权码交换和密码学验证，支持第三方额外 Claims 与多 Audience/azp。回调 Endpoint、单次登录尝试、本地会话提交及 SAML 网络/断言验证仍由宿主实现。完整外部 OIDC → 本地 Session 示例见 `example/server/federation_login.go`。

## 13. 接入顺序建议

1. 先定义 Tenant、Subject、Resource、Capability 和 Permission 命名规则；
2. 建立 Registry，并为权限依赖和撤销计划编写测试；
3. 实现宿主的账号、凭证快照和 Provider；
4. 选择 Session 或 Access/Refresh Token 认证方案；
5. 接入 `authn.Manager`，保证无效凭证不降级；
6. 新接入使用 `SecurityContext`，为 API Key、Session 和 Token 显式绑定 Scope/Audience；
7. 使用 `AuthorizationPipeline` 统一凭证、主体和代理者边界；
8. 为敏感操作配置 `StepUpRequirement`，由宿主实现实际重新认证；
9. 建立 `tenant.State` 及其他聚合快照的持久化和乐观锁；
10. Public Client 接入 `oauthflow`，外部身份接入 `federation` 验证证据；
11. 将业务请求映射为 Subject、Permission、Resource，并按需组合统一 Selector 与 ReBAC；
12. 隐私/导出场景执行 `compliance` 返回的宿主效果，并回传完成证明；
13. 加入审计、限流、密钥轮换和撤销运营流程；
14. 最后接入 HTTP/Gin 适配器，保持领域逻辑与传输层分离。

## 14. 验收状态

当前验证基线：

- `go test ./...` 通过；
- `go test -race ./...` 通过；
- `go vet ./...` 通过；
- 全仓语句覆盖率 84.2%；
- 新增核心包覆盖率均超过 80%：`oauthflow` 87.5%、`compliance` 89.5%、`relationship` 82.3%、`resource` 80.6%。

详细设计和审查证据见：

- [租户授权集成功能审查](FUNCTIONAL_REVIEW.md)
- [凭证与 Token 总体架构](docs/security/architecture.md)
- [凭证与 Token 实现审查](docs/security/implementation-review.md)
- [安全上下文与增强认证设计](docs/security/step-up-and-security-context.md)
- [IAM SDK 最终闭环说明](docs/security/iam-final-closure.md)
- [IAM SDK 剩余差异实施清单](docs/review/IAM-SDK-设计方案剩余差异实施清单.md)
