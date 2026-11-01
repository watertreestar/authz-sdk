# 宿主接入指南

宿主 Provider 的原子性、失败关闭、轮换和生产验收要求见 [`provider-implementation-guide.md`](provider-implementation-guide.md)。

十二项边界能力的完整可运行接线、风险锁定顺序及生产替换矩阵见 [`twelve-capabilities-e2e.md`](twelve-capabilities-e2e.md)。

一次性 OIDC/SAML、TOTP、WebAuthn、短信验证码及 OAuth State 接入使用 `challenge.Consumer`；成功验证结果必须携带与 Tenant、App/Provider、Purpose 和 Challenge ID 绑定的版本化 `challenge.Proof`。宿主必须先完成密码学验证并从共享状态源原子消费，不能自行构造成功 Proof 或只设置 `ReplayVerified=true`。

SDK、宿主与明确非目标的长期职责划分见 [`sdk-host-boundary.md`](sdk-host-boundary.md)。

## 接线规则

宿主负责实现全部 Provider。Provider 可以从数据库或 KMS 加载数据，但 SDK 只调用注入接口，不选择或配置基础设施。

Client Credentials 接入：

1. 使用 Client Secret Generator，保存返回的单向凭证记录；
2. 将 Client Secret Verifier 传入 `NewClientCredentialsService`；
3. 将 `jose.Issuer` 作为 `TokenIssuer`；
4. 通过宿主自己的传输层返回 Access Token。

Bearer 认证接入：

1. 使用 Key Resolver、issuer、算法白名单、最大寿命和状态验证器创建 `jose.Verifier`；普通 Token 的状态验证器可选，但含 `app_grant_id` 的 Token 未配置状态验证器时会失败关闭；
2. 将其直接作为根包 `TokenVerifier`；
3. 通过 `NewTokenAuthnAdapter` 转为 Bearer Verifier，再接入 `authn.BearerAuthenticator` 和 `authn.Manager`。

API Key 认证使用 `credential/apikey` 适配器，再传入 `authn.NewAPIKeyAuthenticator`。

Token Exchange 使用同一组 JWT Verifier 和 Issuer，并传入现有 `NewTokenExchangeService`。委托策略、源 Token 寿命、请求 Scope 和签名策略分别校验。

`private_key_jwt` 的 Header、Claims、Replay 和 Provider 接入详见 [`private-key-jwt.md`](private-key-jwt.md)。

## 安全授权入口迁移

- `AuthorizationPipeline.Authorize` 已删除，管线仅实现 `SecurityAuthorizer`；不能通过 Subject 恢复凭证 Scope、Audience、过期及 Delegation 事实。非 HTTP 调用必须使用 `AuthorizeSecurity`。
- HTTP/Gin 管线调用必须使用 `RequireSecurity` / `RequireSecurityWithConstraints`，缺少完整 SecurityContext 返回 401。`Require` / `RequireWithConstraints` 已删除，不再提供 Principal-only 路由授权。
- `WithPrincipal` / `PrincipalFromContext` 已删除。使用 WithSecurityContext / SecurityContextFromContext；完整上下文必须来自可信认证器，不能构造只有 Principal、没有证据和凭证边界的结果。
- ABAC 内置 `subject.id/type` 和 `resource.id/type/tenant_id/project_id/app_id/namespace/name` 不允许扩展 Attributes 覆盖；普通 `subject.department`、`resource.region` 等字符串属性仍用于 ABAC。宿主仍须校验扩展属性来源。
- private_key_jwt 的 `ReplayValidator` 必须对 `(clientID, jti)` 原子检查并占用到传入截止时间（已包含 ClockSkew），并在存储不可用时失败关闭；多节点不能只使用进程内 map。

## 事务边界

- 凭证注册/轮换：原子保存凭证快照和事件；
- Refresh 轮换：比较 `State.Version`，轮换并原子保存 Family 快照；重用检测返回的撤销结果也必须保存；
- 签名密钥轮换：先保存密钥元数据，再协调切换 Provider，同时保证新旧公钥均可解析；
- Token 撤销/版本检查：实现 `TokenStatusValidator`，SDK 不保存撤销列表。

移动端严格模式的完整跨聚合内存宿主契约示例见 `loginflow/login_test.go`；完整旅程见 `loginflow/lifecycle_integration_test.go`。旧单 Family CAS 示例已移除，不再引用 `example/transaction_cas_e2e_test.go`。这些示例验证：两次轮换从同一版本计算，CAS 只允许一个结果与事件批次提交；失败方不能返回候选明文，必须重载并按重用检测保存撤销状态。真实宿主应在数据库事务内比较版本、更新快照并追加事件/Outbox；外部效果通过幂等消费者重试，不能把内存示例视为分布式持久化实现。

## 移动端严格模式接线与迁移

- 构造 `jose.Issuer/Verifier` 时显式 `RequireUserSession=true`；Verifier 必须注入权威一致的 `loginstate.Resolver`。不存在“缺 profile 就按普通 JWT 放行”的兼容路径。
- 登录使用可信本地 LoginProof → PlanLogin → 签名 → FinalizeLogin → 原子 Committer；旧数据没有可信绑定时重新登录，不拼接客户端 sid/family。
- 绑定 Family 的 Public Client 使用 `loginflow.Refresh`，不能继续调用旧 OAuth Refresh 入口；Confidential Client 使用 RefreshWithClientVerifier，Refresh 内省使用 RefreshIntrospector；直接 code 原子接入使用 PlanOAuthLogin，见 [适配说明](../../loginflow/ADAPTERS.md)。
- 撤销使用 Session/Group/Subject 显式计划，实际 Family、Token、账号版本与事件共同提交；OIDC 本地退出可使用 LocalLogoutAdapter。
- 前台合格交互通过 PlanTouch/CommitTouch 续活，提交成功后再进入不可逆业务；后台和刷新不保活。
- 当前 example/server 的已有 HTTP 场景不等于已切换此模式。完整接入、故障矩阵、旧数据迁移和多节点阻断清单见 [RELEASE.md](../../loginflow/RELEASE.md)。

## 运行要求

宿主应脱敏 Authorization Header 和所有凭证输入，限制认证尝试频率，强制 TLS，保护 Provider 访问，保持时钟同步，发布公钥并保存审计事件。依赖最低 Go 版本为 1.26，生产应使用已修复安全公告的最新补丁（本轮扫描至少要求 1.26.10），并持续运行 `govulncheck`。

Provider 失败应视为认证基础设施不可用，不能回退到更弱的凭证。

## OAuth Authorization Code 与 PKCE

宿主的 Authorization Endpoint 负责认证用户和收集同意，然后将请求交给 `oauthflow.Machine`：

1. 注册并激活 Public 或 Confidential Client；移动端自定义 Scheme、PC loopback 和 Web HTTPS 回调均采用精确匹配；
2. 调用 `ValidateAuthorizationRequest`，Public Client 必须使用 PKCE S256；
3. 申请并批准 Consent，批准的 Scope/Audience 只能缩小；
4. 宿主生成至少 256 bit 随机授权码，使用 `SubjectAuthenticationFromSecurityContext` 把可信 `SecurityContext` 投影为 Tenant/Subject、真实 AuthTime、AMR 和 Assurance 后调用 `IssueAuthorizationCode`；授权码状态只保存摘要和非敏感认证证据；
5. Public Client 调用 `ExchangeAuthorizationCode`；Confidential Client 必须调用 `ExchangeAuthorizationCodeWithVerifier`，由宿主验证 `client_secret_basic`、`private_key_jwt` 或 mTLS 后返回短期 `ClientAuthenticationEvidence`；
6. Public Client 的 Refresh Endpoint 调用 `ExchangeRefreshToken`；Confidential Client 必须调用 `ExchangeRefreshTokenWithVerifier` 并消费短期客户端认证证明；原子保存轮换后的 Family，Scope/Audience 只能收窄，旧 Token 重放会撤销 Family；
7. 成功后使用 `AccessTokenIdentity` 投影 `ClientID`、Nonce、真实 AuthTime、AMR 和 Assurance，再交给 Issuer；
8. Endpoint、重定向、限流、Token HTTP 响应和持久化仍由宿主负责。

## Cookie 与 CSRF

- 使用 `httpauth.DefaultSessionCookiePolicy`、`NewSessionCookie` 和 `ExpireSessionCookie`，不要绕过 Secure、HttpOnly、SameSite 与 `__Host-` 校验；
- 只要浏览器通过 Cookie 自动携带 Session，就在状态变更路由前安装 `httpauth.CSRF` 或 Gin 适配器；纯 Header Bearer/API Key/mTLS 请求不会被误判；
- 宿主实现 `CSRFTokenVerifier`，将 CSRF Token 与 Session 绑定，并负责 Token 的生成、保存和轮换；
- 默认 `HeaderCSRFTokenExtractor` 读取唯一的 `X-CSRF-Token`；传统表单可注入 `FormCSRFTokenExtractor`，它只接受有大小上限的 `application/x-www-form-urlencoded`，不解析可能写临时文件的 multipart；同时兼容两者时使用 `HeaderOrFormCSRFTokenExtractor`，Header 与 Form 同时出现会失败关闭；
- TLS 在可信反向代理终止时，可以注入 `ExternalOriginResolver` 返回外部 Origin；Resolver 必须先验证直接上游，SDK不会自行信任 `Forwarded` 或 `X-Forwarded-*`。也可直接配置固定 `AllowedOrigins`；
- CSRF 拒绝事件通过传给中间件的自定义 `ErrorResponder` 请求上下文中的 `AuditEventsFromContext` 交给宿主；
- 只有宿主已建立可信代理边界时，才可使用代理转发的 Host/Scheme 信息。

## 认证适配器

- HTTP HMAC 必须在 `RequestConfig.HMAC` 中启用。SDK 从真实请求计算大写 Method、escaped Path、原始 Query 和带大小上限的 SHA-256 Body Digest，仅从固定 Header 接收 KeyID、Nonce、签名时间和签名；读取的 Body 会恢复给业务 Handler；
- 非 HTTP 传输使用 `HMACAuthenticator` 时也必须由可信传输适配器生成 `HMACRequest`，并配置原子 `HMACReplayProtector`；
- OIDC Callback、TOTP、WebAuthn 与短信适配器通过 `ProofVerifier` 返回不含凭证材料的 `VerifiedProof`；一次性验证码和 Ceremony 的防重放状态必须在验证器成功返回前原子消费；
- `VerificationID` 只记录验证尝试标识，禁止放入 Assertion、OTP、短信码或 WebAuthn 响应正文；
- 所有适配器可直接交给 `authn.Manager`，并由 `ApplicationAuthPolicy` 与 Step-up 统一检查 Provider、强度和新鲜度。

## 组合授权与 AppGrant

- 使用 `WithResourceSelectorResolver` 与 `WithRelationshipChecker` 将 Selector/ReBAC 加入 `AuthorizationPipeline`；两者与基础 RBAC/ABAC、Delegation、Constraint 按 AND 合并，映射或 Checker 不可用时失败关闭；
- `AppGrantTokenService` 只为已认证的 Consumer Client 和 Active Grant 签发短期 Token，TTL 不得超过 Grant 剩余寿命；
- 使用 `NewAppGrantTokenStatusValidator` 注入宿主 `AppGrantStateResolver`，并把返回值配置到 `jose.Verifier`；含 `app_grant_id` 的 Token 缺少该运行时检查会被拒绝，状态源不可用返回 unavailable；
- `middleware/gin.Router` 会同时登记路由和 API 权限元数据；宿主必须处理其返回错误，Gin 注册冲突时 SDK 会回滚本次 Registry 元数据。

## MFA 与账户恢复安全迁移

`mfa.Machine.Activate` 与 `recovery.Machine.Complete` 已删除，不保留拒绝桩。调用：

- TOTP 注册改用 `ActivateTOTP`，传入首次验证码与临时 Secret Provider；
- Passkey 注册改用 `ActivateWebAuthn`，传入包含验证编号和时间的 `AttestationEvidence`；
- 账户恢复先调用 `PrepareCredentialReplacement` 执行宿主凭证轮换，再把版本化 `CredentialReplacementProof` 交给 `ConfirmCredentialReplacement`；
- 新状态、效果与审计事件必须在同一事务或 CAS 中提交，CAS 冲突时重新加载快照，不得重放旧证明。

## Federation、ReBAC 与合规

- Federation Adapter 必须完成密码学验证，再提交签名、算法、Audience、Nonce/InResponseTo 和重放验证证据；账号链接/合并效果执行后必须回传证明。
- ReBAC 可使用内置 `relationship.Snapshot`，大规模关系图可实现 `Checker/BatchChecker`；Caveat Context 由宿主按请求提供。
- `compliance` 只规划归档、匿名化、删除和导出效果。宿主负责法律保留判断的数据来源、任务执行、导出对象存储、访问控制与证明回传。

## 统一模型与委托所有权

所有授权后端直接实现根 Authorizer，参数为 authn.Principal / resource.Resource，返回 authz.Decision。Ladon 可直接传给 AuthorizationPipeline，不使用 LegacyAdapter。Decision 只看 Effect，通过 Allowed() 判断。

委托只存于 delegation.State.Grants；appreg 不再持有 Delegation。宿主在激活委托前验证应用安装有效、Scope/Audience 不超出安装批准范围，并在应用停用/卸载时原子撤销相关 Grant/RunAs Session。状态机不会自动跨聚合写入。

API Key/Password/Session 快照字段使用 ScopeUnrestricted/AudienceUnrestricted；零值拒绝空集合，旧 JSON 不自动迁移。上线前通过离线受审迁移或重建凭证/会话，禁止在 SDK 加旧格式回退。
