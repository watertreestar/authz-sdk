# 宿主接入指南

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

## 事务边界

- 凭证注册/轮换：原子保存凭证快照和事件；
- Refresh 轮换：比较 `State.Version`，轮换并原子保存 Family 快照；重用检测返回的撤销结果也必须保存；
- 签名密钥轮换：先保存密钥元数据，再协调切换 Provider，同时保证新旧公钥均可解析；
- Token 撤销/版本检查：实现 `TokenStatusValidator`，SDK 不保存撤销列表。

## 运行要求

宿主应脱敏 Authorization Header 和所有凭证输入，限制认证尝试频率，强制 TLS，保护 Provider 访问，保持时钟同步，发布公钥并保存审计事件。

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

旧的 `mfa.Machine.Activate` 与 `recovery.Machine.Complete` 已失败关闭，保留符号仅用于给旧调用方返回稳定的 Proof Required 错误。宿主必须迁移：

- TOTP 注册改用 `ActivateTOTP`，传入首次验证码与临时 Secret Provider；
- Passkey 注册改用 `ActivateWebAuthn`，传入包含验证编号和时间的 `AttestationEvidence`；
- 账户恢复先调用 `PrepareCredentialReplacement` 执行宿主凭证轮换，再把版本化 `CredentialReplacementProof` 交给 `ConfirmCredentialReplacement`；
- 新状态、效果与审计事件必须在同一事务或 CAS 中提交，CAS 冲突时重新加载快照，不得重放旧证明。

## Federation、ReBAC 与合规

- Federation Adapter 必须完成密码学验证，再提交签名、算法、Audience、Nonce/InResponseTo 和重放验证证据；账号链接/合并效果执行后必须回传证明。
- ReBAC 可使用内置 `relationship.Snapshot`，大规模关系图可实现 `Checker/BatchChecker`；Caveat Context 由宿主按请求提供。
- `compliance` 只规划归档、匿名化、删除和导出效果。宿主负责法律保留判断的数据来源、任务执行、导出对象存储、访问控制与证明回传。
