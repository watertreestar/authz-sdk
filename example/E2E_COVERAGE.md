# IAM SDK E2E 覆盖矩阵

本目录以“从公开入口进入，跨越至少两个 SDK 层或完成一个完整状态机生命周期，并同时验证拒绝路径”为 E2E 标准。测试不依赖外部 IAM 服务；宿主负责的存储、KMS、邮件和数据删除等操作以 SDK effect/proof 边界模拟。

## 覆盖矩阵

| 包/能力 | E2E 测试 | 正向旅程 | 关键拒绝与失效路径 |
| --- | --- | --- | --- |
| 根包 `authz-sdk` | `TestOAuthAuthorizationCodeToProtectedHandler`, `TestAppGrantDelegationRunAsAndTokenExchangeJourney` | TokenIdentity、Client、AuthorizationPipeline、TokenExchange | audience/scope/tenant/delegation 边界 |
| `appreg` | `TestApplicationInstallationProjectsServiceAuthorizationAndRevokesAccess`, `TestAppGrantDelegationRunAsAndTokenExchangeJourney`, `TestAppGrantJWTRevocationAtProtectedHandler` | 注册、发布、安装、Client/AccessBindings、AppGrant 全生命周期 | 未发布安装、项目越界、暂停/卸载、Grant 吊销 |
| `audit` | 所有旅程；重点 `TestComplianceRetentionDeletionExportAndAggregateReport`、`TestRiskDecisionDrivesSensitiveHTTPHandlerStepUp` | 域事件、认证/授权事件、合规聚合 | 报告不复制 token/verifier/secret 明细 |
| `authn` | `TestLocalAccountPasswordCredentialLifecycle`, `TestAPIKeyAndClientCredentialsReachProtectedHandlers`, `TestSessionMFAApplicationPolicyAndStepUp`, `TestVerifiedMTLSCertificateThroughProtectedHandler`, `TestHMACRequestBindingThroughProtectedHandler` | Password/API Key/Bearer/Session/Proof/mTLS/HMAC、Manager 模式与策略 | 凭证冲突、租户/受众/强度、重放、篡改、未验证证书 |
| `authn/lifetime` | `TestAPIKeyAndClientCredentialsReachProtectedHandlers`, `TestAppGrantDelegationRunAsAndTokenExchangeJourney` | Client Credentials 与 Token Exchange 多层 TTL 取最小值 | scope/audience 拒绝、源令牌/委托/策略 TTL 上限 |
| `authn/session` | `TestSessionMFAApplicationPolicyAndStepUp` | 会话创建、策略评估、并发上限 effects | 超额会话撤销、缺少 proof/step-up |
| `authz` | `TestTenantRBACABACEntitlementsAndHTTPAuthorization` | Modify constraints 合并与宿主应用 | 无 applier 时 412、无效/冲突约束失败关闭 |
| `authz/ladon` | `TestGrantLadonExplicitDenyAndRoleInheritance` | Ladon 条件授权 | explicit deny、tenant boundary |
| `clientassertion` | `TestPrivateKeyJWTAlgorithmsReplayAndLogoutScopes` | EdDSA/RS256 private_key_jwt | JTI replay、错误 audience |
| `compliance` | `TestComplianceRetentionDeletionExportAndAggregateReport` | 留存、隐私删除、导出失败重试与完成、审计聚合 | legal hold、错误 proof、聚合不泄密 |
| `credential` | `TestLocalAccountPasswordCredentialLifecycle` | credential 注册、解析、吊销 | 吊销后认证失败、审计不含秘密 |
| `credential/apikey` | `TestAPIKeyAndClientCredentialsReachProtectedHandlers` | API Key 生成/摘要验证到 HTTP Handler | 错误 key、scope/audience 限制 |
| `credential/password` | `TestLocalAccountPasswordCredentialLifecycle` | Argon2id + pepper 哈希与认证 | 错误密码、禁用/吊销凭证 |
| `credential/refresh` | `TestRefreshRotationAndReuseRevokesFamily` | refresh token 轮换 | 旧 token 重用导致整个 family 吊销 |
| `delegation` | `TestAppGrantDelegationRunAsAndTokenExchangeJourney` | Request→Approve→Activate→RunAs→Token Exchange→父会话级联结束 | scope/project 扩张、缺失委托、结束后上下文失效 |
| `dep` | `TestTenantRBACABACEntitlementsAndHTTPAuthorization` | Registry permission/module/feature 依赖闭包 | 模块撤销冲突、角色循环 |
| `federation` | `TestFederationTrustProvisioningInvitationAndDisableJourney` | OIDC trust、JIT、issuer+subject 唯一绑定、邀请消费 | 签名/audience 证据失败、禁用身份、邀请重用 |
| `grant` | `TestGrantLadonExplicitDenyAndRoleInheritance` | 角色继承与 subject assignment | 角色循环、跨租户 |
| `identity` | `TestLocalAccountPasswordCredentialLifecycle` | 账号、标识绑定、凭证归属 | 冲突/禁用账号 |
| `jose` | `TestOAuthAuthorizationCodeToProtectedHandler`, `TestSigningKeyLifecycleJWTAlgorithmsAndVerificationWindow` | EdDSA/RS256 签发与验证 | audience、算法/签名、revoked key、AppGrant 状态 |
| `keyring` | `TestSigningKeyLifecycleJWTAlgorithmsAndVerificationWindow` | staged→active→retired→revoked | 旧 token 仅在 verify window 有效，吊销后失败 |
| `logout` | `TestPrivateKeyJWTAlgorithmsReplayAndLogoutScopes` | Local/Tenant/Global logout effects | IdP 不支持 back-channel 时 partial completion |
| `mfa` | `TestMFAEnrollmentReplayRecoveryCodesAndAccountRecovery` | TOTP、WebAuthn、recovery code | TOTP 重放、WebAuthn sign-count clone、恢复码复用 |
| `middleware/gin` | `TestCookieCSRFAndGinRouterBoundaries` | Gin CSRF 适配、权限路由注册 | origin/token/重复 cookie/header、路由冲突 |
| `middleware/httpauth` | OAuth、Tenant、Risk、mTLS、HMAC、Cookie/CSRF 旅程 | 请求提取→认证→授权→Handler、约束应用 | HTTP 401/403/412 映射、凭证冲突、CSRF |
| `oauthflow` | `TestOAuthAuthorizationCodeToProtectedHandler`, `TestRefreshRotationAndReuseRevokesFamily` | PKCE authorization code、consent、client auth、refresh | code replay、redirect/PKCE/client 验证、refresh reuse |
| `recovery` | `TestMFAEnrollmentReplayRecoveryCodesAndAccountRecovery` | Begin→Proof→Approve→Prepare→Confirm | 错误宿主 proof、replacement proof 必需 |
| `relationship` | `TestRelationshipCaveatAndResourceSelectorThroughPipeline` | schema/tuple/caveat/proof 接入 AuthorizationPipeline | caveat、循环、跨租户、tuple 不匹配 |
| `resource` | `TestRelationshipCaveatAndResourceSelectorThroughPipeline` | Selector normalize/contains/intersect/match | selector mismatch、tenant boundary |
| `risk` | `TestRiskDecisionDrivesSensitiveHTTPHandlerStepUp` | Allow/StepUp/Deny，StepUp 驱动敏感 HTTP Handler | 缺少 TOTP/WebAuthn 证据返回 401、泄漏凭证直接 Deny |
| `rotation` | `TestRotationPlanMigrationRetryRetentionAndEmergencyRevoke` | schedule/prepare/activate/migrate/retain/complete | retention 不可绕过、失败重试、紧急吊销 |
| `sdkerr` | 所有 HTTP 旅程 | 稳定 code/class 经 middleware 投影到 HTTP | 认证、授权、前置条件失败状态码 |
| `tenant` | `TestTenantRBACABACEntitlementsAndHTTPAuthorization`, `TestApplicationInstallationProjectsServiceAuthorizationAndRevokesAccess` | Tenant/Project/Entitlement/Role/Assignment，应用绑定投影 | ABAC deny、项目/租户边界、过期 assignment |

## E2E 测试文件

- `oauth_e2e_test.go`：OAuth 授权码、PKCE、JOSE、HTTP Handler。
- `token_lifecycle_e2e_test.go`：Refresh 轮换复用检测、AppGrant JWT 吊销。
- `identity_authentication_e2e_test.go`：Identity、Password、Credential、API Key、Client Credentials。
- `session_mfa_e2e_test.go`：Session、应用认证策略、MFA、Recovery。
- `tenant_authorization_e2e_test.go`：Registry、Tenant RBAC/ABAC、Constraint。
- `relationship_resource_e2e_test.go`：Grant、Ladon、Relationship、Resource Selector。
- `application_delegation_e2e_test.go`：App 安装、AppGrant、Delegation、RunAs、Token Exchange。
- `federation_logout_e2e_test.go`：Federation、private_key_jwt、Logout。
- `key_rotation_e2e_test.go`：Keyring、JOSE 算法与 Rotation。
- `risk_compliance_e2e_test.go`：Risk、Compliance、敏感 HTTP Handler。
- `http_security_e2e_test.go`：mTLS、HMAC、Cookie/CSRF、Gin Router。

## 验收命令

```powershell
go test -count=1 ./example
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
gofmt -l .
git diff --check
```
