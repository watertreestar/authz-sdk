# IAM SDK 最终闭环说明

## 1. 边界

本 SDK 只提供模型、验证器、纯状态机、授权决策、宿主效果和统一审计事件。它不启动 HTTP Server，不连接数据库、Redis、IdP、KMS/HSM/Vault，不写文件，也不保存验证码、授权码、PKCE Verifier、密码、私钥或恢复材料。宿主加载快照和外部事实，SDK 返回新快照，宿主使用事务或 CAS 原子提交。

## 2. 本轮完成能力

- MFA：TOTP 首次证明激活、WebAuthn 注册证明、SignCount 防回退，无证明入口已删除。
- 恢复：审批与凭证替换拆分，宿主提交版本化完成证明后才撤销 Session、恢复凭证并提升认证版本。
- OAuth：Client 生命周期、Authorization Request、Consent、Authorization Code 摘要状态、PKCE S256、单次兑换和 `TokenIssueIntent`。
- OAuth 端到端边界：Confidential Client 可信认证证明、ClientID/Nonce/AuthTime Claims、Refresh Family 客户端绑定与重放撤销。
- Web Session：安全 Cookie Policy、Session-aware CSRF、Origin/Fetch Metadata 与重复 Header/Cookie 拒绝。
- 认证适配：HTTP HMAC 绑定真实 Method/Path/Query/Body Digest 并执行 nonce 防重放，以及 OIDC/TOTP/WebAuthn/SMS 的可信 Proof Adapter。
- Federation：OIDC/SAML 信任元数据、验证证据绑定、多值 Claim、Strict/VerifiedEmail/ManualApproval 链接策略、账号合并效果与完成证明。
- 资源范围：Tenant/App/Kind/Namespace/Project/ID 集合、类型化 Predicate、Match/Contains/Intersect ，Delegation 直接使用相同 Selector 模型。
- ReBAC：Schema、Subject Set、Union/Intersection/Exclusion/Computed Userset、Tuple 状态机、Caveat Context、证明路径及外部 Checker 契约。
- 统一授权：基础 RBAC/ABAC、Selector、ReBAC、Delegation 与 Constraint 固定 AND 组合，Subject/Actor 分别校验。
- AppGrant：Provider/Consumer/Client/Permission/Audience 绑定的短期发证和运行时状态复核。
- 生命周期与路由：可序列化 SubjectCredentialPolicy、具名主体层解析和 Gin API 权限自动登记。
- 合规：RetentionPolicy、PrivacyDeletionRequest、ComplianceExportRequest、法律保留例外、宿主执行证明和脱敏审计聚合。

## 3. 统一调用模式

所有可变领域遵循同一模式：

```text
宿主加载 State + 外部事实/验证证据
  -> SDK 校验并克隆快照
  -> 返回 New State + Effects + Audit Events
  -> 宿主执行事务/CAS
  -> 对外部效果回传版本化 Proof
  -> SDK 确认 Completed
```

Authorization Code、PKCE Verifier、密码、TOTP Secret、私钥、恢复材料和合规导出正文只作为短期调用参数或由 Provider 提供，不进入状态和事件。`SecretRef`、`PublicKeyRef`、`ArtifactRef` 只是不含材料本身的宿主引用。

## 4. 场景

- 移动端和 PC Public Client：宿主提供 Authorization/Token Endpoint，SDK 强制 PKCE S256、精确回调、Consent 收窄和授权码单次消费。
- Web 与管理后台：宿主使用 Cookie/Session，SDK 负责 Session 状态、Step-up、MFA 证据和授权；导出、角色变更等操作可组合合规与强认证状态机。
- 服务间调用：Client Credentials、`private_key_jwt` 或 mTLS 证明客户端，SDK 限制 Audience/Scope 并签发短期 JWT。
- 认证：Account、IdentityBinding、密码/API Key、JWT、Session、MFA、恢复和 Federation 分层组合。
- 授权：RBAC/ABAC、统一资源选择器、Delegation/RunAs、ReBAC 和 EffectModify/Constraints 共同参与，默认拒绝并保留 Subject/Actor。
- 隐私与审计：SDK 规划删除、匿名化或导出效果，宿主执行后回传证明；报告只聚合事件信封，不复制敏感正文。

## 5. 能力入口

| 能力 | 主要入口 |
|---|---|
| OAuth Public/Confidential Client、Consent、授权码、PKCE 与 Refresh | `oauthflow.Machine`、`SubjectAuthenticationEvidence`、`ExchangeAuthorizationCodeWithVerifier`、`ExchangeRefreshTokenWithVerifier` |
| Federation 供应、链接和账号合并 | `federation.Machine` |
| TOTP/Passkey 与恢复码 | `mfa.Machine`、`ConsumeRecoveryCode` |
| 账户恢复与凭证替换 | `recovery.Machine` |
| 统一资源范围 | `resource.Selector` |
| ReBAC | `relationship.Snapshot`、`relationship.Machine`、`Checker/BatchChecker` |
| Cookie/CSRF | `middleware/httpauth.SessionCookiePolicy`、`CSRF` 及 Gin 适配器 |
| 跨租户 AppGrant 发证与运行时撤销 | `appreg.AppGrantTokenService`、`AppGrantTokenStatusValidator`、`ValidateAppGrantToken` |
| 隐私删除、保留与导出 | `compliance.Machine`、`BuildAuditReport` |

## 6. 宿主仍须实现

HTTP Endpoint、数据库与事务、Redis、KMS/HSM/Vault、CSRF Token 的生成/保存、可信代理与 TLS、WebAuthn Ceremony、外部 OIDC/SAML 密码学和网络适配、邮件短信通知、限流风控、任务调度、对象存储、JWKS/Discovery、运营后台及审计落库均属于宿主职责。Cookie 属性校验、构造/清除与 CSRF 请求校验由 SDK 提供。
