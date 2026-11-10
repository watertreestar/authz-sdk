# 统一宿主 HTTP E2E 验收矩阵

## 标准与执行

`integration/` 已删除。原顶层 22 个跨包测试的场景族已由统一宿主网络旅程替代；SDK 各包自身的单元/集成测试仍保留。这里的验收不以直接 SDK 调用或 httptest Recorder 为端到端。

```bash
bun run example/client/run.ts
```

一键入口构建并启动真实 Go 进程，Bun 客户端通过 TCP/TLS 操作宿主内存数据库；随后执行 Go HTTPS 网络测试（真实 mTLS）。没有关闭 TLS 证书验证。

已执行：**Bun 36 tests / 503 assertions；Go HTTPS 4 顶层 tests，全部通过**。mTLS 错误 CA 用例会输出预期 TLS handshake error，不是测试失败。

## 外部 OIDC 兼容性黑盒链路

`client/run.ts` 自动启动独立 Bun HTTPS 模拟 IdP，并以环境变量将其配置到真实 Go 宿主。开发 CA 通过 `EXTERNAL_OIDC_CA_FILE` 加入信任池，不关闭 TLS 验证。`client/external-oidc.test.ts` 完整执行：

```text
客户端 → Go /federation/oidc/login → 独立 IdP /authorize
     → Go callback → IdP /token + /jwks
     → 联邦身份/本地 Session 原子提交 → Session 查询 → 本地退出
```

新增 10 项黑盒测试：正常链路使用自定义 Claims/嵌套对象、多 Audience + azp、缺省 use/alg 且包含扩展字段的第三方 JWKS；拒绝错误 nonce/audience/azp、缺少 azp、错误 issuer、过期及错误签名；检查浏览器绑定、state、单次回调、本地身份复用、独立 Session、Cookie 安全属性、退出 Origin 与服务端撤销、提交失败不发布 Cookie。测试 IdP 的模式切换只存在于测试夹具，未加入 SDK 或生产回调。

模拟 IdP 不能替代具体厂商互操作认证，尚未实测 Keycloak/Entra ID 等真实部署。

## 原场景到 HTTP 验收映射

| 原场景 | 当前网络客户端验收 | 关键断言 |
|---|---|---|
| LocalAccountPasswordCredentialLifecycle | account/password/API key；password rehash/binding | Argon2、错误密码、暂停账号/标识、rehash、审计不泄漏 |
| APIKeyAndClientCredentialsReachProtectedHandlers | API Key；digest Client Credentials | 摘要凭证、受保护业务 API、撤销、audience/scope/tenant |
| OAuthAuthorizationCodeToProtectedHandler | OIDC；Go TestHTTPSOIDCEndToEnd | 登录 Cookie、Consent、S256、Code replay、ID Token/JWKS、UserInfo |
| RefreshRotationAndReuseRevokesFamily | refresh rotation CAS | 实际轮换、并发单赢家、旧 Token 重用、Family 失效 |
| RefreshConcurrentCASAndAtomicEvents | refresh CAS；Go TokenTransactionRollbackAndConcurrentReplay | stale version、Code 事务失败回滚、并发兑换单赢家 |
| AppGrantJWTRevocationAtProtectedHandler | AppGrant actual JWT | 实际客户端认证/签发/访问，Grant 撤销后拒绝 JWT |
| ApplicationInstallationProjectsServiceAuthorizationAndRevokesAccess | tenant/app installation | 未发布拒绝、发布安装、Client、暂停/恢复/卸载 |
| AppGrantDelegationRunAsAndTokenExchangeJourney | AppGrant；Token Exchange/RunAs | 真实 JWT、Subject/Actor、scope/project/TTL 边界、父会话级联、撤销 |
| SessionMFAApplicationPolicyAndStepUp | Session concurrency/TOTP | 会话限额、真实 OTP Step-up、错误/重放 OTP、会话失效 |
| MFAEnrollmentReplayRecoveryCodesAndAccountRecovery | TOTP；Passkey；recovery | OTP 重放、签名/挑战/origin/rp/计数器、恢复码单次、存储凭证证明 |
| TenantRBACABACEntitlementsAndHTTPAuthorization | tenant RBAC/ABAC；Modify constraints | entitlement、依赖冲突、角色循环、过期 assignment、tenant/project/ABAC；真实字段过滤/limit、无 applier 412 |
| GrantLadonExplicitDenyAndRoleInheritance | Ladon/Gin | 角色继承/循环、显式 deny、tenant 边界、真实 Gin 路由 |
| RelationshipCaveatAndResourceSelectorThroughPipeline | relationship/resource | Schema、持久 Tuple、重复拒绝、Caveat、Selector |
| FederationTrustProvisioningInvitationAndDisableJourney | federation callback/invitation | 真实 ID Token 验签、JIT 唯一性、禁用、邀请 consumed、nonce 拒绝 |
| PrivateKeyJWTAlgorithmsReplayAndLogoutScopes | private_key_jwt；logout scopes | 客户端 RSA/Ed25519 签名、JTI replay、错误 audience；Local/Tenant/Global effects 和实际 Session 撤销 |
| SigningKeyLifecycleJWTAlgorithmsAndVerificationWindow | machine rotation；key profiles | RS256/EdDSA、退役旧 Token、真实密钥替换/JWKS、撤销、时间推进后拒绝 |
| RotationPlanMigrationRetryRetentionAndEmergencyRevoke | rotation workflow | 迁移、保留期拒绝提前完成、失败重试、紧急效果 |
| RiskDecisionDrivesSensitiveHTTPHandlerStepUp | risk；payments/approve | allow/deny、真实敏感操作要求 TOTP、重放失败 |
| ComplianceRetentionDeletionExportAndAggregateReport | compliance + audit route | LegalHold 计划、实际内存 Profile 导出/下载/删除、失败重试、审计无秘密 |
| VerifiedMTLSCertificateThroughProtectedHandler | Go TestRealMTLSHandshakeAndRevocation | 真正 TLS 客户端证书验证、无证书/错 CA、证书撤销、Bearer 主体冲突 |
| HMACRequestBindingThroughProtectedHandler | HMAC request binding | Client 自签 canonical、nonce、方法/路径/raw query/body 篡改 |
| CookieCSRFAndGinRouterBoundaries | CSRF；Ladon/Gin | Origin/token/重复 Cookie/header、真实路由、冲突回滚不污染元数据 |

## 精确边界：不是对任意协议和所有分支的合规认证

- 原测试中的某些局部算法断言由各包单元测试覆盖，网络验收按上表场景族组织，不是逐行复制旧测试。
- Passkey 使用 **管理员预置公钥的虚拟认证器 assertion**，验证真实签名与 WebAuthn assertion 字节；不支持完整浏览器注册 ceremony/attestation CA 验证，不宣称 WebAuthn 合规。
- Federation 使用本宿主签发的真实 ID Token 作为 broker 测试输入，不是独立外部 IdP 互操作；邀请验证 consumed 状态，独立重放和链接策略更细分支由 federation 包测试覆盖。
- 全局 Logout 的外部 Back-Channel 是 effect，不执行真实外部 IdP 网络调用。
- Compliance 是进程内 Profile/Artifact 演示，不是全量生产数据删除引擎；LegalHold 验证计划保留语义。跨库事务、审计归档不在内存示例能力内。
- Session 示例验证真实 OTP 消费与 EvaluateStepUp，不代表覆盖全部应用认证策略组合。
- 密钥窗口使用隔离、管理级虚拟时钟测试，不能由普通业务请求影响生产时钟。
- 管理路由输入 Principal/Proof 只允许 demo admin；不应开放给普通用户。固定凭证和简化 UI 不适合生产。

## 新增移动端生命周期 SDK 集成（非 HTTP E2E）

`loginflow/lifecycle_integration_test.go: TestMobileLifecycleIntegration` 覆盖登录、真实 EdDSA Bearer 在线校验、活动续活、Public Client 刷新、MFA 新鲜度、Provider 故障、踢出后 API/刷新拒绝。可运行：

```bash
go test -count=1 ./loginflow -run TestMobileLifecycleIntegration -v
```

该旅程与上面的 Bun/Go 网络验收分开统计；没有将 example/server 自动改造成新模式，也不将内存事务声称为生产多节点验证。当前待办及迁移边界见 [移动端发布检查](../loginflow/RELEASE.md)。

## 其他回归命令

```bash
go test -race -count=1 ./example/...
go test ./...
go vet ./...
```
