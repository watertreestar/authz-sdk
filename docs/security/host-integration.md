# 宿主接入指南

## 接线规则

宿主负责实现全部 Provider。Provider 可以从数据库或 KMS 加载数据，但 SDK 只调用注入接口，不选择或配置基础设施。

Client Credentials 接入：

1. 使用 Client Secret Generator，保存返回的单向凭证记录；
2. 将 Client Secret Verifier 传入 `NewClientCredentialsService`；
3. 将 `jose.Issuer` 作为 `TokenIssuer`；
4. 通过宿主自己的传输层返回 Access Token。

Bearer 认证接入：

1. 使用 Key Resolver、issuer、算法白名单、最大寿命和可选状态验证器创建 `jose.Verifier`；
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
4. 宿主生成至少 256 bit 随机授权码，调用 `IssueAuthorizationCode`，状态只保存摘要；
5. Token Endpoint 调用 `ExchangeAuthorizationCode`，使用 `State.Version` 做 CAS，成功后根据 `TokenIssueIntent` 调用现有 Issuer；
6. Endpoint、重定向、客户端认证、限流、Token HTTP 响应和持久化均由宿主负责。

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
