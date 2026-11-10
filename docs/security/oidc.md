# OIDC 协议核心与宿主集成

SDK 提供 **Authorization Code / S256 / public subject 的 OIDC 子集**，不是独立 OIDC Server，也未宣称通过 OIDC Conformance Suite。无 HTTP Server、远程 Discovery/JWKS 获取、数据库、Cookie 写入或后台任务。没有隐式/混合流、动态注册、PAR、JWE、Pairwise Subject、签名 UserInfo、Front/Back-Channel Logout Token 协议。

## 外部 IdP 接入

本页主要描述本地 OP 协议核心。接入第三方 IdP 请使用独立可选适配包 [`federation/oidcclient`](../../federation/oidcclient/README.md)：基于成熟 OIDC/OAuth2 库提供 HTTPS Discovery/JWKS、授权码交换、S256 和第三方 ID Token 验证，兼容额外 Claims 与多 Audience/azp。网络仅在宿主调用时发生，不修改 `jose` 的本地严格 profile；下文“无网络 I/O”边界针对纯协议核心，不包括这个显式网络适配包。浏览器状态存储、回调、事务和 Cookie 仍由宿主负责。示例见 `example/server/federation_login.go`。

## 分层

| 核心 | API | 宿主职责 |
|---|---|---|
| Discovery | `oidc.NewMetadata`、`Metadata.Validate`、`DiscoveryURL` | 按 issuer 路由，返回 JSON，保证只声明已接入能力 |
| JWKS | `jose.PublicJWK`、`JWKS`、`ParseJWKS`、`JWK.PublicKey` | 枚举可发布公钥、JSON 序列化、HTTP/缓存及可信来源认证 |
| Authorization | 现有 `oauthflow.Machine` | 登录/Consent UI、state/nonce 绑定、重定向与授权码安全传输 |
| Token | `oauthflow`、`jose.Issuer`、`oidc.IDTokenFromIntent` | 客户端认证、原子消费 Code/Refresh 快照、标准 Token 响应 |
| ID Token | `Issuer.IssueIDToken`、`Verifier.VerifyIDToken` | 注入密钥、从已验证意图构造 Claims、关联 nonce |
| UserInfo | `oidc.UserInfoService.Get` | Access Token 当前状态校验、用户资料来源与同意范围过滤 |
| RP-Initiated Logout | `oidc.LogoutService.Plan` | 验证 hint 和会话绑定、读取可信 Client 注册、执行退出效果 |
| RFC 7009 撤销 | `oidc.TokenService.Revoke` | 客户端认证、权限与 Token 归属检查、原子持久化撤销 |
| RFC 7662 内省 | `oidc.TokenService.Introspect` | 认证资源服务器、授权查询、验证 Token 和当前撤销状态 |

## ID Token 与 Access Token 不混用

```go
// intent 必须来自成功的授权码交换，不能由 HTTP 输入直接构造。
claims, err := oidc.IDTokenFromIntent(issuerURL, intent, sessionID, "urn:example:acr:1")
if err != nil { return err }
idToken, err := issuer.IssueIDToken(ctx, claims, 5*time.Minute)
```

- 仅 `openid` 授权生成 ID Token。Audience 固定为一个 Client ID，不是 API Audience。
- `sub` 使用 `PublicSubject(issuer, tenant, account)` 统一投影，ID Token 和 UserInfo 共用，不再由 Source 任意返回。SHA-256 对 JSON 元组编码生成稳定 public subject，防止跨租户同名账号碰撞；不是 pairwise，也不保证低熵账号 ID 的保密性。更改投影或 issuer 属于身份迁移。
- `auth_time`、`amr` 从可信认证证据获取，`acr` 由宿主明确映射，不能把 SDK 的整数 Assurance 自动当作标准 ACR。
- `nonce` 从授权请求经授权码绑定传递，不能从换 Token 请求任意覆盖。刷新发证不要重用原始 nonce。
- 验证入口 `VerifyIDToken` 校验 issuer、单一 client audience、azp、nonce、时间、MaxAge、签名和密钥生命周期。`MaxAgeSet` 区分未指定和显式零值。它不是通用第三方 ID Token 验证器：严格 JSON profile 不接受未知 Claims、多 Audience 或 JWE。
- Access Token 继续使用 `IssueToken` / `VerifyToken`，独立 payload profile 防止 Token 类型替换。

标准 Token 响应由宿主构造 `access_token`、`token_type: Bearer`、`expires_in`、可选 `refresh_token` 和 `id_token`；Token 响应设置 `Cache-Control: no-store` / `Pragma: no-cache`。本 SDK 不读写 HTTP 请求响应。

## Discovery / JWKS

`NewMetadata` 默认仅声明 code、S256、public、openid、authorization_code 和客户端认证 none。宿主按实际支持能力增加 grant、scope、客户端认证方法和可选端点，输出前调用 Validate。mTLS 的标准 Discovery 名称是 `tls_client_auth` / `self_signed_tls_client_auth`，不是内部方法名 `mtls`。

Discovery 的 issuer 和所有端点要求 HTTPS（没有隐式 localhost 例外）。DiscoveryURL 保留 issuer path，追加 `/.well-known/openid-configuration`。

`PublicJWK` 仅接受 Ed25519 / RSA >=2048 公钥；JWKS 不包含私钥。`ParseJWKS` 是严格 SDK profile：要求 kid/use/alg，拒绝重复 kid、重复 JSON key、未知字段、私钥及对称材料，最多 1 MiB / 128 keys。不是任意第三方 JWKS 的兼容解析器。

宿主在轮换中发布新公钥，并保留仍可验证有效 Token 的旧公钥；不要仅发布 Active 密钥。`VerificationKeyResolver` 负责绑定 issuer 和密钥元数据；JWK 不承载本 SDK 的生命周期/撤销状态。不要信任 Token 自带的 jku/x5u 或自行从不可信 issuer 抓取密钥。

## UserInfo

`UserInfoService` 要求指定 Audience、有效且有 openid scope 的非委托用户 Access Token。Source 接收已验证的完整 TokenIdentity（包含租户），仅返回已经过当前 consent/账号策略过滤的属性。Issuer 必须与服务配置一致，public subject 由 SDK 统一计算。

SDK 强制 `sub` 不被属性覆盖，按 profile/email/phone/address scope 白名单输出标准 Claims。不输出任意自定义用户字段。Source 应返回纯 JSON 可序列化的标准字段，并保证 email_verified 等类型正确。Access Token Verifier 应接入当前撤销状态检查；仅密码学验签不能保证退出后失效。

## 撤销 / 内省

`Caller` 必须由宿主认证过程产生，禁止从请求 body 反序列化为可信证据。每次操作先经过 `TokenBackend.Authorize`，然后由 backend 验证 Token、租户、归属/资源服务器授权并执行操作。

- Unknown/expired/revoked/无权访问的 Token 用 `ErrUnknownToken`，撤销结果为成功、内省结果为严格 `{"active":false}`，不泄露详情。
- 存储故障用其他 error，SDK 保留错误，不伪装成成功/无效。
- token_type_hint 为建议值，未知 hint 不应阻止 backend 识别 Token 类型。
- 撤销应持久化并被所有验签/内省入口查询。Refresh Family、关联 Access Token 撤销规则由 backend 实现。
- SDK 内省仅为带有限有效期的 Token 返回 active；再次检查 exp/nbf，清除 inactive 响应全部详情。无有效期 Token 不在此 profile 范围。

## 退出

实现 RP-Initiated Logout 的 **必须带 ID Token Hint** 子集。`LogoutHintVerifier` 必须验证签名、issuer、client audience，并将 sid/sub 安全绑定到租户、账号、应用和会话。不能仅解析未验证 JWT。允许过期 hint 的策略必须结合宿主当前/近期会话关联。

请求 client_id 必须与 hint 和可信客户端注册一致。post_logout_redirect_uri 必须与该客户端注册 URI 精确匹配、HTTPS 且无 fragment/userinfo；state 经 URL 编码加入跳转。SDK 返回现有 logout Planner 的本地会话和 Token 撤销 effects，宿主成功提交/执行后才能重定向。无 hint、确认 UI、全局 SSO、Back-Channel Logout Token 和网络发送不在本次实现中。

## 认证请求、交互与状态闭环

`PrepareAuthorization` 接收可信每客户端 `AuthorizationPolicy`，从服务端配置推导 Audiences，绑定接收时间；拒绝浏览器自定义 Audiences。所有客户端强制 S256，额外要求 state/nonce 非空（比标准 code flow 更严格），不修改二者原值。

`oauthflow.AuthorizationRequest` 支持 Prompt、可选 MaxAgeSeconds 和可信 RequestedAt。`DecideInteraction` 返回 continue/login/consent/select_account 或静默请求的 login_required/consent_required。Host 将请求绑定的认证、选择账号和同意证据传入，不能让客户端伪造 RequestedAt/AccountSelectedAt。IssueAuthorizationCode 会再次检查交互条件；兑换时再次检查 Consent 仍有效，防止 UI 决策或授权码签发后的撤销绕过。未实现的标准参数不得由宿主静默降级解释。

Discovery 要求包含 RS256；Token/Revocation/Introspection 分别声明客户端认证方法和 private_key_jwt 算法。发布前使用 `Metadata.ValidateCapabilities` 对照实际配置的签发算法、已接入适配器、客户端 grant/scope/PKCE/认证方法，防止能力漂移。Capabilities 必须来自真实装配配置，而不是简单复制 Metadata；宿主负责确保算法背后确有可用密钥。

`TokenState` / `TrackToken` / `RevokeToken` / `IntrospectToken` 提供纯状态转换，仅存储 Token 摘要。`StatefulBackend` 通过宿主 `TokenStateStore` CAS 提交，过期、未知和跨租户 Token 不暴露详情；Refresh 撤销连带同 Family 的已跟踪 Access Token，拒绝向已撤销 Family 新增 Token。`StatefulBackend.ValidateToken` 注入 `jose.VerifierConfig.StatusValidator` 后，验签、UserInfo 和内省共享实时撤销结果。它不是 AppGrant 状态校验器。高熵 Refresh Token 的单次消费/重用检测继续由 credential/refresh 负责。

宿主必须在一个事务中提交授权码消费、Refresh Family 转换、Token 跟踪记录与审计；不得先返回明文 Token 再跟踪。TokenState 中的 FamilyID 与 credential/refresh 的 Family ID 必须一致，撤销事务也需同步 Family 状态。当前状态聚合以宿主提供的完整快照为输入；大规模索引/分片和存储适配由宿主负责。

`BoundLogoutHintVerifier` 对当前有效 ID Token 执行真实验签，校验 issuer/client/sid/sub 与可信 SessionBinding 的一致性；需要绑定原始 nonce，本实现不自动接受过期 Hint。`LogoutService.Complete` 仅在宿主 LogoutCommitter 成功原子撤销 Session、执行 Token 效果并提交审计后返回跳转 URL；失败返回空 URL。`ApplyTokenLogout` 为本地退出只撤销匹配 Session 的 Token，不影响同账号其他会话。Plan 仍可用于宿主自有事务编排。

## 验证

`go test ./...`；重点测试见 `jose/oidc_test.go`、`oidc/services_test.go`。测试覆盖 Token profile 隔离、nonce/client/MaxAge、过期、JWKS 严格解析、公钥轮换接口、UserInfo scope 过滤、退出重定向/租户边界及撤销/内省错误语义。统一宿主 HTTPS 场景与密钥轮换验收见 `example/client/journeys.test.ts`，运行 `bun run example/client/run.ts`；范围说明见 `example/E2E_COVERAGE.md`。
