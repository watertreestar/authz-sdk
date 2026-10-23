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
