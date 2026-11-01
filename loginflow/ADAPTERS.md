# 客户端证明、Refresh 内省与 OAuth Code 原子接入

## Confidential Client Refresh

`PlanRefreshWithClientVerifier` / `RefreshWithClientVerifier` 接收可信注册 ClientDefinition、ClientAuthenticationInput 和 oauthflow.ClientAuthenticationVerifier。验证器应真实验证 secret/private_key_jwt/mTLS，并在返回前原子消费一次性 assertion 的防重放状态。SDK 检查 ClientID、方法、VerificationID、VerifiedAt、Client 状态、App/Tenant 及 Refresh Grant。

计划增加 `client_registration` 守卫（ID=ClientID，Scope=目标用户，版本=Client.Version）。宿主提交必须从同一权威注册事实比较版本；客户端暂停/密钥或认证方法变化必须推进注册版本。不能由调用方自报“已认证”替代验证器。外部 JTI 消费不可回滚；签名/提交失败需要新的 assertion，不缓存秘密重试。

旧 Public 入口仍拒绝 Confidential；注册与 Snapshot.ClientType 都由宿主加载，不能接受客户端 JSON。

## Refresh 内省

`RefreshIntrospector.Introspect` 先调用 TokenOperationAuthorizer，再由 RefreshIntrospectionSource 加载完整用户命名空间，验证完整 HMAC 秘密与 Client 归属，检查 Current/Consumed/Revoked、Family/Session 寿命、账号版本/资格与策略。合法 Caller 查询未知/错误/已消费/撤销 Token 返回 inactive；存储/密钥故障返回 unavailable。

Source 可用 locator 查找有限候选，但不得凭 locator 确认所有权。Resource Server 默认不能查看别的 Client 的 Refresh；调用前的 Caller 必须经过真实认证。内省不轮换、不生成随机 Token、不 Touch、不产生状态副作用。

这是独立适配器，不会自动安装 HTTP 路由或改造原 Access backend。宿主按 Token 结构选择 Access 或 Refresh 验证路径，不能因客户端 hint 绕过秘密验证。Source 返回 wrapped oidc.ErrUnknownToken 也只映射 inactive。

## OAuth Code 与登录原子建链

`PlanOAuthLogin` 调用现有 oauthflow 状态机执行真实 code 摘要、redirect、Public PKCE S256 或 Confidential 客户端证明、Consent 校验，然后将候选 OAuth State 放入同一个登录 Plan，替代本地 LoginProof 消费。其余准入/Family/JWT Finalize/提交与登录一致。

宿主必须保存和比较 `oauth` 聚合守卫（ID=`oauth`），同时提交 OAuth code 已消费状态、Session/Family/Token、分组、审计和操作结果。不能先单独保存 OAuth 候选。提交时重新检查 code/consent 截止和当前授权状态；OAuth/账号/策略所有修改者都要推进对应版本。示例宿主验证审计失败全部回滚及重复兑换冲突。

AuthorizationCode 新增 AuthenticationVersion，必须在最初真实认证时写入 SubjectAuthenticationEvidence.AuthenticationVersion 并随 IssueAuthorizationCode 保存。不能在兑换时用当前账号版本补值。旧 code 版本为零拒绝；账号版本屏障后旧 code 拒绝。当前 SubjectAuthenticationFromSecurityContext 通用投影不会猜测版本，宿主应从可信账号认证快照显式设置。

Nonce 的 ID Token 投影仍由宿主按原 OAuth intent/authorization 处理；此适配只返回 Access 登录候选，不自动签发 ID Token，也不提供完整 /token HTTP 响应。

## 范围与测试

实现文件：oauthflow/client_proof.go、loginflow/{refresh,introspection,oauth_login}.go。

测试：adapters_test.go、adapter_review_test.go，含客户端证明缺失/替换/未来时间、注册版本冲突、Refresh 当前/已消费/伪造/Caller/故障、PKCE code 原子提交/回滚/重放、旧认证版本 code 拒绝。

真实数据库和多节点不在此次实现/审查范围；内存事务用来验证 SDK 提交契约，不是部署证明。
