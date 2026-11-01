# T04：登录准入与原子提交接入

## 一次登录调用

```go
// snapshot 必须由宿主在一致读取点加载，不可从 HTTP JSON 反序列化。
result, err := loginflow.Login(ctx, snapshot, loginflow.LoginRequest{
    OperationID: operationID,
    RequestFingerprint: fingerprint, // 宿主规范化请求的 SHA-256 hex
    SessionID: randomSessionID,       // 宿主 CSPRNG，不信任客户端
    TokenID: randomJTI,
    ActorID: authenticatedAccountID,
}, loginflow.LoginDependencies{
    Issuer: strictJWTIssuer,
    Refresh: refreshMachine,
    Committer: atomicHostCommitter,
    Clock: clock,
})
```

`Login` 仅尝试一次：规划 → 签名 → Finalize → 提交 → 检查回执 → 返回。任何错误返回零值 `LoginTokens`，不返回未提交候选 Refresh 明文。API 响应和日志由宿主负责，禁止日志记录 Token。

高级调用可以使用 `PlanLogin`、`LoginTokenRequest`、`FinalizeLogin` 和 `CommitAndPublishLogin`。候选秘密只保存在私有内存字段，`Plan()` 返回不含秘密的克隆。`FinalizedLogin` 提交句柄只允许一次尝试，冲突/未知也不能重复发布；若需重试，先由宿主解决提交状态并重载证明和快照。

## 本地单次授权记录

`LoginProof` 是宿主完成密码/Passkey/OAuth 验证后创建的内部记录，包含可信账号/应用/Client/平台、认证版本、期限、认证证据及批准的 Scope/Audience。它不是浏览器/移动端可直接提交的凭证模型。

本期采用内部记录路径，不自动消费 `oauthflow.State` 的 Authorization Code。若外部协议验证已消费一次性材料，宿主应将可信结果转为短时本地授权记录；本地记录在登录事务中从未消费变为已消费。外部系统交互不是本地事务的一部分，失败可以重新验证，不能绕过本地证明消费。

后续已提供 PlanOAuthLogin 专门适配，将 OAuth NextState 与登录建链同计划提交，见 [ADAPTERS.md](ADAPTERS.md)。不要先独立持久化兑换结果，再宣称跨聚合原子。

## 原子命名空间与守卫

`LoginSnapshot` 是按 `(issuer, tenant, internal subject)` 隔离的完整用户状态，包含所有严格模式 Session/Family 根与对应聚合记录。不能混入旧格式、M2M 或其他租户记录，也不能只加载某个平台的部分会话列表。

原型使用以下整聚合守卫：

| Kind | ID | 比较对象 |
|---|---|---|
| account_security | `account` | Security.AccountVersion |
| client_policy | JSON tuple `[AppID, ClientID]` | 账号/Client/App 资格、认证/生命周期/准入规则对应的 ClientPolicyVersion |
| session | `sessions` | Session State.Version |
| family | `families` | Refresh State.Version |
| token | `tokens` | TokenState.Version |
| authorization_proof | Proof.ID | Proof.Version、未消费及其截止时间 |
| admission_group | JSON tuple `[AppID, RuleID]` | Group.Version；零表示 key 不存在 |

所有 key 都必须加上 Scope。账号启用/AuthVersion 变化必须推进 AccountVersion；App/Client/策略变化必须推进受影响 ClientPolicyVersion。其他 Session/Refresh/Token 写入口也必须采用相同整聚合版本，否则无法保证冲突检测。整用户聚合方案偏保守，会串行化同账号的不同设备写入；未来细分守卫需要独立评审。

规则列表必须来自完整、版本化宿主策略。所有匹配新平台的组、以及旧设备被淘汰而影响的组，都必须比较版本并推进。空组必须使用原子不存在条件或等价锁，不能仅锁查询到的 Session 行。

宿主在一个事务/CAS 内：

1. 验证操作 ID、Scope、请求指纹；重复成功操作不重新执行，回执标记 Replayed；
2. 校验 `ValidateLoginPlan` 并比较全部版本/不存在守卫；
3. 重新检查当前账号版本/启用、App/Client 资格、单次证明未消费和提交时期限；可信提交时间不得早于计划时间；
4. 原子保存 Session/Family/Token 状态与根元数据、组版本、Proof 消费、Audit、Outbox、Operation 结果；
5. 返回绑定完整 `DigestPlan` 的提交回执。

多个独立仓储 CAS 不满足上述契约。SDK 公开 Plan 类型并非抵御恶意宿主的边界；宿主只能接受本进程可信规划器产生的计划，不能提供任意客户端 Plan 提交 Endpoint。

## 多平台与期限

`AdmissionRule` 支持按 App 的全平台组，以及显式平台集合，如 `mobile={ios,android}`。所有规则取交集。`RejectNew` 规则先检查，不能通过另一组淘汰绕过；`EvictOldest` 按 LastSeenAt/CreatedAt/SessionID 确定排序并去重。该算法是确定性安全淘汰，不承诺数学上全局最少淘汰数。

平台来源必须是可信 Client 注册/服务端映射，不是设备真实性证明。旧链淘汰同时撤销 Session、真实 Refresh Family、根元数据、关联 Token，并计划非安全关键的 Outbox 通知。

计划时刻按 JWT 秒精度；Refresh Machine 与 Issuer 必须用一致时刻。漂移导致候选事实不一致时拒绝，不能悄悄改写预先指定的 jti/iat/nbf/exp。Family 固定期限不超过 Session，Access 不超过 Family 剩余寿命；提交还受初次 Proof 截止时间和 Access 有效期限制。

## 测试宿主示例

`login_test.go` 的 `atomicLoginHost` 仅用于可执行契约测试。一个互斥锁模拟所有状态与事件的可串行化事务，包含缺失组 key 的并发、审计写失败、版本冲突和提交后响应未知。不是生产仓储，不提供跨节点能力。

实际宿主还必须完成数据库隔离、主从权威读、事务超时/未知结果、唯一索引、重复操作恢复、多节点故障和压力验收。成功查询历史操作只能确认已提交，不能重新获取秘密响应；需按策略重新认证。
