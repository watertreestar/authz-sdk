# T05：Public Client Refresh 原子编排

本期提供 `PlanRefresh`、`FinalizeRefresh` 和一次性 `Refresh` 服务入口，使用与登录相同的宿主原子命名空间和 `Committer`。不启动 Endpoint、不提供生产存储。

## 调用边界

```go
// State 是宿主权威一致快照，ClientType 来自注册信息，不能从请求绑定。
tokens, err := loginflow.Refresh(ctx, loginflow.RefreshSnapshot{
    State: snapshot,
    ClientType: "public",
}, loginflow.RefreshRequest{
    OperationID: operationID,
    RequestFingerprint: fingerprint,
    TokenID: randomJTI,
    ActorID: accountID,
    ClientID: registeredClientID,
    Token: presentedRefreshToken,
}, dependencies)
```

移动端 Public Client 使用 ClientID 绑定，但 ClientID 不充当秘密。本期明确拒绝 Confidential Client；其可信客户端证明适配尚未实现，不能通过传入一个 `authenticated=true` 或伪造 ClientType 绕过。宿主必须保护整个输入事实来源。

Family 在创建时携带不可变 `LoginBinding`；`credential/refresh.InspectForClient` 验证完整 HMAC 摘要并返回隔离副本，仅靠 Family locator 不能触发撤销。绑定 Family 禁止从旧 `Rotate` / `RotateForClient`（包括现有 OAuth Refresh 兑换路径）直接轮换，必须走 `RotateForLogin` 和生命周期编排。低层状态机仍是可信宿主工具，不是针对恶意宿主的安全沙箱。

## 生命周期与原子性

- 校验完整 Session/Family 根与聚合记录一致、Scope/Client/App 一致、当前账号版本和资格。
- 不要求旧 Access Token 未过期；Refresh 秘密必须正确且 Session 空闲/绝对期限和 Family 固定期限仍有效。
- Scope/Audience 可选收窄，不可扩大；沿用 Family 的原 AuthTime/AMR/Assurance。
- Refresh 不 Touch LastSeenAt，不延长 Session 或 Family 固定截止时间；新 Access 受当前剩余期限约束。
- 轮换原子保存：旧 Refresh 消费、新 Refresh HMAC 摘要、新 Access/Refresh 跟踪记录、Family 根版本和审计。
- 跟踪记录新增 `Consumed` 表示已轮换 Refresh 不再 active；它不同于 Family 撤销，不会阻止向仍有效 Family 追加新 Token，也不会撤销之前仍有效的 Access。
- 提交时必须重新检查账号/资格、版本、Session/Family 状态和截止时间；原子比较 Account/Policy/Session/Family/Token 守卫，不能分别提交。

## 重用与竞态

同一快照的两个轮换候选最多一个提交。失败方丢弃候选秘密，确认冲突后重载；若旧 Token 已消费，`Refresh` 生成并提交整链撤销结果，再返回 `login.reauthentication_required`。移动端必须 single-flight；初版不提供并发宽限或重复返回秘密。

重用撤销同时处理真实 Refresh Family、Session、根元数据及所有关联 Access/Refresh 跟踪记录，并推进受影响并发组版本。撤销写入失败返回不可用，不能声称已撤销。已撤销/过期链直接拒绝，不再签发。

提交成功但结果未知时不返回 Token，不盲目重试；通过宿主 OperationReader 查询。确认历史成功也不重新获取秘密，应重新认证。

## 当前限制

- 后续已补齐 Confidential Client 的 WithClientVerifier 入口与独立 RefreshIntrospector，见 [ADAPTERS.md](ADAPTERS.md)。本文前述 Public-only 描述仅指原普通入口。
- 内省不能把 InspectForClient 返回的 consumed token 当 active，更不能通过 Hint 选择弱路径。
- 独立退出/踢下线命令与全端版本屏障归 T06。
- 真实数据库、多节点、事务未知结果恢复仍由宿主验收。

## 测试

`refresh_test.go`：正常轮换、不可变绑定/证据/寿命、单赢家与重用撤销、伪造秘密/跨 Client/租户、签名/审计失败回滚、提交时过期和未知结果。

`refresh_race_test.go`：刷新与登录淘汰撤销两种先后顺序；冲突后重载的撤销覆盖新 Access。

`refresh_boundary_test.go`：低层旧入口不能刷新绑定 Family、绑定替换拒绝、Access 过期仍可合法刷新、后台刷新不续活及空闲边界拒绝。
