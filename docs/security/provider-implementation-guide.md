# Provider 实现指南

本文面向把 authz-sdk 接入真实系统的宿主团队。SDK 负责领域类型、纯逻辑、校验器和接口；宿主负责存储、事务、网络拓扑、密钥设施和运维。接口实现失败时必须失败关闭，不能退回弱认证、跳过限制或继续使用未确认状态。

## 通用实现规则

Provider 应当：

- 在方法返回前校验租户、聚合 ID、版本、过期时间和 SchemaVersion；未知版本拒绝处理。
- 以 `(tenant, namespace, aggregate/key)` 作为隔离边界，避免跨租户碰撞。
- 接受 `context.Context` 的取消和截止时间，但不能把“调用方取消”误报为业务拒绝。
- 返回稳定、可分类的错误；基础设施不可用与凭证无效必须可区分，对外响应仍由宿主做安全映射。
- 日志和指标不得记录 Token、Cookie、密码、API Key、Pepper、私钥、OTP、WebAuthn 响应或完整 Assertion。
- 明确最大输入、批量大小、超时、重试和连接池限制。重试只用于可安全重试或有幂等键的操作。

接口骨架只表达依赖注入，不暗示具体基础设施：

```go
type HostProviders struct {
    Replay       replay.Protector
    TokenIssuer  authz.TokenIssuer
    TokenVerifier authz.TokenVerifier
    PlanApplier  authz.EnforcementPlanApplier
}
```

## ReplayProtector

`Reserve(ctx, namespace, key, expiresAt)` 必须是一个原子“检查并占用”操作：第一次返回 `true`，未过期的重复调用返回 `false`。错误意味着状态未知，调用方必须拒绝继续。

生产检查清单：

- 所有能够接受同类凭证的节点共享同一逻辑状态。
- Namespace 和 Key 共同唯一；Namespace 不得被忽略。
- 占用的有效期至少覆盖凭证允许窗口和 Clock Skew。
- 并发竞争只能有一个成功者；网络超时后的未知提交结果不得被当成未占用。
- TTL 清理是容量治理，不得依赖清理任务来保证过期判断正确。

使用 `contracttest.ReplayProtectorSuite` 验证单实例可观察契约；另在真实多节点拓扑中验证并发、分区和故障恢复。

一次性流程通过 `challenge.ReplayConsumer` 生成版本化非秘密 Proof。宿主先从自己的状态中加载并密码学验证 Challenge，再传入只含 Tenant、Binding、Challenge ID 和过期时间的 Ticket；不得把原始 State、Nonce、OTP、WebAuthn Response 或 SAML Assertion 放进 Ticket/Proof。

## Snapshot 与 SchemaVersion

读取时先解析 Envelope，再检查 SchemaVersion，最后解码 Payload。未来版本、缺失版本和不受支持的降级都应拒绝。迁移器应是显式、逐版本且可重复运行的纯转换；迁移后的状态仍需执行领域校验。

写入时保存当前版本 Envelope，不要让数据库行版本、业务状态版本和 SchemaVersion 共用同一个字段。

## Transition、CAS、Effect 与 Proof

宿主应在一个真实事务或等价原子边界内：

1. 比较 `ExpectedVersion`；
2. 写入 `NextState` 和 `StateVersion`；
3. 追加版本绑定的 Audit Event；
4. 把 Effects 写入 Outbox 或等价可靠队列入口。

CAS 失败时重新加载并重新执行领域计划，不得强行覆盖，也不得重放基于旧状态生成的一次性证明。Effect 消费者以 `IdempotencyKey` 去重，并核对 Tenant、Aggregate、Operation 和 StateVersion。执行完成后的 `Proof` 必须由 `transition.NewProof` 构造或经 `ValidateProof` 校验，且只绑定一个 Effect。

SDK 不提供事务管理器、Outbox 表、消息队列或 Worker。

## EnforcementPlan

`EffectModify` 不是普通 Allow。Repository Applier 必须执行计划中每个已填充字段：

- TenantID/ProjectID 进入数据查询边界，不能仅在返回后过滤。
- Filters 翻译为参数化查询或等价安全表达式，禁止字符串拼接。
- FieldAllow/FieldDeny 在序列化或投影边界强制执行。
- Limit 必须收紧查询，不能被调用方更大的分页值覆盖。
- Extensions 只有在显式注册且执行器支持时才可接受；不支持即失败关闭。

Applier 返回的 Resource 和上下文只表示计划已交给宿主边界；宿主仍需测试真实查询不会越租户、越项目或泄露字段。

## AttemptGuard

宿主计数器必须实现共享、原子的 Begin/Success/Failure 语义，并以稳定的租户、主体、凭证类别及风险维度分桶。成功重置与失败递增不能丢更新；Provider 超时或结果不合法时拒绝认证。测试滑动窗口边缘、并发失败、节点切换、计数器不可用和封禁恢复。

SDK 不实现 Redis、数据库计数器或限流网关。

## RequestMetadata 与 TrustedProxy

默认使用直连 Peer 信息并忽略转发头。只有确认直连上游属于 `TrustedProxy` 时，才启用 Forwarded Resolver。宿主需固定可信 CIDR/前缀，清理来自公网客户端的 `Forwarded`/`X-Forwarded-*`，并保证代理追加链规则一致。

拒绝同时混用 `Forwarded` 与 `X-Forwarded-*`、不完整链、非法地址和无法确定的 Scheme/Host。CSRF ExternalOriginResolver 必须复用同一可信代理边界。

## TokenIssuer 与 TokenVerifier

这两个接口允许宿主选择短期 JWT、PASETO 或不透明 Token；SDK 的调用方不应依赖具体编码。

- Issuer 只签发经过验证且已提交必要状态的身份，不把候选凭证或 Secret 写日志。
- Verifier 必须检查签名/服务端状态、Issuer、Audience、Expiry、NotBefore、算法/版本白名单以及租户和凭证生命周期约束。
- JWT Key Resolver 的 `kid` 只能用于定位候选公钥，不能决定算法或跳过 Issuer/Audience。
- 不透明 Token 的查询失败属于不可用，不得当作匿名或自动通过。
- Refresh Token 应保持不透明、单向摘要存储并原子轮换；重用检测按 Family 策略撤销。

浏览器 Session Cookie 仍由宿主保存 Session 状态并配置 SDK Cookie/CSRF 辅助；SDK 不保存 Session，也不提供 Token Endpoint。

## Key、Pepper 与 Secret Provider

- 私钥、Pepper 和 Client Secret 从宿主受控设施按需取得，最小权限访问，缓存有明确上限和清除策略。
- 轮换期间保留验证旧数据所需的公钥/版本；新签名只用当前 Active Key。
- Provider 返回 Key ID 和算法元数据，调用方固定算法白名单；禁止算法由不可信 Token 自由选择。
- Pepper/Secret 使用可区分版本，迁移以“验证旧版本、写入新版本”为原则，不可静默回退到无 Pepper。
- 吊销、禁用或 KMS 不可用时失败关闭，并产生不含秘密的审计/告警信号。
- 上线前读取并校验 `keyring.ProviderCapabilities`，确认算法和 Sign/Verify/Generate/Activate/Retire/Revoke 操作满足配置；能力版本变化需要重新验收。
- 执行 Rotation Effect 后使用 `rotation.NewEffectProof` 绑定 EffectID、PlanVersion、StateVersion、执行 ID 和 Provider 版本，再进入下一阶段。

## 错误与可观测性

内部至少区分 InvalidArgument、Unauthenticated、PermissionDenied、Conflict、FailedPrecondition 和 Unavailable。对外错误不得暴露用户是否存在、签名细节、密钥 ID 枚举结果或数据库信息。

审计事件在持久化/发布前调用 `Validate`，保留 SchemaVersion、状态版本、请求关联 ID 和安全结果。日志字段应采用 ID 或不可逆摘要，禁止把秘密放进 `error.Error()`。

## 宿主验收矩阵

| 维度 | 最低验收 |
|---|---|
| 并发 | 同 JTI/Nonce 仅一次成功；同版本 CAS 仅一次提交；计数不丢更新 |
| 多节点 | 请求切换节点后仍能检测重放、撤销、限流和 Session 状态 |
| 故障 | 超时、连接中断、部分提交、队列不可用均失败关闭；未知结果可安全对账 |
| 时钟 | Clock Skew 边界、过期前后、节点时钟偏差和闰秒/同步异常 |
| 轮换 | 新旧 Key/Pepper 重叠期、撤销、缓存刷新、未知 `kid` 和旧版本淘汰 |
| 隔离 | Tenant/Project/Namespace 相同 ID 不串数据，查询计划无法绕过 |
| 恢复 | 重启和故障转移后幂等键、重放记录、版本与 Outbox 状态仍一致 |
| 脱敏 | 日志、Trace、Metric、审计和错误中不出现凭证明文或私钥材料 |

Contract Test Kit 只能覆盖其中的通用黑盒子集。生产发布前，宿主必须在所选数据库、缓存、KMS、队列和代理拓扑上完成其余验收并保留证据。
