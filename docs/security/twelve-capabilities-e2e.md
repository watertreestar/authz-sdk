# 十二项能力 E2E 使用指南

本指南对应 [`example/hostintegration/twelve_capabilities_e2e_test.go`](../../example/hostintegration/twelve_capabilities_e2e_test.go)。示例从宿主 HTTP 入口开始，经过 SDK 验证和纯状态转换，再回到宿主 CAS、Outbox、Provider 和响应层。

示例是可执行的接线规范，不是生产服务。测试 Map、Mutex、`httptest.Server` 和假密码学验证器全部属于示例宿主，核心 SDK 没有存储或 HTTP Server。

## 运行方式

```bash
go test ./example/hostintegration -run 'TestTwelveItem' -v
go test -race ./example/hostintegration -run 'TestTwelveItem'
```

全仓回归：

```bash
go test -count=1 ./...
go vet ./...
```

## 完整请求旅程

```text
POST /token（宿主路由）
  -> OAuth HTTP Decoder 严格解析
  -> TrustedProxy/RequestMetadata 解析
  -> AttemptGuard begin
  -> 宿主验证一次性凭证
  -> challenge.Consumer 原子消费
  -> VerifiedProof -> TOTP/WebAuthn Authenticator
  -> AttemptGuard success/failure
  -> Transition{NextState, AuditEvents, Effects}
  -> 宿主 CAS 保存 Session + Audit + Outbox
  -> OAuth Token Writer

GET /reports
  -> 宿主读取 Session/Token 状态
  -> WithSecurityContext
  -> Step-up 校验
  -> SecurityAuthorizer
  -> typed EnforcementPlan
  -> 宿主 Repository Applier
  -> 业务 Handler
```

Effect Worker 使用 EffectID/IdempotencyKey 去重，执行成功后调用 `transition.NewProof`。状态、Audit 和 Outbox 必须在同一宿主事务中提交，示例中的 Mutex 只能说明调用顺序。

## 十二项映射

| # | 能力 | 示例入口 | 生产宿主必须替换/实现 |
|---|---|---|---|
| 1 | Snapshot 与版本迁移 | `snapshot.Migrate` | 数据库读取、备份、迁移任务、CAS |
| 2 | JTI/Nonce/Replay | `challenge.ReplayConsumer` | 共享、原子、带 TTL 的 Replay Provider |
| 3 | Transaction/CAS/Outbox | `commitLogin`、`transition.NewProof` | 真实事务、Outbox、幂等 Worker、死信 |
| 4 | HTTP/OAuth/OIDC/SAML/JWKS | `/token`、SAML Decoder、JWKS Writer | 路由、TLS、XML/签名验证、Endpoint 策略 |
| 5 | 一次性认证与 WebAuthn | TOTP、WebAuthn `VerifiedProof` | Challenge 保存、密码学验证、设备交互、短信/邮件发送 |
| 6 | Key/KMS/轮换 | `ProviderCapabilities`、`rotation.EffectProof` | KMS/HSM/Vault 调用和密钥材料生命周期 |
| 7 | 限流/风险/锁定 | `AttemptGuard`、`risk.Evaluate`、`SetAccountStatus` | 分布式计数、锁定事务、自动解锁、WAF/CAPTCHA |
| 8 | TLS/可信代理/元数据 | `ForwardedRequestMetadataResolver` | TLS 终止、固定可信网段、转发头清理 |
| 9 | 审计 | `audit.Event.Validate` | Audit Outbox、发布、留存、告警和访问控制 |
| 10 | EnforcementPlan | `/reports` Repository Applier | 参数化查询、字段投影、分页限制和防绕过测试 |
| 11 | 管理后台/UI | `/admin/ui` 宿主路由 | 页面、Consent、运营后台；SDK 永不提供 |
| 12 | 真实基础设施验收 | `ReplayProtectorSuite` | 数据库/Redis/KMS、多节点、切换、压力和容灾测试 |

## Challenge 与认证 Proof

宿主先加载自己保存的 Challenge，校验原始 OTP、OIDC/SAML Assertion 或 WebAuthn Response，然后调用：

```go
proof, err := consumer.ConsumeChallenge(ctx, challenge.Ticket{
    Purpose:     challenge.PurposeWebAuthn,
    TenantID:    tenantID,
    BindingID:   appID,
    ChallengeID: opaqueChallengeID,
    ExpiresAt:   expiresAt,
})
```

只有消费成功才能构造 `authn.VerifiedProof`。`ChallengeID` 必须使用非秘密、不含原始 OTP/Nonce/Assertion 的标识。Provider 错误和未知提交结果必须拒绝认证。

`VerifiedProof` 的以下字段必须一致：

- `ChallengeProof.TenantID == AuthRequest.TenantID`
- `ChallengeProof.BindingID == AuthRequest.AppID`
- `ChallengeProof.ChallengeID == VerificationID`
- Purpose 与认证方式匹配
- Proof 尚未过期，消费时间不在未来

## AttemptGuard、风险与账号锁定

推荐调用顺序：

1. 认证前发送 `AttemptBegin`；Deny 立即终止，Step-up 进入增强认证。
2. 密码学验证失败发送 `AttemptFailure`。
3. 完整认证与提交成功后发送 `AttemptSuccess`。
4. 将 `AttemptResult` 和业务风险信号交给 `risk.Evaluate`。
5. 严重风险需要锁定时，宿主在事务中调用 `identity.Machine.SetAccountStatus(..., AccountSuspended, ...)`，同时提交 AuthVersion、Session/Token 撤销和 Audit/Outbox。

示例演示第三次失败后 Deny 和账户暂停。生产实现还应保存锁定原因、`LockedUntil` 或等价宿主状态，并实现经过验证的解锁流程；SDK 不提供 Redis 限流器或后台解锁任务。

## EnforcementPlan 使用规则

`EffectModify` 不是普通 Allow。宿主必须安装 `RequireSecurityWithEnforcementPlan` 并提供 `EnforcementPlanApplier`。Applier 应：

- 在查询阶段强制 Tenant/Project；
- 把 Filter 翻译成参数化查询；
- 应用 FieldAllow/FieldDeny；
- 将 Limit 与客户端分页取更严格值；
- 对不支持的 Extension 失败关闭。

缺少 Applier、计划无效或 Repository 无法执行时，不得进入业务 Handler。

## Key Provider 与轮换

启动时读取 `keyring.ProviderCapabilities`，确认 Provider 版本、算法和操作。收到 Rotation Effect 后，宿主幂等调用 KMS，并使用：

```go
proof, err := rotation.NewEffectProof(
    effect,
    executionID,
    capabilities.ProviderID,
    capabilities.ProviderVersion,
    completedAt,
)
```

进入下一轮状态转换前执行 `rotation.ValidateEffectProof`。Provider 版本变化、EffectID/PlanVersion/StateVersion 不匹配都必须拒绝。

## 生产验收

示例通过不等于生产就绪。至少还要在宿主仓库完成：

- Replay 同键跨节点并发仅一次成功；
- CAS 冲突、提交超时和提交结果未知；
- Snapshot 与 Audit/Outbox 不发生部分提交；
- Redis/数据库故障时认证失败关闭；
- KMS 轮换、旧公钥保留、缓存刷新和紧急撤销；
- 可信代理链、TLS 终止和伪造 Forwarded Header；
- EnforcementPlan 的越租户、字段泄露和分页绕过；
- 多节点、主从切换、备份恢复、压力和容灾演练。

详细清单见 [`Provider 实现指南`](provider-implementation-guide.md)。
