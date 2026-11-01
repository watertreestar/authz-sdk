# 宿主集成示例

本目录演示 SDK 与宿主边界的接线方式，不提供可部署服务。

- 所有假 Provider、CAS 和状态容器只存在于 `_test.go`，不能被生产代码导入。
- HTTP 示例只使用 `httptest` 调用 Decoder、Writer 或 Middleware；路由、监听端口、TLS 和部署仍由宿主负责。
- 示例中的内存 CAS 仅展示提交顺序与冲突结果，不代表数据库事务、跨节点一致性或 Outbox 实现。
- 生产接入必须按照 [`Provider 实现指南`](../../docs/security/provider-implementation-guide.md) 完成并发、故障、轮换及多节点验收。

## 十二项能力完整旅程

`twelve_capabilities_e2e_test.go` 使用宿主拥有的 `httptest.Server` 和测试状态，串联：

1. Snapshot SchemaVersion 迁移；
2. Replay/Challenge 原子消费；
3. Transition、CAS、Audit 和 Outbox；
4. OAuth、SAML、JWKS HTTP Codec；
5. TOTP/WebAuthn VerifiedProof；
6. Key Provider 能力与 Rotation Proof；
7. AttemptGuard、风险评分和账号暂停；
8. TrustedProxy 请求元数据；
9. Audit Schema 校验；
10. Typed EnforcementPlan；
11. 宿主自有管理 UI 路由；
12. 宿主 Replay Provider Contract Test。

完整场景、接线顺序和生产替换要求见 [`十二项能力 E2E 使用指南`](../../docs/security/twelve-capabilities-e2e.md)。

运行示例：

```bash
go test ./example/hostintegration -v
```

只运行完整旅程和宿主契约：

```bash
go test ./example/hostintegration -run 'TestTwelveItem' -v
```
