# SDK 集成一致性 P1 推进记录

本任务组承接 P0 安全契约，统一宿主集成边界。只提供类型、校验、纯逻辑、接口和标准 `net/http` 辅助；不提供存储、事务实现、限流基础设施或 HTTP Server。

| 顺序 | 专项 | 状态 | 记录 |
|---|---|---|---|
| 1 | Transition/Effect/Proof 元数据 | 已完成 | [P1-01](P1-01-transition-effect-proof.md) |
| 2 | AttemptGuard | 已完成 | [P1-02](P1-02-attempt-guard.md) |
| 3 | RequestMetadata/TrustedProxy | 已完成 | [P1-03](P1-03-request-metadata.md) |
| 4 | OAuth/OIDC HTTP Decoder/Writer | 已完成 | [P1-04](P1-04-oauth-oidc-http.md) |

完成标准：失败关闭、无基础设施绑定、兼容现有领域 API、全量测试和 `go vet` 通过。

完成日期：2026-11-01。实现未增加存储、事务、限流器、代理服务或 HTTP Server。
