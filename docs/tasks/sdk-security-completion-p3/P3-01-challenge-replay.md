# P3-01 Replay 全场景与 Challenge 原子消费

状态：已完成

- 新增 `challenge.Ticket`、版本化 `challenge.Proof`、`Consumer` 和 `ReplayConsumer`。
- 统一 OAuth State、OIDC Nonce、SAML Request、WebAuthn Challenge 与一次性验证码 Purpose/Namespace。
- 原子占用键绑定 Tenant、Binding 和 Challenge ID；存储错误、重复和过期均失败关闭。
- SDK 不创建或保存 Challenge，不提供 Replay 存储。
