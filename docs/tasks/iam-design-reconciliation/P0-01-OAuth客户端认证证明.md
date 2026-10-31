# P0-01 OAuth 客户端认证证明

- [x] Confidential Client 必须消费可信验证器结果，不能信任方法枚举。
- [x] Public Client 保持 PKCE S256 路径。
- [x] 旧 Confidential 入口失败关闭并提供迁移说明。
- [x] 覆盖错误 Client、伪造方法、验证失败、过期证明和成功兑换。
- [x] Secret、Assertion、证书材料不进入状态或审计。
