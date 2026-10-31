> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T04：Keyring 和 JWT

- [x] 实现不含私钥的密钥元数据转换；
- [x] 实现 Ed25519 和 RSA-SHA256 签名与验证；
- [x] 强制校验 Claim、时间、issuer/audience、算法、`kid` 和密钥窗口；
- [x] 直接适配根包 `TokenIssuer` 和 `TokenVerifier`；
- [x] 测试篡改、算法混淆、错误密钥类型和轮换。

验收标准：不支持对称算法和 `none`；私钥只通过宿主 Provider 提供；拒绝低于 2048 位的 RSA 密钥。
