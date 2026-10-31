> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T05：private_key_jwt

- [x] 严格校验 `iss == sub == client_id`、Audience、JTI 和时间窗。
- [x] EdDSA、RS256 显式白名单及密钥类型检查。
- [x] 公钥 Resolver 和 JTI 重放 Validator 由宿主注入。
- [x] 实现现有 `ClientCredentialVerifier`，复用 Client Credentials 的 Scope/Audience 降权。

实现包：`clientassertion`；SDK 不保存客户端私钥和 JTI 集合。
