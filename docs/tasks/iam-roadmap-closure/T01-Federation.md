> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T01：Federation 与声明映射

- [x] OIDC/SAML Provider、Issuer、ClaimMapping 和启停状态。
- [x] 使用 `issuer + subject` 作为外部身份唯一边界，Subject 保持大小写。
- [x] 宿主先完成断言密码学验证；SDK 再复核 Provider、Issuer、算法、Audience、Nonce/InResponseTo、验证编号和重放证据，不实现协议 Endpoint。
- [x] 外部组和角色只能映射为普通属性，不能直接提升本地权限。
- [x] 外部身份绑定、停用及 Session 撤销效果。
- [x] Strict、VerifiedEmail、ManualApproval 账号链接策略和需要宿主证明的账号合并状态机。

实现包：`federation`。
