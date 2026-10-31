> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# IAM 路线图闭环任务清单

本任务组对应 `docs/review/IAM-SDK-设计方案复审与闭环清单.md` 第 5 节。所有能力只提供纯模型、状态机、验证器、效果和审计事件；HTTP、数据库、KMS、通知和持久化由宿主负责。

> 历史说明：本清单记录中期路线图。MFA/恢复证明、Federation 信任与账号合并、完整 ReBAC、OAuth、统一资源选择器和合规能力已在后续最终闭环中加固或补齐，当前状态见 `docs/review/IAM-SDK-设计方案剩余差异实施清单.md`。

- [x] T01：OIDC/SAML Federation 与 ClaimMapping。
- [x] T02：JIT、Invite、Approval 账户供应。
- [x] T03：TOTP、Passkey、恢复码和账户恢复。
- [x] T04：Local/Tenant/Global Logout。
- [x] T05：`private_key_jwt` 客户端认证。
- [x] T06：ApplicationDefinition、Installation 和 AppGrant。
- [x] T07：ReBAC 与外部关系引擎契约。
- [x] T08：风险策略、设备可信和异常登录。
- [x] T09：密钥、Pepper 和摘要密钥轮换协调。

统一验收：转换不修改输入快照；错误使用稳定 `sdkerr.Code`；事件不含敏感明文；测试覆盖正常、拒绝、过期、重放或越界路径。
