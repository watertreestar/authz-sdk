> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T03：MFA、恢复码与账户恢复

- [x] RFC 6238 TOTP 参数、时间偏差和时间步重放保护。
- [x] Passkey 注册要求 RP、Challenge、User Verification 和 AttestationEvidence，断言阶段保留 SignCount 回退保护。
- [x] 恢复码 HMAC 摘要、KeyID 和单次消费。
- [x] 账户恢复因子验证、可选管理员审批、凭证替换准备、宿主完成证明、取消和安全效果。
- [x] 旧无证明 `mfa.Activate` 与 `recovery.Complete` 保留符号但失败关闭。
- [x] Secret、私钥、恢复码明文不进入状态或事件。

实现包：`mfa`、`recovery`。WebAuthn ceremony 的密码学验证由宿主适配器完成，SDK 只接受验证结果并执行安全状态转换。
