# T03：MFA、恢复码与账户恢复

- [x] RFC 6238 TOTP 参数、时间偏差和时间步重放保护。
- [x] Passkey 元数据生命周期、用户验证结果和 SignCount 回退保护。
- [x] 恢复码 HMAC 摘要、KeyID 和单次消费。
- [x] 账户恢复因子验证、可选管理员审批、完成、取消和安全效果。
- [x] Secret、私钥、恢复码明文不进入状态或事件。

实现包：`mfa`、`recovery`。WebAuthn ceremony 的密码学验证由宿主适配器完成，SDK 只接受验证结果并执行安全状态转换。
