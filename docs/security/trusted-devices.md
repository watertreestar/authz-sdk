# 可信设备

`trusteddevice.Service` 提供 `Enroll / Verify / List / Revoke`。它证明当前请求持有此前经二次验证登记的设备凭据，输出 `risk.Device`；不会产生用户登录、提高 MFA assurance、打开 Safe 窗口或延长 Remember Me 会话。

例如张三在用户端通过一次新鲜 TOTP 校验，选择信任这台电脑 30 天。宿主保存验证证明，SDK 消费证明并签发随机设备凭据。之后张三再次登录，宿主先确定账号，再用该凭据在线验证设备信任，将结果交给 `risk.Evaluate`。设备名称、DeviceID、User-Agent 或本地勾选值本身不构成信任。

## 登记与验证

```go
devices, err := trusteddevice.New(trusteddevice.Config{
    Issuer: issuer, AppID: "portal", Store: deviceStore,
})
if err != nil { return err }
issued, err := devices.Enroll(ctx, trusteddevice.EnrollRequest{
    Access: verifiedAccess, ProofID: persistedProofID,
    DeviceID: deviceID, Label: "办公室电脑",
})
```

Access 必须是已完成真实凭证校验的 `loginstate.Access`，SDK 再在线核对 Token/Session/Family/账户和客户端状态。不能从 HTTP JSON 创建 Access。

Proof 复用 `safewindow.VerificationProof` 的真实验证格式，由宿主完成 TOTP/Passkey 等校验并消费挑战后持久化。Scene 必须是 `trusteddevice.EnrollmentScene`（`trusted-device.enroll`），绑定同一会话、当前 PolicyVersion、实际验证时间、方法和 assurance。不能复用旧登录证据，也不能拿支付 Safe 的证明登记设备。

Policy 要求 MinimumAssurance 至少 2、非空 RequiredMethods、ProofMaxAge 不超过 10 分钟、TTL 不超过 365 天；建议 ProofMaxAge 为 2 分钟、TTL 为 30 天。凭据截止从本次最早验证证据起算，不能通过延迟请求延长。SDK 复用 Safe 的证明校验规则，但不保存或打开 Safe 窗口。

Proof 消费、设备凭据摘要、审计/Outbox 和回执必须在 `Store.Commit` 的同一事务内完成。并发登记同一 Proof 只有一个成功，未知提交结果不会返回秘密。

```go
owner, err := trusteddevice.OwnerOf(verifiedAccess.Binding)
if err != nil { return err }
signal, err := devices.Verify(ctx, owner, presentedDeviceCredential)
if err != nil { /* 不得设置 Trusted=true；存储故障按既定风控策略拒绝/要求验证 */ }
// signal 可作为 risk.Signals.Device 的已验证输入。
```

登录前验证时，Owner 必须由宿主根据已安全定位的账户确定，保留规范 SubjectID。完整边界包括 Issuer、Tenant、App、Client、Subject：`user/1001` 的设备信任不能用于 `admin/1001`。

## 生命周期及管理

设备信任可独立于原登录会话持续；普通退出并不自动移除设备信任，Remember Me 也不自动创建它。每次 Verify 重新读取权威账户/客户端状态、AuthVersion、ClientPolicyVersion、设备状态和当前完整 Policy 指纹。账户停用、认证版本推进、客户端策略变化、设备撤销、信任策略变化或到期均不能继续提供 Trusted 信号。

宿主在密码重置、失窃处置或“退出全部并移除可信设备”时，推进账户 AuthVersion 或明确撤销设备。对于停用后重新启用仍不应恢复旧信任的情况，必须推进相应版本。

`List(ctx, verifiedAccess, cursor, limit)` 使用有效严格登录，返回秘密和摘要均不包含的 Info；limit 为 1–100，游标及稳定分页由宿主实现。`Revoke(ctx, verifiedAccess, credentialID)` 只能管理同一 Owner 的设备，重复撤销不新增事件。策略关闭后仍允许通过有效登录查看和移除设备。

持有设备秘密属于可撤销的持有者证明，不能证明硬件不可复制。Web 宿主宜通过 Secure、HttpOnly、适当 SameSite 的独立 Cookie 保存，配套 CSRF；原生客户端使用系统安全存储。设备凭据不进入通用认证器，不写 URL、日志或列表响应。需要不可导出的设备密钥时应使用 WebAuthn 等独立证明方案。

Store 必须按 Owner 隔离，并在一个权威读取点返回 Policy、Security、必要的 Login/Proof/Device；Login.Security 要与 Security 一致。Commit 重查所有 Before 数据及提交时间，调用 `Plan.Validate`，额外断言新 ID 不存在。列表也必须同时加载当前登录与安全状态，不能依赖旧快照。

审计动作：`device.enrolled`、`device.revoked`，均提供稳定 EventID。期限按读取时判断，SDK 不启动清理/过期事件任务。测试见 [service_test.go](../../trusteddevice/service_test.go)。
