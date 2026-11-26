# 通用业务票据

`ticket.Service` 提供 `Issue / Check / Consume / Revoke`，适合一次性下载、邀请接受、确认操作和其他受控业务兑换。票据拥有独立用途及资源绑定；不能通过更改 purpose 把下载票据当成登录或嵌入授权。

```go
service, err := ticket.NewService(store, 10*time.Minute, time.Now)
if err != nil { return err }
binding := ticket.Binding{
    Scope: ticket.Scope{
        Issuer: "https://identity.example", TenantID: "tenant-7",
        AppID: "reports", ClientID: "web",
    },
    SubjectID: canonicalAccountID, Purpose: "report.download", ResourceID: "report-42",
}
issued, err := service.Issue(ctx, binding, time.Minute)
// 只在 err == nil 时向批准的接收者返回 issued.Value。
```

签发之前由业务服务完成权限检查；binding 来自可信业务策略，不能照抄浏览器请求。启用多账号体系时，SubjectID 保留 `accountsystem.SubjectID` 的完整编码。Issuer、Tenant、App、Client、Subject、Purpose、Resource 每一项都精确匹配。

`Check(ctx, raw, expected)` 仅检查当前状态，不消费。**一次性业务动作必须使用 Consume**，并在 `Store.Commit` 中原子执行业务变更或写入业务 Outbox。先 Check、再执行业务、最后 Consume 存在重复执行窗口。

`Revoke(ctx, id, owner)` 要求宿主已经授权调用者，owner 必须来自受信任上下文；不能凭公开 ID 撤销别人的票据。重复撤销不再更新状态或产生事件。

持久化结构与事务要求：

1. `Record` 保存摘要、完整 Binding、SchemaVersion、Version、状态和期限，不含原始秘密。Service 签发的一次性业务票据必须有固定期限。
2. `Store.Load` 权威读取；已知不存在返回 nil，后端故障返回 error。
3. `Store.Commit` 锁定记录或断言不存在，调用 `Plan.Validate(current, actualCommitTime)`；然后在同一事务保存 Next、业务副作用、审计/Outbox 和回执。
4. 回执的 OperationID、Digest、CommittedAt 必须匹配 `Plan.Digest()` 及提交时间窗口，事务提交后才返回。提交结果未知必须返回错误。
5. 保留消费/撤销标记，不重置版本，不复用 ID。过期按 `now >= ExpiresAt` 判定，无滑动续期。

随机秘密为 256 位，原始票据只在签发成功时返回一次；不能从数据库重取。`Draft.Publish` 是供其他 SDK 领域服务组合事务的单次发布原语，失败后不能再次发布；不能使用空 persist 回调绕过存储。对应用优先使用 Service，对嵌入优先使用 `embedded.Service`。

三种 Kind 明确分离：`SingleUse` 为一次性、`Access` 为可重复使用但必须有限期、`PersistentAccess` 为明确允许无固定期限的可撤销持有者凭据。只有 PersistentAccess 的 ExpiresAt 可留零；普通票据和短授权不能通过漏填期限变成永久凭据。`Use` 仍只接受 SingleUse，`Service.Issue` 仍只签发有限期 SingleUse。

长期分享通过 `sharing.Service` 使用 PersistentAccess；它的实际范围与期限由当前发布策略控制。不能仅验证底层摘要便跳过发布暂停、范围、过期、撤销与换密钥检查。详见 [匿名与长期分享](public-sharing.md)。原有 embedded、trusteddevice 仍检查各自票据 Kind 和 Binding，长期分享密钥不能冒充它们。

审计动作：`ticket.issued`、`ticket.consumed`、`ticket.revoked`，Category 为 credential，EventID 为操作 ID。不会记录原始票据；到期按读时判定，不自动产生后台过期事件。

完整并发与失败测试见 [service_test.go](../../ticket/service_test.go)。受限 iframe 用法见 [嵌入协议](embedded-protocol.md)。
