# 已提交事件订阅

`events.Dispatcher` 统一订阅 `audit.Event`，用于通知、缓存更新、审计下游和业务联动。事件从宿主已提交 Outbox 按 EventID 读取；SDK 不直接发送 Webhook/邮件，不启动后台线程，不把尚未提交的领域计划推送给监听器。

```go
dispatcher, err := events.New(events.Config{
    Source: committedOutbox, Store: deliveryReceipts,
    Lease: 30 * time.Second, RetryDelay: 10 * time.Second,
    Subscriptions: []events.Subscription{
        {
            ID: "partner-embed-notifications-v1",
            Filter: events.Filter{
                Categories: []audit.Category{audit.CategoryApplication},
                Actions: []string{"embed.exchanged", "embed.revoked"},
                TenantIDs: []string{"tenant-7"},
            },
            Handler: events.HandlerFunc(func(ctx context.Context, d events.Delivery) error {
                // 接收端必须使用 d.IdempotencyKey 持久去重。
                return notifications.Deliver(ctx, d.IdempotencyKey, d.Event)
            }),
        },
    },
})
if err != nil { return err }
results, err := dispatcher.Dispatch(ctx, committedEventID)
```

每个订阅有稳定唯一 ID。Filter 支持 Category、Action、Outcome、TenantID、AppID；同一维度 OR、不同维度 AND，空维度表示不限，精确匹配，不支持通配符。订阅配置构造时复制；处理器收到独立事件副本，不能修改其他订阅者的输入。

可订阅已有登录/退出、封禁、Safe 事件，以及新增的 `ticket.issued/consumed/revoked`、`embed.issued/exchanged/revoked`、`device.enrolled/revoked`。具体动作使用各领域实际生成的 Action；较旧领域没有 EventID 时，宿主在原事务写 Outbox 的过程中分配全局唯一且重试稳定的 ID，不能每次投递重新生成。可用 `(operation_id, event_index)` 形成 ID。类型化 loginflow.OutboxEvent 需由宿主在提交时固定投影为审计信封，不能在不同投递中改变内容。

## 投递流程

1. `Source.LoadCommitted` 读取不可变、已提交的事件；未知 ID 或后端故障直接失败。
2. 对匹配的每个订阅，查询 `(subscriber_id, event_id)` 的持久回执，比较完整事件摘要。同 ID 不同内容拒绝。
3. CAS 领取带随机 LeaseID 的租约，递增版本和 Attempt。领取确认提交后才执行 Handler。
4. Handler 成功后 CAS 标记 Delivered；失败或 panic 后保存 Retry 与 NextAttemptAt。panic 内容不持久化。
5. 宿主 worker 重新调度到期重试或过期租约。已成功的订阅直接跳过，不因另一个订阅失败重新执行。

Claim、完成及重试均通过 `Store.Commit` 原子比较 Before，调用 `Plan.Validate(current, actualCommitTime)` 并返回精确回执。旧进程的 LeaseID、版本或期限不匹配时不能确认新进程的租约。首次领取须断言记录不存在；保留 Delivered 记录至少覆盖源事件所有可能重放时间。

`Dispatch` 返回每个匹配订阅的 Result 以及合并错误。忙碌/未到重试时间返回 ErrBusy；结果为 Retry 表示已保存重试计划，但调度仍由宿主负责。源事件不匹配任何订阅时结果为空、无错误。宿主只有在所需订阅全部 Delivered 后才将源事件标为消费完成。

## 投递保证

保证是 **至少一次尝试**，外部业务效果必须额外幂等。例如 Handler 已发送通知，但进程在保存 Delivered 之前崩溃，租约到期后会再执行。`Delivery.IdempotencyKey` 在重试、接管及进程重启后稳定，接收端需要用该键在业务事务中去重；单靠 SDK 回执不能实现跨系统 exactly-once。

Handler 应尊重 context 截止时间。租约配置需覆盖通常处理时间；超时/阻塞的回调可能与接管者重叠，不能通过延长本地线程寿命继续获得确认权。SDK 不会强制终止任意业务函数，也不隐式续租。

修改过滤器不重放同一订阅 ID 已成功的事件；需要明确回补时使用新订阅 ID 和受控的 Outbox 扫描。宿主负责调度、退避策略上限、死信处置、指标和事件保留。SDK 不保证多个事件间的顺序，需要按账号或资源排序时由 worker 分区串行。

安全关键状态（消费启动码、撤销会话/设备、修改授权）必须在原事务同步提交，不能依赖异步监听器完成。Handler 中发送网络通知是宿主运行时的业务行为；本模块本身不持有任何网络凭据。

验证：`go test ./events` 覆盖重复投递、过滤、独立订阅、回调修改隔离、失败/panic 重试、并发领取、过期租约接管和陈旧确认拒绝。
