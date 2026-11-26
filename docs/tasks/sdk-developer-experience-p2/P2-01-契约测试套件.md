# P2-01 可选 Contract Test Kit

状态：已完成

## 目标

让宿主用同一组黑盒测试检查自己的 Provider 是否符合 SDK 可观察契约，同时避免 SDK 附带可误用的内存存储。

## 实现

- 新增 `contracttest.ReplayProtectorSuite`。
- 由宿主通过 `New(testing.TB) replay.Protector` 创建隔离实例，并可用 `testing.TB.Cleanup` 释放资源。
- 覆盖首次占用、存活键重复拒绝、Namespace 隔离、Key 隔离和同一键并发仅一次成功。
- Suite 自身的内存假实现只存在于 `replay_test.go`。

## 有意不声称验证的内容

单进程黑盒测试不能证明跨节点共享、数据库隔离级别、崩溃恢复、TTL 后台清理或生产可用性。这些内容必须由宿主在真实拓扑中执行故障注入和集成验收，详见 Provider 指南。

## 宿主用法

```go
func TestProductionReplayProtector(t *testing.T) {
    contracttest.ReplayProtectorSuite{
        New: func(tb testing.TB) replay.Protector {
            provider := newHostReplayProvider(tb)
            tb.Cleanup(provider.Close)
            return provider
        },
        KeyPrefix: "ci-run-unique-prefix",
    }.Run(t)
}
```
