# P2-02 无基础设施依赖的端到端示例

状态：已完成

## 实现

新增 `example/hostintegration` 测试型示例：

1. `authorization_plan_test.go`：演示 `EffectModify` 生成的 typed `EnforcementPlan` 必须经过宿主 Repository Applier；缺少 Applier 时请求失败关闭。
2. `oauth_http_test.go`：演示宿主拥有路由和业务流程，SDK 只负责严格解码及安全 Token JSON 响应。
3. `transition_commit_test.go`：演示 `Transition`、CAS 冲突、幂等 Effect 标识和执行 `Proof` 的绑定顺序。

假 Authorizer、Applier、CAS 和状态只存在于 `_test.go`。它们用于解释调用关系，不承诺事务、跨节点一致性、Outbox 投递或生产安全性。

运行：

```bash
go test ./example/hostintegration -v
```
