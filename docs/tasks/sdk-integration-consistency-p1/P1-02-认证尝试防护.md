# P1-02 AttemptGuard

状态：已完成（2026-11-01）

目标：定义宿主分布式计数器/WAF 与 SDK 风险决策之间的原子接口，不提供 Redis、令牌桶或生产计数实现。

- [x] Attempt/Phase/Result 类型与校验。
- [x] `risk.AttemptGuard`/Func 宿主接口。
- [x] Result 到 `risk.Decision` 的隔离转换。
- [x] 不可用和非法返回失败关闭。
- [x] 未提供 Redis、计数器或限流实现。
- [x] 测试及全量验证。
