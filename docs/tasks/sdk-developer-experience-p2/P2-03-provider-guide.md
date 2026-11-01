# P2-03 Provider 实现指南与检查清单

状态：已完成

## 实现

新增 [`Provider 实现指南`](../../security/provider-implementation-guide.md)，统一说明：

- 原子性、CAS、Outbox、TTL 与多节点共享责任；
- Snapshot、Transition、Effect、Proof 和 Audit 的版本检查；
- EnforcementPlan、AttemptGuard、RequestMetadata 的失败关闭要求；
- Token、Key、Pepper、Secret Provider 的隔离和轮换；
- 错误分类、日志脱敏及并发/故障/时钟/轮换验收矩阵。

指南仅提供接口骨架和检查项，不选择或实现数据库、Redis、KMS、队列及 HTTP Server。
