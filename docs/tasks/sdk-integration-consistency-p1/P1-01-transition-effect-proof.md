# P1-01 Transition/Effect/Proof 元数据

状态：已完成（2026-11-01）

目标：统一 Operation、Aggregate、状态版本、Effect ID、幂等键和执行 Proof 的绑定规则；不抽象数据库事务，不实现 Outbox。

- [x] `transition.Transition[S,E]`、`Effect[T]`、`Proof[T]` 泛型信封。
- [x] `transition.New` 将现有领域 State/Effect/Audit 返回值渐进包装为统一提交单元，不破坏原状态机 API。
- [x] ExpectedVersion → StateVersion 连续性和审计版本绑定校验。
- [x] 基于 Operation/Kind/Ordinal 的无歧义稳定 Effect ID 与幂等键。
- [x] Proof 与 Effect、Aggregate、前后版本和完成时间严格绑定。
- [x] 不实现事务或 Outbox IO。
- [x] 测试及全量验证。
