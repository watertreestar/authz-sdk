# P0-04 Audit Event Schema Version

状态：已完成（2026-11-01）

## 目标

为统一审计事件增加明确的 Schema Version 和严格 Validator，使宿主能够安全持久化、演进和拒绝未知事件格式。

## SDK 交付

- 当前审计事件 Schema Version 常量和事件字段。
- 区分缺失、未知版本与字段无效的校验错误。
- SDK 产生的所有审计事件显式携带当前版本。
- Clone/Enrich 保持版本，序列化契约测试覆盖版本字段。

## SDK 不交付

- Audit Sink、数据库、Kafka、检索、告警或报表。

## 验收

- [x] `audit.SchemaVersion`、必填 JSON 字段和 `Event.Validate` 完成。
- [x] SDK 全部审计事件生产点显式写入当前版本。
- [x] 缺失和未知版本通过稳定错误 `ErrUnsupportedSchema` 失败关闭。
- [x] Clone/Enrich 保留版本，Validator 同时校验 Category、Action、Outcome 和时间。
- [x] 单元测试和全量验证通过。
