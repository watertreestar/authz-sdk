# P0-03 Snapshot SchemaVersion

状态：已完成（2026-11-01）

## 目标

提供与存储无关的 Snapshot Envelope、格式版本校验和纯迁移契约，区分 Snapshot 格式版本与领域状态的业务 Version。

## SDK 交付

- 带 `SchemaVersion` 的泛型 Snapshot Envelope。
- 当前/未知/缺失版本的稳定校验规则和错误类型。
- 纯函数迁移接口，不直接读写存储。
- 宿主解码后、进入领域状态机前的验证流程文档和测试。

## SDK 不交付

- 数据库表、序列化格式选择、Migration 作业或 Snapshot Store。

## 验收

- [x] `snapshot.Envelope[T]`、`SchemaVersion` 与状态 Validator 完成。
- [x] 缺失、旧版和未来版本在直接 Validate 时失败关闭。
- [x] `Migrator[T]`/`MigratorFunc[T]` 纯转换契约完成；未来版本不会进入迁移器。
- [x] 迁移结果必须精确等于目标版本并再次验证状态。
- [x] 单元测试和全量验证通过。
