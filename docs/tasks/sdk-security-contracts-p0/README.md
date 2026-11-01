# SDK 安全契约 P0 推进记录

本任务组落实 `docs/security/sdk-host-boundary.md` 中的 P0 项目。实现只包含纯计算、领域类型、校验器和由宿主实现的接口；不引入具体存储、HTTP Server、数据库、Redis、KMS 或 UI。

## 推进顺序

| 顺序 | 专项 | 状态 | 验收入口 |
|---|---|---|---|
| 1 | Typed `EnforcementPlan` | 已完成 | [P0-01](P0-01-enforcement-plan.md) |
| 2 | 统一原子 Replay 接口 | 已完成 | [P0-02](P0-02-replay-protector.md) |
| 3 | Snapshot `SchemaVersion` | 已完成 | [P0-03](P0-03-snapshot-schema-version.md) |
| 4 | Audit Event Schema Version | 已完成 | [P0-04](P0-04-audit-event-schema-version.md) |

## 统一完成标准

- 未知类型或未知版本失败关闭。
- 不提供生产存储实现，不启动或持有 HTTP 服务。
- 保留合理的兼容路径，并明确标记旧接口。
- 单元测试覆盖成功、冲突、未知输入和宿主依赖失败。
- `go test -count=1 ./...` 与 `go vet ./...` 通过。

## 完成记录

- 完成日期：2026-11-01。
- 全量测试：`go test -count=1 ./...` 通过。
- 静态检查：`go vet ./...` 通过。
- 边界复核：未增加存储实现、HTTP Server、数据库/Redis/KMS 依赖或 UI。
