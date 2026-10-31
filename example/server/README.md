# 统一示例宿主

原 `oidchost` 已合并到本目录，与 Identity、Tenant、App、MFA、Refresh、Delegation 等共用 server 和内存数据库。

入口：`cmd/server/main.go`。

完整运行方式见 [example 工程说明](../README.md)，HTTP 验收范围与未迁移项见 [覆盖清单](../E2E_COVERAGE.md)。

```bash
bun run example/client/run.ts
go test -v -count=1 ./example/server/...
go test -race ./example/server/...
```
