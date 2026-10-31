# IAM 设计二次复审修复任务

本目录对应 `docs/review/IAM-SDK-设计方案二次复审审计.md`。任务严格按 P0 → P1 → P2 执行；勾选表示代码、测试、文档和边界审查全部完成。

## P0

- [x] [P0-01 OAuth 客户端认证证明](P0-01-OAuth客户端认证证明.md)
- [x] [P0-02 Cookie 与 CSRF](P0-02-Cookie与CSRF.md)

## P1

- [x] [P1-01 Token Claims 与 Refresh Grant](P1-01-Token与Refresh.md)
- [x] [P1-02 认证适配器](P1-02-认证适配器.md)
- [x] [P1-03 统一授权组合](P1-03-统一授权组合.md)
- [x] [P1-04 AppGrant 发证](P1-04-AppGrant发证.md)

## P2

- [x] [P2-01 生命周期与模型收敛](P2-01-生命周期与模型.md)
- [x] [P2-02 文档与最终验收](P2-02-文档与验收.md)

统一验收：`gofmt`、`go test ./...`、`go test -race ./...`、`go vet ./...`、`git diff --check`。
