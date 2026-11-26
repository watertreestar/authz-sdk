# 统一 IAM 宿主工程

## 免登录公开与分享示例

[sharing](sharing/README.md) 提供可编译的 HTTP 适配器和 B 页面浏览器模块，支持匿名只读仪表盘、长期分享链接及短凭据兑换；外部系统只放 iframe，无需后端或 SSO。示例不启动服务、不提供生产存储。权限来源与批准流程见 [权限授予案例](../docs/security/embed-permission-grants.md)。

## 受限嵌入接入示例

[embedded](embedded/README.md) 提供外部父页面和本系统 iframe 的 ES module，覆盖 S256 握手、一次性启动码兑换及内存 grant 请求。配套 [协议文档](../docs/security/embedded-protocol.md) 说明宿主端点与存储契约；示例不启动服务、不内置应用凭据。

## 菜单选择与权限配置网页 Demo

```bash
go run ./example/menu-demo
```

打开 **http://127.0.0.1:8090**，体验「拾光 · 团队文档空间」：切换成员视角、管理项目成员、分享文档、调整继承权限，并通过跨项目移动体验源文档与目标文件夹的联合授权。面向普通用户的 SaaS 风格界面；正式授权位于应用服务层，而非仅在路由中间件。无需前端依赖，独立于下方统一 IAM 宿主运行。详情与安全限制见 [menu-demo/README.md](menu-demo/README.md)。

## 工程结构

```text
example/
  server/                  # 单一宿主、共享内存数据库、全部 HTTP 路由
    cmd/server/main.go     # 唯一 main 入口
    host.go                # TLS、OIDC 与宿主装配
    endpoints.go           # OIDC 端点
    domains.go             # 领域快照、事件日志、管理路由与事务锁
    domain_*.go            # Identity/Tenant/App/MFA/Refresh/关系/委托等路由
    e2e_test.go            # Go HTTPS 黑盒回归
  client/
    run.ts                 # 构建并启动真实 Go 子进程，生成临时开发证书，运行 Bun
    journeys.test.ts       # 独立客户端，仅通过 HTTPS 操作
  E2E_COVERAGE.md           # HTTP 已验收和剩余迁移项
```

原 `oidchost` 已合并进 `server`，不再运行两个独立宿主。原顶层跨包测试场景族已迁移为网络旅程，`integration/` 已删除。沿用仓库根 go.mod；Bun 客户端无第三方依赖。

## 一键黑盒验收

```bash
bun run example/client/run.ts
```

脚本执行 `go build`，启动真实可执行文件、选择临时端口、等待 health、运行 HTTPS 客户端、最后停止服务并删除证书和二进制。客户端明确配置生成的 CA，**未关闭 TLS 验证**。非零测试退出码会传回调用方。

## 手动运行

```bash
go run ./example/server/cmd/server -addr 127.0.0.1:8443 -issuer https://localhost:8443 -dev-cert-dir /tmp/iam-example-tls
# 或提供自己的证书
# go run ./example/server/cmd/server -cert server.crt -key server.key
```

另一个终端：

```bash
EXAMPLE_URL=https://localhost:8443 EXAMPLE_CA=/tmp/iam-example-tls/server.crt bun test example/client/journeys.test.ts
```

客户端旅程使用一个全新数据库，反复手工测试前应重启服务。

## 内存数据库与管理边界

`Database` 集中管理 OAuth、Token、Session、Identity/Credential、Tenant、AppGrant、Delegation、MFA、Recovery、Federation、Rotation、Compliance、Relationship、Refresh、Artifacts 和事件日志。

每个管理命令在一个 mutex 内执行，成功时提交快照和事件。OAuth 换 Token 暂存授权码消费和 Token 跟踪状态，在提交后才返回 Token；Refresh 显式版本校验；退出原子更新 Session/Token。故障注入 `/admin/faults/commit` 验证错误回滚。

- 管理 API：Basic `admin:admin-password`。
- OIDC 客户端：`example-client:example-client-secret`。
- 演示登录：`alice:alice-password`。
- `/admin/*` 是**受保护的管理/决策 API**，不是普通用户业务授权。不可把管理端可提交 Principal/Proof 的能力开放给不可信用户。

## 路由概览

- OIDC：Discovery、JWKS、login、authorize、token、userinfo、revoke、introspect、logout。
- Identity：`/admin/accounts`、`/admin/passwords`、`/password/login`、`/admin/api-keys`、`/api/jobs`。
- Tenant/App：`/admin/tenants`、projects、roles、assignments、entitlements、authorize、apps、installations、app-grants。
- MFA/Recovery：`/admin/mfa/*`、`/admin/recovery/*`。
- Delegation：`/admin/delegations/*`、`/admin/delegation/check`、`/admin/run-as/*`。
- Relationship/Resource：`/admin/relationship/*`、`/admin/resources/match`。
- Refresh：`/admin/refresh-families`、`/admin/refresh-families/rotate`。
- Federation：`/admin/federation/*`；callback 校验真实 ID Token，不接收 SignatureVerified 标志。
- Rotation/Compliance/Risk/Audit：`/admin/rotations/*`、`/admin/compliance/*`、`/admin/risk/evaluate`、`/admin/audit`。
- CSRF：`/api/change`（仅演示 session 绑定 token；生产需替换）。
- HMAC：`/signed/*`，验证真实方法、路径、raw query、body 与 nonce。
- 机器身份：`/admin/machine/clients`、`/machine/token`、`/machine/jobs`、`/machine/jwks`，支持摘要 Client Secret 和 RS256/EdDSA private_key_jwt。
- 签名密钥：`/admin/machine/keys/rotate`、`/admin/machine/keys/{id}/revoke`，实际替换密钥并影响 JWT 验证与 JWKS 发布。

## 安全与验收范围

示例固定密码、简化 Consent、低成本开发密码参数、单进程内存密钥、管理级 proof API 均不适合生产。网络可达并不代表生产协议适配完备。合规留存/导出适配当前为最小内存演示，不能当作真实隐私删除引擎。

网络验收覆盖原测试的全部场景族；逐项映射和准确限制见 `E2E_COVERAGE.md`。这不是对 OIDC/WebAuthn 等协议的合规认证，也不代表所有 SDK 分支均由 HTTP 测试覆盖。

新增路由：`/access/app-grant/token`、`/access/provider/orders`、`/access/exchange`、`/access/orders/{project}`、`/payments/approve`、`/gin/orders/:id`、`/reports/{project}`、`/mtls/jobs`、`/admin/passkeys/*`、`/admin/key-profiles/*`。管理员预置 Passkey 仅用于虚拟认证器断言，不替代生产注册 attestation 验证。mTLS 的真实握手由 Go 网络客户端验证，一键 Bun runner 自动执行。
