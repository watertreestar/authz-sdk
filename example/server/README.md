# 统一示例宿主

原 `oidchost` 已合并到本目录，与 Identity、Tenant、App、MFA、Refresh、Delegation 等共用 server 和内存数据库。

入口：`cmd/server/main.go`。

## 外部 OIDC 登录 → 本地 Session

部署启动前配置环境变量（Client Secret 不要写入仓库）：

```text
EXTERNAL_OIDC_ISSUER=https://id.example.com/realms/workforce
EXTERNAL_OIDC_CLIENT_ID=example-rp
EXTERNAL_OIDC_CLIENT_SECRET=<secret>
```

如需企业或开发 CA，可额外设置 `EXTERNAL_OIDC_CA_FILE=<CA PEM 路径>`，示例会把该 CA 加入系统信任池，保持 TLS 证书验证开启。

`bun run example/client/run.ts` 会自动启动独立 HTTPS 测试 IdP，将兼容性验证纳入完整黑盒链路，无需外部 IdP 配置。覆盖额外 Claims、多 Audience/azp、第三方 JWKS、安全拒绝和本地 Session，详见 [验收矩阵](../E2E_COVERAGE.md)。

在外部 IdP 注册精确回调地址 `<本示例 issuer>/federation/oidc/callback`。示例使用 HTTPS，外部 IdP 必须支持授权码 + S256 PKCE。浏览器访问：

1. `GET /federation/oidc/login`：保存浏览器绑定的短时 state/nonce/PKCE 状态，跳转外部 IdP。
2. `GET /federation/oidc/callback`：单次消费登录尝试，验证外部身份；在一个内存事务中提交身份供应/绑定、本地 Session 和审计，再写入 `__Host-federation_session` Cookie。
3. `GET /federation/session`：使用 SDK `SessionAuthenticator` 验证本地 Session，检查联邦身份仍启用，返回本地 Principal，不再请求 IdP。
4. `POST /federation/logout`：要求精确匹配示例 issuer 的 `Origin`，撤销本地 Session 并清除 Cookie。不会退出外部 IdP，也不实现全局 SSO 退出。

回调错误或本地事务提交失败不会发布 Session Cookie，需要重新发起登录。首次登录按 JIT 创建本地身份对应的随机账号 ID；重复登录复用账号、建立新 Session。外部 groups/roles 不会自动授予本地权限。此演示账号仅存在于 Federation 身份快照中；生产宿主还需在同一事务中执行真实账号创建效果和资格检查。

这条路径与原来的 `POST /admin/federation/callback` 分开：后者保留为管理侧供应演示，不承担浏览器登录，也不自动设置 Cookie。新路径的 Session 不接入原密码演示的 `/authorize`，避免混用不同身份/会话模型。

该例只支持配置一个外部 Provider，内存保存尝试和会话，仅用于演示。多节点需共享单次消费仓储和原子事务，并补充限流、容量控制、出口允许列表、企业 CA 及生产账号生命周期策略。SDK 适配包的兼容性与安全边界见 [oidcclient](../../federation/oidcclient/README.md)。

完整运行方式见 [example 工程说明](../README.md)，HTTP 验收范围与未迁移项见 [覆盖清单](../E2E_COVERAGE.md)。

```bash
bun run example/client/run.ts
go test -v -count=1 ./example/server/...
go test -race ./example/server/...
```
