# 外部 OIDC Client 兼容适配

`federation/oidcclient` 是 SDK 的可选网络适配层，使用 `github.com/coreos/go-oidc/v3/oidc` 和 `golang.org/x/oauth2`。它与 `oidc`（本地 OP 协议核心）、`jose`（本地严格 Token profile）分离，不放宽本地 Access/ID Token 的解析规则。

## 能力与边界

- HTTPS Discovery、issuer 精确匹配、远程 JWKS 缓存及按需更新，由成熟协议库处理。
- Authorization Code + S256 PKCE、随机 state/nonce、授权码交换、签名/issuer/audience/时间/nonce 校验。
- 支持额外 Claims、字符串/多 Audience、标准第三方 JWKS；多 Audience 必须有匹配 Client ID 的 `azp`，存在 `azp` 时也必须匹配。
- 默认只允许 RS256；可通过可信配置显式允许 RS/ES/PS/EdDSA 算法。不支持 none/HMAC、JWE、Implicit/Hybrid。
- 校验存在的 `at_hash`，不把上游 Access Token/Refresh Token 返回给业务或自动当作本地 API Token。
- `Identity.Claims` 仅投影字符串和字符串数组；保留自定义属性，但不将 groups/roles 自动授予本地权限。`email_verified` 单独以布尔值暴露。
- `auth_time` 存在时使用其验证值；不存在时本地证据使用本次验证时间，不代表 IdP 强制重新认证。不提供 max_age/prompt/ACR 策略保证。
- HTTP 超时默认 15 秒，禁止 HTTP 重定向；TLS 校验默认开启。允许注入带企业 CA、代理和出口限制的 `HTTPClient`。
- 不实现数据库、Cookie、回调 Endpoint、跨系统事务、UserInfo 拉取、上游 Refresh 或单点退出。未完成各厂商互操作性认证，不保证所有私有协议扩展可用。

## 接入

```go
client, err := oidcclient.New(ctx, oidcclient.Config{
    Issuer: "https://id.example.com/realms/workforce",
    ClientID: "console",
    ClientSecret: clientSecret, // 从宿主秘密配置读取；public client 可留空
    RedirectURI: "https://app.example.com/federation/oidc/callback",
    Scopes: []string{"profile", "email"},
})
if err != nil { return err }
redirectURL, attempt := client.Begin()
// 将 attempt 保存在服务端，设置短期限，绑定发起浏览器，再跳转 redirectURL。
// 回调时先原子消费 attempt（包含 state/nonce/PKCE verifier），再调用：
identity, err := client.Exchange(ctx, attempt, callbackState, callbackCode)
```

`Attempt` 是秘密服务端状态。SDK 不保存它，也不能防止宿主重复调用；浏览器绑定、短时有效、原子单次消费都是宿主的必需责任。校验失败必须重新发起登录。不要从请求反序列化 `Attempt`、可信 Provider 配置或 `Identity`。

验证成功后，宿主通过 `challenge.Consumer` 生成已消费挑战证明，将 `Identity` 转成 `federation.ValidatedAssertion`，调用联邦状态机处理本地身份，再建立本地 Session。供应/绑定、本地 Session、审计应在同一个本地事务中提交；外部 Token 交换不属于这个事务，失败后重新发起登录即可。

### 出口安全

Issuer 必须来自部署配置，不能由浏览器任意指定。HTTPS 本身不是 SSRF 防护：受信任的 Discovery 仍可指向其他主机、私网或云元数据地址。生产宿主必须在 HTTP Transport/出口网关实施允许列表及 DNS/IP 约束，限制 Discovery/JWKS/Token 响应大小。不要通过关闭 TLS 校验接入企业 IdP，应配置企业 CA。

## 示例与测试

完整浏览器链路见 `example/server/federation_login.go`，模拟第三方 HTTPS IdP 的可执行测试见 `example/server/federation_login_test.go`：

```sh
go test ./example/server -run TestExternalOIDCSession -v
```

覆盖第三方 JWKS、自定义 Claims、多 Audience/azp、PKCE、错误 issuer/audience/azp/nonce/签名、过期 Token、state 预检、单次回调、事务失败、身份复用、Session Cookie、本地退出及身份禁用。
