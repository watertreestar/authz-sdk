# 匿名访问、公开发布与长期分享凭据

本系统 B 使用 SDK，对方系统 A 只放一个 iframe 即可。B 的页面也能直接打开；访问者不需要 B 账号、A 的后端或 SSO。新增 `sharing` 提供发布范围、只读策略、长期分享密钥、短凭据兑换和在线撤销，`security.Anonymous` / `security.Shared` 支持 net/http、chi、Gin。

这借鉴了 Grafana 的匿名 Viewer 和 externally shared dashboards 两类体验。SDK 使用明确的发布资源与操作集合表达访客权限，不创建虚构用户，也不直接复制 Grafana 的组织角色模型。

## 1. 选择访问方式

| 方式 | 访问条件 | 适用场景 |
| --- | --- | --- |
| `security.Public()` | 无条件公开，不检查凭据或发布状态 | 帮助页、公开页面外壳；原来就支持 |
| `security.Anonymous(profile, permission)` | 当前发布有效，实际资源和操作在发布范围内；无需凭据 | 无需登录的仪表盘、公开大屏 |
| `security.Shared(profile, permission)` | 持有长期分享密钥或其短凭据；逐次检查当前发布 | 知道分享链接即可查看、无对方后端参与的 iframe |
| `security.Embedded(profile, permission)` | 已批准的外部应用认证、一次性启动码与短授权 | 需要识别外部应用的受限嵌入；[原协议](embedded-protocol.md) |
| `security.Require(system)` | 正常用户或服务认证、业务鉴权 | 按人区分数据和操作 |

“持有长期凭据匿名访问”在产品上是免登录分享，在协议上仍需证明持有密钥。完全匿名模式连这个密钥也不需要。`Optional` 仅在没有凭据时匿名，过期登录凭据会被拒绝，不能代替公开仪表盘路由。

## 2. 创建一个发布

`sharing.Service` 固定 B 的 Issuer、AppID、HTTPS Origin。宿主提供生产存储和发布者授权器：

```go
service, err := sharing.New(sharing.Config{
    Issuer: "https://identity.example",
    AppID: "reports",
    Origin: "https://reports.example",
    Store: publicationStore,
    Authorizer: publisherAuthorizer,
})
if err != nil { return err }

// verifiedPublisher 必须来自管理路由真实认证后的 SecurityContext。
// publishedView 必须来自 B 已核实归属、固定查询范围的业务记录。
published, err := service.Publish(ctx, verifiedPublisher, sharing.Specification{
    Mode: sharing.Link, // 改为 sharing.Anonymous 即完全免凭据
    Access: sharing.ReadOnly, // 省略也默认只读
    Capabilities: []sharing.Capability{{
        Permission: "view.read",
        Resource: publishedView,
        Operation: sharing.Read,
    }},
    ParentOrigins: []string{"https://portal.example"},
    GrantTTL: 5 * time.Minute,
    // ExpiresAt 留零：持续发布，直到暂停、撤销或业务策略改变。
})
if err != nil { return err }
// Link 模式仅此时返回 published.Link.Value；Anonymous 模式没有秘密。
```

`publishedView` 例如 `resource.Resource{TenantID:"tenant-7", AppID:"reports", Kind:"published-view", ID:"view-42"}`。每项能力都是精确的 `(permission, resource, operation)`，最多 64 项，不支持通配符、动态 Attributes 或空集合。资源的租户必须属于发布者所在租户；AppID 必须是本服务的 AppID。

一个发布可以包含多个批准资源；匿名路由可由可信配置固定选择某个发布，形成类似组织级访客配置，也可从 URL 选择某个已发布仪表盘。增加资源必须重新经发布者授权，不会隐式开放整个应用。

**发布权限的来源：** `Authorizer.AuthorizeSharing(ctx, verifiedPublisher, command)` 检查发布者当前是否可分享这些数据、租户/资源归属、操作、期限和嵌入来源，并持久化一次性的内部 `Approval`。它绑定本次 `Command.Digest()`、ActorID、版本和截止时间。浏览器不能提交“已批准”对象或任意 SecurityContext。

宿主可以按权限自动批准，也可以先完成自己的人工业务审批，再由 Authorizer 将已批准范围复核到本次 Command。SDK 不提供申请/审批页面，也不在一个签发请求中等待人工审批。每次 Publish、Revise、Pause、Resume、Revoke、Rotate 都会重新授权并消费独立 Approval。只读部署可以不配置 Authorizer，此时所有管理操作拒绝。

## 3. 只读与可写

默认 `ReadOnly` 只允许 `Operation: sharing.Read`。HTTP 路由默认也是 Read，只接受 GET/HEAD。权限名称里的 `read` 或 `delete` 没有自动语义，宿主必须真实标记操作；不能让读取处理器顺带执行修改。

开放写操作必须同时满足：

1. 发布明确配置 `Access: sharing.ReadWrite`。
2. 发布包含该资源对应的 `Operation: sharing.Write` 能力。
3. 路由明确调用 `.Write()`，并使用非 GET/HEAD/OPTIONS 方法。
4. HTTP 请求携带唯一且等于 B Origin 的真实 `Origin` 头。

例如 `security.Shared("views", "view.comment").Write().Resource(resolveView)`。匿名模式同样可以显式开放写操作，意味着任何可达访客都能执行这些批准操作。示例浏览器模块仅提供只读请求；写业务需宿主另行接入。

不要把原有的通用查询接口直接标为 Public。公开资源应指向**已保存的发布视图**：租户、数据集、查询、字段和可接受的过滤范围在 B 服务端固定。URL 的 `tenant_id`、`filter`、隐藏按钮、iframe 参数都不是数据范围限制。SDK 校验规范资源身份，具体 SQL/查询执行由业务处理器负责。

## 4. 声明路由

```go
runtime, err := security.New(security.Config{
    Shares: map[string]*sharing.Service{"views": service},
})
if err != nil { return err }
routes, err := httpauth.Bind(mux, runtime)
if err != nil { return err }

anonymous := security.Anonymous("views", "view.read").
    Publication(func(r *http.Request) (string, error) {
        return r.PathValue("publication"), nil
    }).Resource(resolveActualPublishedView)
if err := routes.GET("/api/public/{publication}/views/{id}", anonymous, readView); err != nil { return err }

shared := security.Shared("views", "view.read").Resource(resolveActualPublishedView)
if err := routes.GET("/api/shared/views/{id}", shared, readView); err != nil { return err }
```

chi 与 Gin 使用同一策略，Gin 路径写成 `:publication` / `:id`。资源解析器从权威业务记录确认实际目标；处理器读取 `httpauth.AuthorizedResourceFromContext`，访客授权读取 `sharing.FromContext`。不会产生用户 Principal、Session、Cookie 或认证 Evidence。

匿名策略忽略登录凭据，仍检查发布范围；分享策略只接受一个 `Authorization: Share <credential>`，失败不会降级到匿名、Embed 或用户 Bearer。所有策略清除继承的分享/嵌入上下文，匿名与分享同时清除用户上下文。已编译的访客响应设置 `Cache-Control: no-store`。

## 5. 长期凭据 → 短凭据

长期分享密钥可以直接通过 `Authorization: Share ...` 请求分享 API；也可仅用于向 B 换取短凭据。后者减少长期密钥在业务 API 请求中的传输次数，**不改变它仍由浏览器持有的事实**。

```mermaid
sequenceDiagram
    participant A as A 页面（只放 iframe）
    participant F as B 分享页面
    participant B as B 后端 / SDK
    A->>F: /share/publication-id#key=长期分享密钥
    F->>F: 读取片段到内存，清除地址栏片段
    opt 使用短凭据
        F->>B: 长期密钥 + 请求能力子集
        B->>B: 检查发布状态、范围、期限，原子保存短凭据
        B-->>F: 短凭据
    end
    F->>B: Share 凭据 + 业务请求
    B->>B: 每次检查当前发布及准确资源/操作
    B-->>F: 允许范围内的数据
```

[HTTP 接入示例](../../example/sharing/handlers.go) 注册 `POST /sharing/v1/exchanges`。请求来自 B 页面，实际 Origin 是 B，而非 A 的父页面：

```http
POST /sharing/v1/exchanges HTTP/1.1
Host: reports.example
Origin: https://reports.example
Content-Type: application/json
```

```json
{
  "share_key": "bt1.<id>.<secret>",
  "ttl_seconds": 300,
  "capabilities": [{
    "permission": "view.read",
    "operation": "read",
    "resource": {
      "tenant_id": "tenant-7",
      "app_id": "reports",
      "kind": "published-view",
      "id": "view-42"
    }
  }]
}
```

成功返回 `200` 与 `Cache-Control: no-store`：

```json
{
  "credential_type": "Share",
  "credential": "bt1.<id>.<secret>",
  "expires_at": "2026-11-26T08:05:00Z"
}
```

映射为 `service.Exchange(ctx, shareKey, sharing.ExchangeRequest{Origin: actualOrigin, Capabilities: requested, TTL: duration})`。Origin 必须来自 HTTP 头，不取正文自报值。示例拒绝未知字段、尾随 JSON、多值 Origin、超过 32 KiB 的正文及非法秒数。

- 请求能力必须完全属于当前发布；超范围则整次拒绝。省略/空 Capabilities 选择当前发布的全部能力。
- 省略/零 TTL 使用 GrantTTL，默认 5 分钟、最大 1 小时；实际期限不超过发布到期时间。
- 短凭据不能换短凭据，也不能作为原协议的启动码。长期密钥可重复兑换，各次获得不同短凭据。
- 每次 API 检查当前发布，短凭据还绑定签发时完整发布指纹和长期密钥 ID。不会只验证签名或只在页面加载时检查。

短凭据临近过期或页面闲置后再次读取时，[viewer.js](../../example/sharing/viewer.js) 可使用内存中的长期密钥再次兑换。明确传入的能力子集在模块初始化时复制，后续页面修改该数组不会扩大兑换范围。若省略子集，则每次采用**当时**发布的全部权限。401 清掉短凭据，下一次读取重新兑换；页面应清除失效数据。403 表示范围不足，不自动申请更大范围。

这与用户登录的 Remember Me/空闲超时无关。公开页面没有登录态可退出；分享页面是否继续可用取决于发布和密钥。长期密钥被暂停、过期、撤销或轮换后，重新兑换也会拒绝。

## 6. 发布生命周期

| 操作 | 长期密钥 | 已签发短凭据 |
| --- | --- | --- |
| `Pause` | 下一次检查拒绝 | 失效 |
| `Resume` | 原密钥恢复，仍受当前范围/期限约束 | 原短凭据不恢复，须重新兑换 |
| `Revise` | 原密钥沿用，采用新批准的范围/期限/来源 | 全部失效 |
| `Rotate` | 只返回新密钥，旧密钥失效 | 全部失效 |
| `Revoke` | 永久撤销，不能 Resume | 全部失效 |
| 到期 | `now >= ExpiresAt` 拒绝 | 最迟同一时刻失效 |

Revise 不能切换 Anonymous/Link 模式，需要另建发布。它能经管理授权调整范围或期限；扩大权限会影响所有仍持有该长期密钥的人。需要更换接收者时同时 Rotate 或新建发布。重复 Pause/Resume、重复 Revoke 及对已撤销发布的修改返回冲突，不重新激活记录。

发布可以设置固定 ExpiresAt，也可以留零直到管理操作终止。底层长期密钥使用显式 `ticket.PersistentAccess`，期限由当前 Publication 统一控制；直接调用 `ticket.Verify` 不足以证明发布可用。短凭据仍为有限期 `ticket.Access`。

原始秘密只在成功提交后返回一次，数据库保存摘要。管理列表使用 `Publication.View()`，不返回摘要或秘密；需再次发链接但未保留原密钥时应 Rotate。提交失败、回执不符或结果未知不会返回候选秘密。

## 7. iframe 与链接

完全匿名链接为 `/public/{publication}`；分享链接可采用 `/share/{publication}#key=<share-key>`。片段不进入 HTTP URL/Referer，B 页面读取到内存后用 `history.replaceState` 清掉；它仍会出现在 A 的 iframe 配置及收到链接的人的浏览器中，可以被复制转发。因此链接持有者不等于某个可验证用户或外部应用。

`service.FramePolicy(ctx, publicationID)` 返回当前有效发布的 CSP：

- 默认没有 ParentOrigins：`frame-ancestors 'none'`，可直接打开，禁止嵌入。
- 配置精确 HTTPS ParentOrigins：只允许这些祖先来源嵌入。
- 显式 `AllowAnyParent: true`：返回 `frame-ancestors https:`，允许任何 HTTPS 祖先；不能同时配置 ParentOrigins。

FramePolicy 只供公开外壳设置响应头，不授权数据。宿主协调 X-Frame-Options、父页面 CSP 和现有 CSP 指令。来源限制主要由浏览器执行，不能阻止已持有密钥的人用非浏览器客户端请求 API，也不会禁止直接打开分享页。

B 页面和 API 采用同源 HTTPS；不需要给 A 开启 B API 的 CORS，也不依赖第三方 Cookie或 postMessage。若 iframe 使用 sandbox，保留真实 Origin，通常至少需要 `allow-scripts allow-same-origin`；`null` Origin 会被拒绝。设置 `Referrer-Policy: no-referrer`，秘密不进入查询串、日志、分析脚本或浏览器持久存储。清掉片段后刷新会丢失内存密钥，可重新打开原分享链接，或由 A 重新加载原 iframe URL。

## 8. 宿主存储与事务

`Store.Load` 在同一权威读取点返回当前发布，以及查询指明的 Grant / Approval。Issuer/AppID 约束所有查找；提供 TenantID 时同时约束租户。按长期密钥 ID 查找不返回 Grant，按短凭据 ID 查找返回 Grant 和当前发布。缺少发布为 nil，缺少凭据返回 ErrCredential，后端故障不能转成默认放行。

`Store.Commit` 必须：

1. 锁定或 CAS 比较完整 Before、当前发布者资格及相关业务批准。Approval.Enabled 是当前资格投影，不能仅依赖签发时保存的旧 true 值。
2. 在提交事务中调用 `Plan.Validate(current, actualCommitTime)`。权限收回、资源移交、业务批准撤销必须同步参与同一锁/版本协议。
3. 断言新 Publication、密钥、Grant、Operation ID 不存在；消费一次性 Approval，保存 Publication/Grant 和 Events/Outbox。Authorizer 创建 Approval 时也必须保证 ID 唯一。
4. 原子保存 `transition.CommitReceipt{OperationID, Digest, CommittedAt}`，Digest 来自 Plan.Digest；确认提交后返回。

发布后的资格收回也应按宿主业务规则同步暂停/撤销发布或更新其权威投影。每次访问检查的是发布策略，SDK 不会重新执行发布者 Authorizer。若数据需要与写入严格同步撤销，业务事务中还须重查发布版本；中间件无法撤回已执行完的请求或已交付给浏览器的数据。

保留撤销标记、旧密钥 ID 与必要父子关系，旧 ID 不得被复用为新有效密钥。短凭据过期后可按审计留存清理。事件为 `sharing.publish/revise/pause/resume/revoke/rotate/exchange`，只包含非秘密引用，从已提交 Outbox 投递，不能靠异步订阅更新安全状态。

HTTP 错误：400 非法参数、401 分享凭据无效、403 来源或能力不足/匿名发布不可用、409 状态冲突、503 存储不可用。公开端点使用通用错误描述，不回显秘密。生产宿主负责限流、访问日志脱敏、TLS 和真实业务查询。

验证覆盖三框架、跨资源/跨租户、只读边界、缩权兑换、期限、并发管理、撤销与事务失败。示例测试采用 Go HTTP handler 和 JS fetch 模拟；真实浏览器的 iframe/CSP 仍需在部署环境验证。

参考：[Grafana 匿名认证](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/anonymous-auth/)、[Grafana 对外分享仪表盘](https://grafana.com/docs/grafana/latest/visualizations/dashboards/share-dashboards-panels/shared-dashboards/)。权限申请和批准案例见 [嵌入与分享的权限授予](embed-permission-grants.md)。
