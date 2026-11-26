# 受限嵌入票据协议 v1

本协议用于 **A 外部应用嵌入 B 本系统（使用 authz-sdk）**。访问者无需 B 账号；B 只授予已批准的 A 应用访问指定资源、执行指定操作的短时能力。SDK 实现见 `ticket`、`embedded` 和 `security.Embedded`，前端实现示例见 [parent.js](../../example/embedded/parent.js)、[frame.js](../../example/embedded/frame.js)。

下列 HTTP 路径是宿主接入约定，SDK 不自动注册这些 Endpoint，也不提供生产数据库。双方采用 HTTPS；建议 B 的 iframe、兑换端点和嵌入 API 使用同一个 Origin。

本协议的启动码签发需要 A 后端进行应用认证。完全匿名仪表盘、长期链接以及无需 A 后端的短凭据兑换使用独立的 [公开发布与分享协议](public-sharing.md)。两种短凭据的权限来源、申请和批准流程见 [权限授予案例](embed-permission-grants.md)。

## 1. 角色与凭证

| 名称 | 持有方 | 用途及边界 |
| --- | --- | --- |
| A 的服务端应用凭证 | A 后端 | 向 B 证明 confidential client 身份，不能下发浏览器 |
| `launch_code` 启动码 | A 后端 → A 页面 → B iframe | 一次性兑换；绑定应用、租户、资源范围、父页面 Origin、本次 frame_id 与 S256 challenge |
| `code_verifier` | B iframe 内存 | 本次握手的随机兑换证明，不能发给 A |
| `grant` 嵌入授权 | B iframe 内存 | 短时、多次 API 访问，仅限批准的操作和精确资源 |

启动码及 grant 均为不透明 `bt1.<随机ID>.<随机秘密>` 字符串；ID 使用 16 随机字节，秘密使用 32 随机字节，均采用不带填充的 base64url。数据库仅保存完整字符串的 SHA-256 摘要与绑定信息。不能把它们作为普通用户的 Bearer Token、Session Cookie 或二次验证证明。

签发返回的 `launch_id`、兑换返回的 `grant_id` 是非秘密管理 ID。A 可保存 launch_id，用它撤销已经兑换的授权，无需取得 grant。

## 2. 应用资格及资源范围

B 的 `embedded.Store.Load` 必须从权威数据构建 `embedded.Application`：

- `Scope` 固定 Issuer、目标 TenantID、B 的 AppID、A 对应的 ClientID；必须核对 client 的租户与 AppID。
- client 必须是启用的 confidential client。认证复用 `oauthflow.ClientAuthenticationVerifier`，可使用 Client Secret、private_key_jwt 或 mTLS；私钥断言重放保护由验证器实际消费。
- `Enabled` 是 client、应用安装关系、AppGrant/业务批准及应用状态的交集。`ExpiresAt` 是这些资格中最早的到期时间；无固定期限的业务资格也应由宿主给出有限验证期限。
- `Allowed` 是 B 根据实际资源归属和应用授权计算的精确 `(permission, resource)` 集合，不能直接复制申请内容。每个资源必须属于目标租户及 B 应用。
- `ParentOrigins` 是允许嵌入 B 的精确 HTTPS Origin；`Origin` 是 B iframe/API 的 Origin；`Audience` 是 B 的固定服务标识，并须在 client 的 AllowedAudiences 中。
- client 的 AllowedScopes 必须覆盖配置的 permission；请求能力必须是 Allowed 的子集。空集合拒绝，最多 64 项，不支持 `*`、资源选择器、动态 Attributes 或隐式“所有资源”。

资源字段包括 `tenant_id`、`app_id`、`kind`、`id`，可附带 `scheme`、`namespace`、`project_id`、`name`。比较时所有这些字段都精确相等，未配置字段保持空值。路径里的 ID 只用于查找；资源解析器仍要查询实际归属，处理器只能使用已授权资源。

资格变化必须递增 `Application.Version`。SDK 还将完整 Application 指纹绑定到启动码和 grant；变更允许资源、来源、时长或 client 配置，也会使旧授权失效。撤销安装/批准、资源移交等变化必须同步反映到权威投影，不能等事件订阅器异步修改权限。

业务上先由 B 批准应用可以访问哪些资源，再允许 A 用本节资格申请本次能力子集；兑换步骤不能申请新权限。SDK 不提供管理审批 UI，宿主根据自己的资源所有权和审批规则生成当前 Application。完整“申请查看与导出、仅批准查看”的案例见 [权限申请说明](embed-permission-grants.md#1-原有受限嵌入先批准外部应用再申请启动码)。

Origin 使用浏览器规范形式，例如 `https://partner.example`，不含路径、尾斜线、用户信息、默认 `:443`、查询串或片段。域名小写，国际化域名使用 ASCII punycode，不接受通配符。

## 3. 完整交互

```mermaid
sequenceDiagram
    participant P as A 父页面
    participant A as A 后端
    participant F as B iframe
    participant B as B 后端 / SDK
    P->>F: 加载公开 bootstrap
    F->>F: 生成 frame_id、verifier、S256 challenge
    F-->>P: ready(frame_id, challenge)
    P->>A: 请求本次页面的嵌入启动码
    A->>B: 应用认证 + 指定资源/操作 + 握手绑定
    B->>B: 检查应用资格，原子保存启动码摘要及审计
    B-->>A: launch_code、launch_id、expires_at
    A-->>P: launch_code（A 后端保存 launch_id）
    P-->>F: launch(frame_id, launch_code)
    F->>B: code + verifier + frame_id + parent_origin
    B->>B: 同一事务消费启动码、保存 grant 摘要及审计
    B-->>F: grant、grant_id、expires_at
    F-->>P: authorized(frame_id, expires_at)，不含 grant
    F->>B: Authorization: Embed grant + 业务请求
    B->>B: 每次重查资格、父启动码状态、grant、精确资源/操作
    B-->>F: 允许范围内的数据
```

## 4. 签发一次性启动码

建议入口：`POST /embed/v1/launches`。只允许 A 后端凭应用身份调用；B 不把用户登录 Cookie 当作应用证明。示例使用 Basic，用户名必须等于请求的 client_id；生产验证器实际验证该 client 的秘密或证明。

```http
POST /embed/v1/launches HTTP/1.1
Host: reports.example
Authorization: Basic <A 的 client_id:client_secret 编码>
Content-Type: application/json
```

```json
{
  "tenant_id": "tenant-7",
  "client_id": "partner-a",
  "parent_origin": "https://partner.example",
  "frame_id": "<16随机字节的base64url>",
  "code_challenge": "<SHA256(verifier)的base64url>",
  "grant_ttl_seconds": 300,
  "capabilities": [
    {
      "permission": "report.read",
      "resource": {
        "tenant_id": "tenant-7",
        "app_id": "reports",
        "kind": "report",
        "id": "report-42"
      }
    }
  ]
}
```

v1 的 challenge 算法固定为 S256，不协商算法，也不接受 plain。`frame_id` 由 B iframe 每次加载重新生成；verifier 为 32 随机字节的 base64url 字符串，challenge 为对该 **ASCII 字符串** 求 SHA-256 后的 base64url。

`grant_ttl_seconds` 可省略，采用 Application.GrantTTL；显式值必须是正整数且不超过该策略。宿主先检查整数范围（最大 3600），再转成 `time.Duration * time.Second`，填入 `IssueRequest.GrantTTL`；不能直接将 HTTP 秒数解码成 Go 纳秒 Duration。启动码期限由 B 的 CodeTTL 决定，不接受前端指定。

成功响应 `201 Created`，`Cache-Control: no-store`：

```json
{
  "launch_id": "<非秘密ID>",
  "launch_code": "bt1.<id>.<secret>",
  "expires_at": "2026-11-26T08:01:00Z"
}
```

映射：`Service.Issue(ctx, verifiedClientInput, IssueRequest)` → `ticket.Issued`，其中 Value 映射为 launch_code。应用凭证输入是 HTTP 认证材料，不是客户端自报的“已验证”结果。

A 后端需要鉴别“谁可申请哪个报表”。如果 A 给所有匿名访客签发私有报表票据，私有数据实际仍会公开；应用密钥的存在无法修正这项业务授权。

## 5. 兑换为短时嵌入授权

建议入口：`POST /embed/v1/exchanges`。B iframe 使用同源 fetch，并设置 `credentials: "omit"`；无用户 Cookie 依赖。

```http
POST /embed/v1/exchanges HTTP/1.1
Host: reports.example
Origin: https://reports.example
Content-Type: application/json
```

```json
{
  "launch_code": "bt1.<id>.<secret>",
  "code_verifier": "<仅B iframe持有>",
  "frame_id": "<本次frame_id>",
  "parent_origin": "https://partner.example"
}
```

宿主将 `launch_code → ExchangeRequest.Code`、`code_verifier → Verifier`；`ExchangeRequest.Origin` 必须来自实际 HTTP Origin 头，拒绝缺失、多值及不匹配，不能从 JSON 读取。parent_origin 必须由 iframe 从已验证的 `MessageEvent.origin` 得到。

SDK 重新检查应用资格与指纹、启动码摘要/状态/期限、frame_id、parent_origin、S256 verifier。然后宿主必须在同一事务中：

1. 锁定并比较当前应用资格和未消费启动码。
2. 重新检查提交时刻的独占截止时间。
3. 将启动码标记 Consumed，递增版本。
4. 插入新的 grant 摘要和完全相同的能力范围，确保生成 ID 尚不存在。
5. 写入审计/Outbox 和提交回执后提交事务。

成功响应 `200 OK`，`Cache-Control: no-store`：

```json
{
  "authorization_type": "Embed",
  "grant_id": "<非秘密ID>",
  "grant": "bt1.<id>.<secret>",
  "expires_at": "2026-11-26T08:05:00Z"
}
```

映射：`Service.Exchange` → `ticket.Issued`，Value 映射为 grant。并发兑换只能有一个成功。事务失败、回执不匹配或提交结果未知时，SDK 不返回候选秘密。

**响应丢失时重建 iframe 握手、申请新启动码。** 服务端不保存可恢复的明文 grant，也不通过重放旧 code 返回 grant。A 可撤销旧 launch_id，清除其可能已经产生的授权。

## 6. 每次 API 请求

```http
GET /api/embed/reports/report-42 HTTP/1.1
Host: reports.example
Authorization: Embed bt1.<id>.<secret>
```

```go
runtime, err := security.New(security.Config{
    Embeddings: map[string]*embedded.Service{"reports": embedService},
})
if err != nil { return err }
routes, err := httpauth.Bind(mux, runtime)
if err != nil { return err }
err = routes.GET("/api/embed/reports/{id}",
    security.Embedded("reports", "report.read").Resource(resolveActualReport),
    readEmbeddedReport)
```

chi 和 Gin 使用相同声明；Gin 路径写成 `:id`。每次请求均加载当前 Application、Grant 和父 Launch，验证期限、撤销、完整绑定与范围。不能只在 iframe 加载时鉴权，也不能只验证自包含签名就放行。

权限由路由固定，资源由服务端解析。grant 可以读 report-42，不代表可以读 report-43、换租户、写报表或访问普通用户 API。即便路径相同的两个方法需要不同权限，也要分别声明。

处理器使用 `embedded.FromContext` 和 `httpauth.AuthorizedResourceFromContext`。不会产生 `authn.SecurityContext` 用户身份；Public/Optional/Require 会清除继承的嵌入上下文。Embedded 不允许与普通 Permissions、StepUp、Safe 混合；需要个人身份或高敏二次验证的业务走正常登录路由。

HTTP 适配器拒绝非 Embed 认证头、重复 Authorization 和不匹配/多值 Origin。GET 的同源请求可能不带 Origin，允许缺失；来源头不能作为非浏览器调用者的密码学证明。兑换后的 grant 是短时持有者凭证，泄漏后可能在过期/撤销前被使用，本版本不声称提供设备密钥绑定或 DPoP。

所有响应使用 `Cache-Control: no-store`。状态读取在权威事务快照上完成；需要与写入严格同步的敏感业务，应由宿主在业务提交事务里重查资格与 grant/launch 版本，避免请求检查通过后、写入前发生撤销。

## 7. 过期及撤销

| 对象 | 时间/状态规则 |
| --- | --- |
| 启动码 | 推荐 60 秒；CodeTTL 上限 5 分钟，且不超过应用资格期限 |
| grant | 推荐 5 分钟；GrantTTL 上限 1 小时，且不超过资格期限；从兑换时起固定截止 |
| 截止时刻 | `now >= expires_at` 即失效；不按请求滑动续期 |
| 已消费的启动码 | 自身时间到期不使已兑换 grant 提前到期；其 Revoked 状态仍使 grant 失效 |
| 应用配置变化 | 当前资格指纹不匹配即拒绝；停用/撤销资格立即影响下一次权威检查 |

建议管理端点：

- `POST /embed/v1/launches/{launch_id}/revoke`：撤销启动码及它已经兑换出的 grant。
- `POST /embed/v1/grants/{grant_id}/revoke`：只撤销指定 grant。

均由 A 后端重新进行应用认证，正文提供 tenant_id、client_id，Issuer/AppID 由 B 固定配置；调用 `Service.Revoke(ctx, input, scope, id, false/true)`。调用者必须是该记录所属的应用及租户。成功返回 204，已撤销记录重复调用不再产生事件；并发冲突可重新加载后重试。应用停用后也可由 B 自己的受保护管理流程撤销资格，无需重新启用 client。

页面关闭只清理本地内存，不能代替服务端撤销。A 退出业务会话/取消嵌入时，应由 A 后端使用保存的 launch_id 撤销。不依赖浏览器 unload 必定发出请求。v1 无 refresh；继续访问需要新的握手、应用资格检查和启动码。

## 8. iframe 消息与浏览器约定

所有消息都是对象，`v: 1`，并携带本次 `frame_id`。发送时使用精确 targetOrigin；接收时同时比较 origin、source、v、type、frame_id。

| 消息 | 方向 | 其余字段 |
| --- | --- | --- |
| `authz.embed.ready` | B iframe → A 父页面 | code_challenge；不含 verifier |
| `authz.embed.launch` | A → B iframe | launch_code |
| `authz.embed.authorized` | B → A | expires_at；不含 grant |
| `authz.embed.closed` | B → A | reason：expired、rejected 或 closed |

A 检查 `event.source === iframe.contentWindow`；B 检查 `event.source === window.parent`。父窗口的来源在 B 的批准配置中选定，不能信任任意 query 参数。A 在设置 iframe.src 前安装监听器，B 先安装监听器再发 ready。A 收到新 frame_id 后丢弃旧 frame 的异步签发响应；B 只接受一次 launch，导航/刷新产生新 verifier 和 frame_id。

API 的 401 表示授权不可继续使用（过期、撤销或失效，对浏览器合并为 rejected），iframe 清除凭证与敏感页面数据，通知父页面后要求重新开始。403 是范围不足，不能通过自动申请更大权限解决。503 时不放行；可在原期限内重试业务 API，但不重放不确定的兑换。

B bootstrap 必须只包含公开静态外壳，不包含私有报表数据。响应配置 CSP `frame-ancestors https://partner.example`，可用 `embedded.FrameAncestors` 生成；同时协调 X-Frame-Options，避免 `DENY`/`SAMEORIGIN` 阻止合法跨站 iframe。父页面 CSP 需允许加载 B。

同源方案不需要给 A 浏览器开启 B API 的 CORS；A 的应用认证在后端完成。设置 `Referrer-Policy: no-referrer`，不把 code/grant/verifier 放入 URL、日志、埋点、localStorage/sessionStorage；不依赖第三方 Cookie。保持 iframe 的实际 HTTPS Origin；不要使用会令其成为 `null` Origin 的 sandbox 配置。需要 sandbox 时，通常至少要 `allow-scripts allow-same-origin`，再按产品需求收紧其他能力。

前端模块中的 `onClosed` 由 B 页面负责清空已渲染的敏感内容。示例提供内存授权及通知，不会替业务组件卸载数据。不要将整个 B 系统的登录态通过 postMessage 暴露给 A。

## 9. 错误与存储契约

建议 JSON 错误结构为 `{"code":"embed.credential","message":"authentication failed"}`。公开端点只输出稳定分类和通用描述，不输出底层数据库错误、摘要、秘密或具体资格探测信息。

| HTTP | 典型错误 | 客户端处理 |
| --- | --- | --- |
| 400 | embed.invalid / 非法 JSON、字段或 TTL | 修正接入参数 |
| 401 | embed.credential / 应用认证失败 | 终止本次握手，必要时重新开始 |
| 403 | embed.denied / 来源或范围不足 | 不扩大范围，申请业务授权 |
| 409 | embed.conflict / 事务竞争 | 兑换重新开始；管理操作可重查后重试 |
| 503 | embed.unavailable / 存储故障或提交结果未知 | 不放行，不把超时当成提交成功 |

宿主限制 JSON 正文大小、拒绝未知字段及尾随 JSON，严格处理客户端认证头、Origin 多值、TLS/可信代理和限流。SDK 的 `ExchangeRequest.Origin` 是受信任的 HTTP 投影字段。

`Store.Load(GrantID)` 必须同时返回 grant 的父 launch；`Load(LaunchID)` 只返回 launch，即使它已经兑换。缺失凭证返回 `embedded.ErrCredential`；基础设施错误保持失败，禁止把数据库故障当作默认资格。Issuer/AppID 永远约束查找，缺少 TenantID/ClientID 的 ID 查找只是定位手段。

`Commit` 必须锁定 Before 中的资格和记录，调用 `Plan.Validate(current, actualCommitTime)`，插入时额外检查 ID 不存在，并原子保存 After、Events 与 `transition.CommitReceipt`。回执 Digest 使用 `Plan.Digest()`；它不是浏览器提供的证明。应用配置更新也要参与同一锁/CAS 协议，不能只锁启动码。

清理策略保留撤销/消费标记及必要的父子关系，至少覆盖所有关联 grant 的最大有效期和审计留存；禁止删除后重新创建同 ID 的有效记录。订阅通知从提交后的 Outbox 投递，不能用异步监听器完成安全关键的消费或撤销。

验证：`go test ./ticket ./embedded ./security/...`；浏览器消息模块：`node --test --test-isolation=none example/embedded/handshake.test.mjs`。前者包含三种路由框架、并发兑换、跨范围请求与撤销检查；后者验证 JS 消息逻辑，不替代部署后的真实浏览器 CSP/CORS 集成验证。
