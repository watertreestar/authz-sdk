# 统一装配与声明式路由安全

`security.New(Config)` 一次装配账号体系、HTTP 凭证提取、授权组合、CSRF、Safe 窗口、可选登录服务以及嵌入/公开分享服务。`net/http`、chi、Gin 共享同一个 `security.Runtime`；SDK 不启动服务器，不提供生产存储。运行时实例和路由策略构造后只读，注入的 Provider 需要支持并发请求。

## 1. 一次配置，多种框架使用

以下 `userSession`、`adminBearer`、完整授权管线和 CSRF 验证器由宿主使用现有接口提供。认证器返回的账户 ID 必须已使用 `accountsystem.SubjectID` 编码；装配入口不会替收到的身份改写体系。

```go
access, err := security.New(security.Config{
    Systems: []security.SystemConfig{
        {
            Name: "user",
            Authenticators: []authn.Authenticator{userSession},
            Authorizer: userPipeline,
            Request: httpauth.RequestConfig{
                SessionCookieName: "user_session",
                TenantID: "acme",
                ExpectedAudience: "portal-api",
            },
            CSRF: &httpauth.CSRFConfig{Verifier: csrfVerifier},
        },
        {
            Name: "admin",
            Authenticators: []authn.Authenticator{adminBearer},
            Authorizer: adminPipeline,
            Request: httpauth.RequestConfig{
                TenantID: "acme",
                ExpectedAudience: "console-api",
            },
            SafeWindows: safeWindowProvider,
            Enforcement: repositoryPlanApplier,
        },
    },
})
if err != nil { return err }
```

- Web Cookie 接入：配置 `SessionCookieName`，运行时自动加入 CSRF。`CSRF.SessionCookieName` 默认采用同一名称，显式配置不同名称会在初始化时报错。未提供 CSRF 验证器时，携带该 Cookie 的写请求拒绝，GET/HEAD 等安全方法仍可使用。
- 移动端/API 接入：配置 Bearer 认证器，沿用请求头提取，不需要 Session Cookie 或 CSRF Provider。
- 管理后台：指定独立体系、Audience、权限与必要的 `StepUp` / `Safe` 策略。体系名称本身不授予管理权限。
- 纯公开页面：`security.New(security.Config{})` 可用，无需注册认证器；配置受保护路由时仍必须存在对应体系。

静态配置会复制认证器列表、方法列表、HMAC 设置和 CSRF 来源列表。不要在服务启动后修改注入的 Provider、回调或业务授权策略；它们的状态更新由各自的可信宿主实现管理。

## 2. 声明路由策略

| 声明 | 行为 |
| --- | --- |
| `security.Public()` | 明确公开；不解析凭证，清除继承的 SDK 身份、授权结果、资源和执行计划 |
| `security.Optional("user")` | 只在没有提取到凭证时匿名；携带非法、冲突、过期或验证故障的凭证时拒绝 |
| `security.Require("admin")` | 必须认证为指定体系的身份 |
| `security.Embedded("reports", "report.read").Resource(resolver)` | 仅接受资源受限的短时嵌入授权，逐请求检查资格、范围和撤销，不创建用户登录态 |
| `security.Anonymous("views", "view.read").Publication(publicationResolver).Resource(resolver)` | 无需凭据，逐次检查当前发布的资源/操作/状态，默认只读 |
| `security.Shared("views", "view.read").Resource(resolver)` | 接受长期分享密钥或衍生短凭据，逐次复核发布及能力范围，默认只读 |
| `.Write()` | 仅用于 Anonymous/Shared 的明确写操作，发布还必须批准 ReadWrite 与对应写能力 |
| `.Permissions(expression).Resource(resolver)` | 执行组合鉴权，并把授权资源交给业务处理器 |
| `.StepUp(requirement)` | 按实际登录证据检查强度、方法和新鲜度 |
| `.Safe("report-export")` | 整条路由的权限表达式通过后，检查与当前严格会话绑定的指定场景窗口 |
| `.Enforce(applier)` | 为本路由指定数据执行器，覆盖体系级 `Enforcement` |

```go
readReport := security.Require("user").
    Permissions(authz.PermissionCheck("report:read")).
    Resource(resolveReport)

exportReport := security.Require("admin").
    Permissions(authz.AllOf(
        authz.PermissionCheck("report:read"),
        authz.PermissionCheck("report:export"),
    )).
    Resource(resolveReport).
    Safe("report-export")
```

`ResourceResolver` 接收标准 `*http.Request`。三个适配器均支持 `request.PathValue("id")` 读取已匹配的命名参数；chi 和 Gin 在安全策略执行之前投影原生参数。租户、应用及资源归属需要由宿主可信查询确认，不能仅因为路径或 Header 中出现某个值就认为用户拥有对应资源。

权限表达式沿用 `AllOf` / `AnyOf` 的现有语义：AND 合并限制；OR 使用首个允许分支及其限制；遇到错误立即拒绝。`Safe` 加在完整表达式之后，不能通过另一个 OR 分支绕过。配置的基础授权管线中已有的封禁、委托、全局场景检查仍会执行。

当决策要求数据约束时，处理器只在宿主 `EnforcementPlanApplier` 成功后被调用，且可从上下文获取执行计划和授权资源。没有执行器时返回 412；执行失败时拒绝。SDK 无法在注册时预测动态授权器是否会返回约束，因此权限路由不一律强制配置执行器。

策略采用值式构造；重复设置权限、资源、Safe 场景、Step-up 或执行器会报错，避免后一次调用悄悄覆盖前一项。权限表达式会复制，并沿用 256 节点、16 层的限制。

## 3. net/http、chi、Gin 接入

### net/http

```go
mux := http.NewServeMux()
routes, err := httpauth.Bind(mux, access)
if err != nil { return err }
if err := routes.GET("/embed/help", security.Public(), helpHandler); err != nil { return err }
if err := routes.GET("/reports/{id}", readReport, reportHandler); err != nil { return err }
if err := routes.POST("/reports/{id}/export", exportReport, exportHandler); err != nil { return err }
// 宿主把 mux 交给自己的 HTTP Server。
```

### chi

```go
// chiauth "authz-sdk/middleware/chi"
router := chi.NewRouter()
routes, err := chiauth.Bind(router, access)
if err != nil { return err }
if err := routes.GET("/reports/{id}", readReport, reportHandler); err != nil { return err }
```

`Bind` 同样可接收 `router.Route` 或 `router.Group` 回调提供的子路由。chi 原生的参数、正则和匹配优先级保留；适配器额外拒绝重复端点，包括只修改参数名称的重复注册，防止 chi 默认覆盖已有安全策略。

### Gin

```go
// ginauth "authz-sdk/middleware/gin"
engine := gin.New()
routes, err := ginauth.Bind(engine, access) // 也接受 engine.Group("/api")
if err != nil { return err }
if err := routes.GET("/reports/:id", readReport, ginReportHandler); err != nil { return err }
```

HTTP/chi 的便捷方法接受 `http.HandlerFunc`，`Handle` 接受 `http.Handler`；Gin 接受原生 `gin.HandlerFunc` 列表。三个适配器都提供 GET、POST、PUT、PATCH、DELETE、HEAD、OPTIONS 及通用 Handle。GET 是否自动匹配 HEAD、路径重定向及 404/405 等行为以原生框架为准，需要相同行为时显式声明 HEAD。

原有中间件和 Gin `NewRouter` 单权限入口仍可使用。

## 4. 注册与失败语义

注册会先编译并校验策略，再调用原生路由注册。以下情况返回错误：策略零值、未知体系、公开/可选认证叠加权限或 Safe、权限与资源解析器缺少一方、无授权器、Safe 无 Provider、非法表达式、重复端点等。

必须处理每次 `Bind` 和路由注册的错误；注册出错后不要启动部分配置的服务器。原生框架注册期间的 panic 会投影为错误，但 SDK 不保证回滚框架内部已经发生的部分修改。

`routes.Routes()` 返回成功登记的路由及策略，供宿主覆盖检查使用。它只覆盖通过该入口登记的路由，不声称能够枚举 `http.ServeMux` 外部注册的全部路由。直接使用原生注册入口的业务路由，需要宿主另外明确保护。公开路由外层不能先执行会拒绝匿名请求的强制认证中间件。

## 5. 可选装配登录服务

```go
config.Logins = []security.LoginConfig{
    {
        Name: "admin-web",
        AccountSystem: "admin",
        Service: loginflow.ServiceConfig{
            Issuer: issuer, AppID: "console", ClientID: "web",
            Dependencies: loginDependencies,
            Snapshots: snapshots,
            Sessions: sessionCatalog,
            Authorities: revocationAuthority,
        },
    },
}
access, err := security.New(config)
if err != nil { return err }
adminLogin, err := access.Login("admin-web")
if err != nil { return err }
_ = adminLogin // Login / Refresh / Sessions / Logout / LogoutOthers ...
```

`Service.AccountSystem` 由装配器绑定，调用方应留空。每个名称固定一个体系、Issuer、App、Client；同一体系可配置多个应用/客户端服务。未设置服务 Clock 时采用运行时 Clock。宿主仍需完成凭证验证、快照查询和原子事务；装配入口不会凭账号 ID 直接签发登录态。

运行示例与验证：`go test ./security/... ./middleware/...`。跨框架测试覆盖匿名上下文隔离、非法凭证拒绝、账号与 Cookie 隔离、CSRF、AND/OR、约束执行、原生分组参数及 Safe 开启/关闭/撤销/故障。

## 6. 装配受限嵌入授权

```go
config.Embeddings = map[string]*embedded.Service{"reports": embeddedService}
access, err := security.New(config)
if err != nil { return err }
embeddedRead := security.Embedded("reports", "report.read").Resource(resolveActualReport)
```

Embedded 使用独立的 `Authorization: Embed ...` 凭据和 `embedded.FromContext`；所有普通策略都会清除继承的嵌入授权。资源解析器从权威业务数据确认资源归属，处理器使用 `httpauth.AuthorizedResourceFromContext` 的结果。三个框架共享同一校验流程。

未配置 profile、没有资源解析器、使用通配 permission，或叠加普通 Permissions/Safe/StepUp/Enforce 都会在注册时报错。需要个人身份或增强验证的操作仍声明普通 Require 策略。详细的签发、兑换和 iframe 握手见 [受限嵌入协议](embedded-protocol.md)。

## 7. 装配匿名公开与长期分享

```go
config.Shares = map[string]*sharing.Service{"views": sharingService}
access, err := security.New(config)
if err != nil { return err }
publicRead := security.Anonymous("views", "view.read").
    Publication(resolvePublicationID).Resource(resolveActualPublishedView)
shareRead := security.Shared("views", "view.read").Resource(resolveActualPublishedView)
```

这两种策略适合免登录仪表盘，以及外部系统只放 iframe 的场景。Anonymous 不读取登录凭据，但仍检查当前发布；Shared 要求唯一 `Authorization: Share ...`。二者使用 `sharing.FromContext`，没有用户登录态，也不接受 Embed/Bearer 替代分享凭据。

默认只接受 GET/HEAD 与 Read 能力。写操作使用 `.Write()`，同时要求发布为 ReadWrite、准确的 Write 能力和 B 的实际 Origin 头。空 profile、缺少资源解析器、匿名缺少 Publication 解析器、Shared 配置 Publication 解析器、叠加 Permissions/Safe/StepUp/Enforce 都会在注册时失败。非法或失效分享凭据不会退回匿名。

`Public()` 适合无条件公开外壳；需要按发布暂停、撤销和限制数据的 API 使用 Anonymous/Shared。发布者管理授权、长期密钥换短凭据、CSP 和生产 Store 契约见 [公开发布与分享](public-sharing.md)，可编译 HTTP 接入见 [sharing 示例](../../example/sharing/README.md)。
