# 多账号体系：用户端与管理端独立登录

`authz-sdk/accountsystem` 借鉴 [Sa-Token-Go 的多账号体系使用方式](https://github.com/sa-tokens/sa-token-go/blob/f5a3ab44e6f14cdedac69afef7a454b1c807dd17/stputil/multi.go)，提供按名称配置的认证、授权入口。`user`、`admin`、`merchant` 可以在同一应用、同一租户中同时存在，各自使用认证器和授权管线。实现复用本项目的 `authn.Manager`、`SecurityContext` 和 `loginflow`，没有引入全局 Manager、数据库或隐式 Endpoint。

## 1. 账号身份如何隔离

| 概念 | 示例 | 用途 |
| --- | --- | --- |
| 账号体系 | `user` / `admin` | 区分不同账号群体 |
| 体系内账号 ID | `1001` | 宿主已有的账号主键 |
| SDK 内部身份 ID | `SubjectID("user", "1001")` | 账户、凭证、会话、授权、撤销使用的完整 ID |
| 租户 | `acme` | 保留现有租户边界 |
| 应用 / 客户端 | `portal` / `web` | 保留现有应用和 OAuth 客户端边界 |

`user/1001` 与 `admin/1001` 生成不同的内部 ID。编码使用版本前缀及规范 JSON 元组的 Base64URL，避免手工拼接分隔符导致碰撞。体系名为小写 ASCII 字母开头、最多 64 字符，后续允许字母、数字、下划线和连字符；体系内 ID 保留大小写和 Unicode，不接受空值、首尾空白或控制字符。

账号体系独立于角色：名为 `admin` 的体系不会自动授予管理员权限。角色分配和关系 Tuple 仍需明确授予。

### 不同端是否是同一个账户

当前独立体系模式下，`user/123` 与 `admin/123` 是两个 SDK 身份。它们可以属于同一个自然人、共用底层账户数据库，甚至通过业务关联到同一个人员档案；这些关联不会自动共享凭证、登录态、权限或撤销范围。手机号相同也不会自动合并身份。

如果业务想让同一账户使用用户端和管理端，应配置同一账号体系，例如 `main`，再通过 App、Client、Audience、权限及验证强度区分入口。身份相同不代表每端权限相同，也不代表任意客户端令牌可跨应用使用。管理端仍需明确权限与更强认证策略。

新项目可使用 [统一装配和声明式路由](declarative-routes.md) 一次配置这些体系；下面的独立构造方式继续适用。

## 2. 配置认证与授权入口

```go
users, err := accountsystem.New(accountsystem.Config{
    Name:           "user",
    Authenticators: []authn.Authenticator{userSession, userBearer},
    Authorizer:     userPipeline,
})
if err != nil { return err }

admins, err := accountsystem.New(accountsystem.Config{
    Name:           "admin",
    Authenticators: []authn.Authenticator{adminSession, adminBearer},
    Authorizer:     adminPipeline,
})
if err != nil { return err }

systems, err := accountsystem.NewRegistry(users, admins)
if err != nil { return err }
adminSystem, err := systems.Get("admin")
if err != nil { return err }
_ = adminSystem
```

上述认证器和管线由宿主使用现有构造函数装配。可以共享底层验签器；不同体系的主体检查依然生效。`Config.Mode` 默认 `authn.ModeAny`，已配置认证器处理的凭证必须合法且指向同一身份；也支持现有 First/All 模式。认证强度及必需方法继续由可信 `AuthRequest` / `ApplicationAuthPolicy` 控制。

注册表构造后只读，重复体系名报错，未知体系没有默认回退或自动创建。通过服务端路由或可信应用配置选择体系；前端提交的体系名称本身不构成授权。

`System.Authenticate` 在各认证器返回身份后、Manager 合并证据之前检查所属体系。跨体系或旧格式身份被拒绝，不会被重写成当前体系。最终认证审计记录包含 `Details["account_system"]`。

`System.AuthorizeSecurity` 会再次检查体系，供直接应用服务调用使用，再将完整安全上下文交给配置的管线。Scope、Audience、租户、Step-up、数据约束仍按原有方式生效。未配置 Authorizer 时调用授权会报错并拒绝访问。

## 3. 从账户创建到授权都保留内部 ID

```go
userID, err := accountsystem.SubjectID("user", "1001")
if err != nil { return err }
adminID, err := accountsystem.SubjectID("admin", "1001")
if err != nil { return err }
// userID != adminID
```

在注册账户时就生成内部 ID，贯穿 `identity.Account.ID`、`IdentityBinding.AccountID`、`credential.SubjectRef.ID`、`authn.Principal.ID`、角色分配、ReBAC Subject、Session 和 Token。`Principal.Type` 继续使用 `user`。`users.Principal(tenantID, localID)` 可构造账户元数据，它不证明用户已登录。

用户名、手机号等登录标识的查询也必须按体系限定。为各体系注入独立 PasswordIdentityResolver；共用数据库时使用体系参与查询键。若共用 `identity.State`，其 Binding 唯一键是 `(TenantID, AppID, Provider, Identifier)`，需在可信接入层为 Provider 分配独立名称（例如 `user-local`、`admin-local`），或加载体系独立的 Binding 快照。`accountsystem` 不替宿主修改身份绑定或查询数据库。

显示体系内编号时使用 `users.LocalID(verified.Principal)`。保存、授权和撤销始终使用原始内部 ID，不能解码后只留下 `1001`。

## 4. 同一浏览器同时登录

两个路由组使用各自的 `System` 和 Cookie 名称：

```go
userAuth := httpauth.Authentication(users, httpauth.RequestConfig{
    TenantID: "acme", SessionCookieName: "user_session", ExpectedAudience: "api",
})
adminAuth := httpauth.Authentication(admins, httpauth.RequestConfig{
    TenantID: "acme", SessionCookieName: "admin_session", ExpectedAudience: "api",
    RequiredAssurance: 2,
})
// 用 userAuth/adminAuth 包裹对应路由，并继续接业务授权中间件。
```

Gin 的 `middleware/gin.Authentication` 接受同一个 `System`，配置方式相同。Cookie 的设置、清除、Secure/HttpOnly/SameSite 及 CSRF 沿用现有宿主流程；退出时只清除相应体系的 Cookie。替换 Cookie 名称或把用户 Bearer Token 发到管理端，都不能改变凭证所属体系。

Session ID / jti 仍使用宿主生成的高熵标识；若仓储按完整 Scope 分区，任何索引、缓存、操作幂等键都必须保留这个分区。浏览器凭证不使用这里演示的本地账号 ID。

## 5. 复用登录、刷新和撤销

```go
scope, err := users.Scope(issuer, tenantID, "1001")
if err != nil { return err }
// 宿主按完整 scope 加载 LoginSnapshot，认证后创建可信 LoginProof。
// snapshot.Scope、Security.Scope、Proof.Scope 必须一致。
tokens, err := loginflow.Login(ctx, snapshot, request, dependencies)
```

`Scope` 只构造仓储定位信息，不验证账号或授予登录权限。现有 `loginflow.Login`、`Refresh`、`PlanRevokeSession`、`PlanRevokeGroup`、`PlanRevokeSubject` 直接复用。同名本地账号因内部 SubjectID 不同，具有独立的会话准入组、Refresh Family、AuthVersion 和原子提交范围。

退出、封禁、撤销目标必须从已验证身份或明确的管理员授权取得。`PlanRevokeSubject` 影响当前内部账号的所有应用，不影响另一个体系的同名账号。跨体系管理员操作应由宿主显式授权，不能把 Self 权限改写成另一个体系的身份。

本层只接收人类账户；M2M 继续使用原来的服务主体入口。带 Actor 的认证/授权只接受同体系、同租户的人类主体链；跨体系代理需要单独设计可信接入流程。

## 6. 既有数据接入

这是显式启用的入口。原有调用保持现状；启用 `System` 的入口会拒绝没有体系编码的旧身份。宿主需先迁移可信账户及相关凭证、分配、关系、快照引用，再撤销旧会话并重新登录。不能对客户端提交的旧 Token 解码后追加体系，也不能保留一个未检查体系的平行入口来访问同一受保护资源。

## 7. 验证

```bash
go test ./accountsystem
go test ./loginflow -run TestAccountSystemLifecycleIsolation -v
```

测试覆盖同名账号的权限隔离、混合凭证拒绝、双 Cookie 同时登录、错误 Cookie 拒绝、直接授权入口、只读注册表并发访问，以及共用密钥/租户/应用/客户端下的真实 JWT、Refresh 和主体级退出隔离。登录集成复用内存宿主事务夹具，不替代宿主数据库和多节点验收。
