# IAM 与 Authz SDK 设计方案

> 完成状态（2026-10-30）：本文要求的 IAM 领域核心已按纯 SDK 边界完成二次复审复验，包括 OAuth 真实认证证据与 Confidential Refresh、Cookie/CSRF、HTTP HMAC 真实请求绑定、Selector/ReBAC 组合授权、AppGrant 发证与运行时撤销、主体生命周期策略和 Gin 权限路由失败回滚。最终证据见 [二次复审审计](docs/review/IAM-SDK-设计方案二次复审审计.md)。

## 实现闭环说明

原设计中的“当前未实现 Account、IdentityBinding、完整 PasswordAuthenticator、管理员 RunAs、ReBAC、资源选择器和合规模型”等阶段性限制均已失效，以本节和最终闭环文档为准。SDK 仍有意不实现 OAuth/OIDC/SAML HTTP Endpoint、数据库存储、HTTP 响应提交、MFA/WebAuthn Challenge 持久化、KMS 和审计落库；这些不是缺口，而是纯 SDK 边界。Cookie 安全属性与 CSRF 校验由 SDK 提供，Token 生成/保存和可信代理/TLS 由宿主负责。

模型收敛决策：稳定业务标识使用 `Account.ID`，外部 OpenID 使用 `IdentityBinding`；不增加语义重复的 `ParentID`。静态成员关系使用 Role，动态/嵌套组使用 ReBAC Tuple/Rewrite，因此不再引入独立 Group 聚合。RunAs 保持同租户，跨租户应用访问必须使用双方显式批准的 AppGrant。Gin 可选 `middleware/gin.Router` 同步注册路由、授权中间件和 API 权限元数据，也保留宿主手动注册方式。

闭环采用兼容扩展：保留原有 `Principal`、`AuthResult`、`Authorizer`、`SessionStore`、`appreg.Delegation` 和 sentinel error；新能力通过状态机、投影器、可选验证接口、审计返回值和稳定错误码叠加。

> 本文包含长期 IAM 蓝图和当前 SDK 设计。当前已经实现的功能、适用场景和接入方式以[SDK 功能总览与场景指南](SDK-功能总览与场景指南.md)为准。

## 1. 文档目标

本文档整理统一身份与访问管理系统（IAM）及 Go 接入 SDK 的整体设计，覆盖：

- 多租户、多应用和本地账号模型
- 多种用户认证与 M2M 认证
- 浏览器 Session、Access Token 和 Refresh Token
- 用户级、应用级和租户级凭证生命周期配置
- RBAC、权限依赖、资源权限和简化 ABAC
- 应用权限、共享服务和跨租户申请授权
- RunAs、受限委派和服务代表用户调用
- 无统一用户中心场景下的单点登录
- SDK 边界、接口、包结构和实施路线
- OAuth Client、Consent、Authorization Code 与 PKCE 纯协议核心
- Federation、MFA/恢复证明、ReBAC、统一资源范围和合规工作流

设计参考了“平台化服务的基石”系列文章中的 Tenant、App、Account、认证项、凭证类型、应用身份、统一资源及权限策略模型，同时吸收了 Gist 中关于浏览器登录态应优先使用服务端 Session、Token 应短期化以及安全系统无法真正无状态的观点。

## 2. 设计原则

### 2.1 认证与授权分离

认证回答“调用方是谁，以及如何证明”；授权回答“该主体是否可以对资源执行操作”。

```text
Request
  -> Credential Extraction
  -> Authentication
  -> Principal
  -> Delegation / RunAs
  -> Authorization
  -> Resource Constraints
  -> Handler
```

### 2.2 角色不直接绑定 API
“业务点”和“API”拆开设计

推荐关系：

```text
用户 / 服务
  -> Role
  -> Permission
  -> Resource Action
  -> API
```

角色表达业务身份，权限点表达最小能力，API 只是权限点的技术落点。
```text
业务点：订单管理
权限点：order:read
API：GET /orders
API：GET /orders/:id

    权限点：order:create
        API：POST /orders

    权限点：order:cancel
        API：POST /orders/:id/cancel
```

• 业务点：给后台菜单、权限配置页面、人看的分类

• 权限点：系统真正用于鉴权的最小能力单元

• API：权限点的技术落点

```text
-- 业务点 / 模块 / 菜单能力分组
business_capabilities (
    id,
    code,        -- order_manage
    name,        -- 订单管理
    parent_id,
    sort
)

-- 权限点
permissions (
    id,
    code,        -- order:read
    name,        -- 查看订单
    biz_code,    -- order_manage
    description
)

-- API 和权限点关系
api_permissions (
    id,
    method,      -- GET / POST / PUT / DELETE
    path,        -- /api/orders/:id
    permission_code
)

-- 角色权限
role_permissions (
    role_id,
    permission_code
)
```

我建议采用“代码声明 + 启动同步到数据库”的方式。

不要完全手工在后台页面维护 API 权限，因为代码改了接口，权限配置很容易漂移。

```text
type BusinessCapability struct {
	Code     string
	Name     string
	Parent   string
	Sort     int
}

type PermissionDef struct {
	Code        string
	Name        string
	Business    string
	Description string
	DependsOn   []string
}

type APIPermissionDef struct {
	Method     string
	Path       string
	Permission string
}
```
```go
var BusinessCapabilities = []BusinessCapability{
	{Code: "order_manage", Name: "订单管理", Sort: 100},
	{Code: "invoice_manage", Name: "发票管理", Sort: 200},
}

var Permissions = []PermissionDef{
	{
		Code:        "order:read",
		Name:        "查看订单",
		Business:    "order_manage",
		Description: "允许查看订单列表和订单详情",
	},
	{
		Code:        "order:create",
		Name:        "创建订单",
		Business:    "order_manage",
		Description: "允许创建订单",
		DependsOn:   []string{"order:read"},
	},
	{
		Code:        "order:cancel",
		Name:        "取消订单",
		Business:    "order_manage",
		Description: "允许取消订单",
		DependsOn:   []string{"order:read"},
	},
}

func RegisterOrderRoutes(r *gin.RouterGroup, authz *AuthzMiddleware) {
	r.GET("/orders", authz.Require("order:read"), ListOrders)
	r.GET("/orders/:id", authz.Require("order:read"), GetOrder)
	r.POST("/orders", authz.Require("order:create"), CreateOrder)
	r.POST("/orders/:id/cancel", authz.Require("order:cancel"), CancelOrder)
}
```
更加优化的方式
```go
type Router struct {
	group    *gin.RouterGroup
	authz   *AuthzMiddleware
	permReg *PermissionRegistry
}

func (r *Router) GET(path string, permission string, handlers ...gin.HandlerFunc) {
	r.permReg.RegisterAPI("GET", r.group.BasePath()+path, permission)

	all := append([]gin.HandlerFunc{r.authz.Require(permission)}, handlers...)
	r.group.GET(path, all...)
}

func (r *Router) POST(path string, permission string, handlers ...gin.HandlerFunc) {
	r.permReg.RegisterAPI("POST", r.group.BasePath()+path, permission)

	all := append([]gin.HandlerFunc{r.authz.Require(permission)}, handlers...)
	r.group.POST(path, all...)
}

func RegisterOrderRoutes(r *Router) {
    r.GET("/orders", "order:read", ListOrders)
    r.GET("/orders/:id", "order:read", GetOrder)
    r.POST("/orders", "order:create", CreateOrder)
    r.POST("/orders/:id/cancel", "order:cancel", CancelOrder)
}
```
- API 和权限点强绑定在代码里
- 启动时可以自动收集 API 权限关系
- 后台权限页面可以展示真实接口
- 避免接口改了但权限配置忘记改

代码层面
- 集中定义 BusinessCapability 和 PermissionDef
- 路由注册时声明 API -> Permission
- 服务启动时同步元数据到数据库
- 鉴权中间件只判断 Permission

SDK 不负责保存用户、角色和授权关系，只定义协议与执行鉴权；存储及权限计算通过接口注入


建立 API 与权限点的关系
```go
registry.RegisterAPI(authz.API{
    Method:     "POST",
    Path:       "/orders/:id/cancel",
    Permission: "order:cancel",
})
```



### 2.3 租户是安全和数据隔离边界

不同租户的账号、凭证、Session、角色和权限默认隔离。即使两个租户中的账号属于同一自然人，也不能直接共用 Token 或权限。

### 2.4 凭证最小权限和短期化

- 浏览器使用随机 Session ID 和服务端 Session Store。
- API/M2M 使用短期 Access Token。
- Token scope 不能超过主体当前授权。
- audience 必须精确限制目标服务。
- 系统保留撤销、版本控制、密钥轮换和在线检查能力。

### 2.5 显式拒绝优先

权限计算中 `Deny` 优先于 `Allow`。多认证中，只要请求携带了无效凭据，就不能静默降级到较弱认证方式。

## 3. 总体架构

```text
认证中心
  Tenant / Application
  Account / Identity Binding
  Identity Provider
  Session / Credential
  OAuth2 Client

授权中心
  Capability / Permission
  Role / Relationship Tuple
  Resource / Action
  User Grant / App Grant
  Delegation Grant
  Policy Decision

业务服务 SDK
  Authentication Orchestration
  Principal Normalization
  Permission and API Registry
  Session / Token Verification
  Authorization Client
  Middleware and Audit
```

认证中心可以与权限中心部署在同一个系统，也可以通过稳定协议拆分。SDK 不负责持久化用户、角色和密钥，只负责定义协议、注册元数据并执行请求链路。

## 4. 核心领域模型

### 4.1 Tenant

```go
type Tenant struct {
	ID     string
	Name   string
	Status string
}
```

租户是账号、应用、角色、策略和数据的默认隔离单位。

### 4.2 Application

```go
type Application struct {
	ID       string
	TenantID string
	Name     string
	Status   string
	Shared   bool
}
```

应用通常对应一个业务系统或服务。认证方式、凭证策略、资源和 audience 均应关联应用。

### 4.3 Account 与外部标识

```go
type Account struct {
	ID       string
	TenantID string
	Status   string
}
```

- `ID` 是内部稳定主键。
- 业务稳定标识统一使用 `Account.ID`。
- 外部 OpenID、OIDC Subject、SAML NameID 等标识通过 `IdentityBinding` 关联账号。
- 子账号或 RAM 用户建模为独立 Account 与显式关系，不增加语义含混的 `ParentID` 字段。

### 4.4 IdentityBinding

账号与认证身份分离，避免不断向账号表增加手机号、用户名、OIDC Subject 等字段。

```go
type IdentityBinding struct {
	ID         string
	TenantID   string
	AppID      string
	AccountID  string
	Provider   string
	Identifier string
	SecretRef  string
	Status     string
	Attributes map[string]string
}
```

示例：

```text
local/username -> zhangsan
sms/phone      -> 138xxxx
wechat/openid  -> wx-open-id
oidc/sub       -> external-subject
```

密码、私钥和第三方 AppSecret 不存入通用字段。只保存哈希、加密值或 Secret Manager 引用。

## 5. 多认证体系

### 5.1 统一认证接口

```go
type Authenticator interface {
	Name() string
	Method() AuthMethod
	Authenticate(ctx context.Context, req AuthRequest) AuthResult
}
```

首批认证器：

```text
SessionAuthenticator
BearerAuthenticator
APIKeyAuthenticator
MTLSAuthenticator
HMACAuthenticator
FederatedCallbackAuthenticator
```

### 5.2 认证三态

```go
type AuthStatus uint8

const (
	AuthNotApplicable AuthStatus = iota
	AuthAuthenticated
	AuthRejected
)
```

- `NotApplicable`：请求未携带该认证器能识别的凭据。
- `Authenticated`：凭据有效。
- `Rejected`：请求携带了该凭据，但凭据无效。

一旦得到 `Rejected`，默认立即拒绝请求，防止认证降级攻击。

### 5.3 认证编排

```go
type AuthMode string

const (
	AuthFirst AuthMode = "first"
	AuthAny   AuthMode = "any"
	AuthAll   AuthMode = "all"
)
```

- `First`：按优先级选择第一个检测到凭据的认证器。
- `Any`：任意一种认证成功即可。
- `All`：所有要求的认证方式必须成功，例如 mTLS + Bearer。

多种凭据同时存在时：

1. 多个凭据指向同一主体时，可根据策略合并并保留最高认证强度。
2. 多个凭据指向不同主体时，返回凭据冲突。
3. 任意已提供凭据无效时，默认拒绝请求。

### 5.4 应用认证策略

```go
type ApplicationAuthPolicy struct {
	TenantID string
	AppID    string
	Mode     AuthMode
	Methods  []AuthMethodPolicy
}

type AuthMethodPolicy struct {
	Method           AuthMethod
	Enabled          bool
	Priority         int
	Required         bool
	Provider         string
	MinimumAssurance AssuranceLevel
}
```

每个应用可以独立决定是否支持密码、短信、OIDC、Session、API Key、Bearer 或 mTLS。

### 5.5 安全上下文与增强认证

当前 SDK 使用兼容 V2 模型：`Principal` 只表达“是谁”，`SecurityContext` 同时表达主体、凭证边界、认证证据和需要宿主提交的会话副作用。

```go
type SecurityContext struct {
	Principal      Principal
	Credential     CredentialContext
	SessionEffects []SessionEffect
}

type CredentialContext struct {
	Kind         string
	AppID        string
	SessionID    string
	CredentialID string
	TokenID      string
	DelegationID string
	ScopeBound   bool
	Scopes       []string
	AudienceBound bool
	Audience     []string
	ExpiresAt    time.Time
	Evidence     []AuthenticationEvidence
}
```

`ScopeBound` 和 `AudienceBound` 用于区分“不受该维度限制”和“被限制为空集合”。被限制为空集合必须默认拒绝，不能解释为无限权限。多凭证认证时，Scope、Audience 和过期时间分别取交集、交集和最早时间。

敏感操作通过 `StepUpRequirement` 声明最低强度、最长认证时效和必需认证方式：

```go
type StepUpRequirement struct {
	MinimumAssurance int
	MaximumAge       time.Duration
	RequiredMethods  []AuthMethod
}
```

SDK 只判断现有认证证据是否满足要求并返回 `StepUpChallenge`，不生成验证码、不启动 MFA 流程、不保存 Challenge。配置时效窗口后，每个必需认证方式都必须在窗口内完成；缺失、过旧、未来时间或强度不足均失败关闭。宿主完成重新认证后，应签发包含新 `auth_time`、`amr` 和 `assurance` 的 Session 或 Token，再重试敏感操作。

## 6. 统一 Principal 与凭证边界

所有认证方式最终产生 `SecurityContext`。其中 `Principal` 是稳定身份，凭证 ID、Scope、Audience、过期时间和认证证据属于 `CredentialContext`，避免把“主体拥有的权限”和“本次凭证允许使用的权限”混为一谈。

```go
type Principal struct {
	Type       PrincipalType
	ID         string
	TenantID   string
	Actor      *Principal
	Attributes map[string]any
	Methods    []AuthMethod
	Assurance  int
}
```

典型表达：

```text
普通用户：Subject=user-1001, Actor=nil
纯 M2M：Subject=settlement-service, Actor=nil
服务代表用户：Subject=user-1001, Actor=order-service
管理员 RunAs：Subject=user-1001, Actor=admin-9001
```

`Subject` 是权限计算对象，`Actor` 是实际操作方，两者都必须写入审计日志。

统一授权管线按固定顺序执行：安全上下文有效性、凭证过期、Audience 空约束、凭证 Scope、租户边界、Subject 授权、DelegationID、Actor 授权和约束合并。存在 Actor 时要求 Subject 与 Actor 都允许，且必须携带有效委托标识。

## 7. Session 与 Token

### 7.1 浏览器 Session

浏览器使用：

```text
Secure + HttpOnly + SameSite Cookie
  -> Random Session ID
  -> Server-side Session Store
```

```go
type Session struct {
	ID          string
	Principal   Principal
	TenantID    string
	AppID       string
	Kind        string
	CreatedAt   time.Time
	LastSeenAt  time.Time
	ExpiresAt   time.Time
	AuthVersion int64
}
```

要求：登录后轮换 Session ID、支持立即撤销、空闲过期、绝对过期、用户冻结、Session 数量限制和敏感操作重新认证。

### 7.2 Access Token

Access Token 用于 API、移动端、跨服务和 M2M，建议有效期 5 到 15 分钟。

必须验证：

```text
签名验证 / Token 内省
issuer
audience
subject
client_id
过期时间 / 生效时间
token id
允许的算法
scope
租户 / 应用上下文
```

不将完整角色或长期用户状态固化在 Token 中。

### 7.3 Refresh Token

Refresh Token 只用于明确允许续期的用户客户端。普通 M2M 和 RunAs Token 默认禁止刷新。

要求支持 Refresh Token 轮换、重放检测、客户端绑定和服务端撤销。

## 8. 凭证生命周期配置

### 8.1 分层策略

最终有效期取以下策略的最严格结果：

```text
Platform
  ∩ Tenant
  ∩ Application
  ∩ Authentication Method
  ∩ Subject Override
  ∩ Risk Policy
  ∩ Delegation Remaining Time
```

```go
type CredentialLifetimePolicy struct {
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	MaxSessionTTL      time.Duration
	MaxAccessTokenTTL  time.Duration
	AllowRefresh       bool
	SlidingExpiration  bool
	RequireRecentAuth  time.Duration
}
```

### 8.2 用户级配置

```go
type SubjectCredentialPolicy struct {
	TenantID    string
	AppID       string
	Subject     Subject
	SessionKind string

	SessionTTL     *time.Duration
	IdleTTL        *time.Duration
	AccessTokenTTL *time.Duration
	RefreshTTL     *time.Duration

	MaxActiveSessions *int
	DisabledMethods   []AuthMethod
}
```

`nil` 表示继承。用户配置不能突破平台、租户或应用安全上限。

### 8.3 时间维度

- `Absolute TTL`：无论是否活跃，到期必须重新认证。
- `Idle TTL`：持续无操作后的失效时间。
- `Access Token TTL`：短期 API 凭证有效期。
- `Refresh Token TTL`：可续期的最长周期。

RunAs Session 建议 5 到 30 分钟，RunAs Token 建议 2 到 5 分钟且禁止刷新。

## 9. M2M 认证与授权

### 9.1 Client

```go
type Client struct {
	ID               string
	Name             string
	TenantID         string
	Enabled          bool
	GrantedScopes    []string
	AllowedAudiences []string
	Attributes       map[string]string
}
```

密钥不属于 Client 元数据，应单独保存哈希、私钥公钥关系、密钥版本和过期时间。

### 9.2 Client Credentials

```text
client_secret / private_key_jwt / mTLS
  -> Authorization Server
  -> Short-lived Access Token
  -> Resource Service
```

最终 scope：

```text
EffectiveScopes = GrantedScopes ∩ RequestedScopes
```

批准后的权限再按依赖关系展开。Token audience 必须匹配目标服务。

### 9.3 用户委托调用

用户请求经服务调用下游时，不能直接使用服务自身的高权限 M2M Token。应使用 Token Exchange 或等价机制生成受限 Token：

```json
{
  "sub": "user-1001",
  "act": { "sub": "order-service" },
  "aud": ["payment-service"],
  "scope": "payment:create",
  "exp": 1780000000
}
```

## 10. 权限模型

### 10.1 Capability、Permission 与 API

```text
Capability：权限配置页面中的业务分组
Permission：系统鉴权的最小能力
API：权限点的 HTTP 技术落点
```

```go
type Permission struct {
	Code        string
	Name        string
	Capability  string
	DependsOn   []string
	Description string
}
```

路由只声明权限，不判断角色：

```go
Require("order:cancel")
```

### 10.2 权限依赖

```text
order:cancel -> order:read
invoice:settle -> invoice:read -> account:read
```

数据库保存直接授权，运行缓存保存展开后的有效权限集合。依赖图必须检测循环。

### 10.3 RBAC 与数据权限

RBAC 判断主体是否拥有权限点；资源策略判断权限可以作用于哪些对象。

```text
RBAC：是否拥有 order:read
ABAC：是否可以读取 order/123
```

### 10.4 Resource

不建议仅靠字符串解析统一所有资源。SDK 使用强类型资源，URI 作为序列化格式。

```go
type Resource struct {
	Kind       string
	Namespace  string
	Name       string
	ID         string
	Attributes map[string]string
}
```

示例 URI：

```text
api://tenant/app/orders/{id}
data://tenant/app/orders/123
menu://tenant/app/order/manage
```

### 10.5 决策结果

```go
type Effect string

const (
	EffectAllow  Effect = "allow"
	EffectDeny   Effect = "deny"
	EffectModify Effect = "modify"
)

type Decision struct {
	Effect      Effect
	Reason      string
	Constraints []Constraint
}
```

`Modify` 返回结构化数据约束，例如只能访问本部门订单。SDK 不直接拼接 SQL，由业务仓储层安全应用约束。

## 11. 用户权限与应用权限联合

服务代表用户调用时同时验证用户和应用：

```text
Allow =
  Subject Grant
  AND Actor/App Grant
  AND Credential Scope
  AND Resource Policy
  AND Tenant Boundary
```

纯 M2M 只验证服务主体、scope、audience、资源策略和租户边界。

## 12. 共享应用、共享服务与跨租户

禁止使用能够无条件绕过隔离的“超级租户”。跨租户访问通过显式申请和授权建立。

```go
type AppGrant struct {
	ID string

	ProviderTenantID string
	ProviderAppID    string
	ConsumerTenantID string
	ConsumerAppID    string

	Permissions []string
	Audiences   []string
	ExpiresAt   time.Time
	Status      string
}
```

流程：

```text
Provider 发布共享权限点
  -> Consumer 申请
  -> Provider 审批权限、scope 和有效期
  -> 生成 AppGrant
  -> Consumer 获取指定 audience 的短期 Token
```

每个 Consumer 可以获得不同权限，避免共享应用对所有申请者授予同一权限集合。

## 13. RunAs 与委派

### 13.1 模式

```go
type DelegationMode string

const (
	DelegationImpersonation DelegationMode = "impersonation"
	DelegationRestricted    DelegationMode = "restricted"
)
```

- `Impersonation`：管理员模拟目标用户，适合排障和用户视角查看。
- `Restricted`：只代理明确授权的权限和资源，适合审批代理及服务代表用户调用，建议作为默认模式。

### 13.2 DelegationGrant

```go
type DelegationGrant struct {
	ID       string
	TenantID string
	AppID    string

	ActorType SubjectType
	ActorID   string
	SubjectType SubjectType
	SubjectID   string

	Mode      DelegationMode
	Scopes    []string
	Resources []ResourceSelector

	StartsAt  time.Time
	ExpiresAt time.Time

	RequireMFA      bool
	RequireApproval bool
	ReasonRequired  bool
	Status          string
}
```

RunAs 请求不能只传目标用户 ID，必须匹配有效 DelegationGrant。

### 13.3 有效权限

```text
EffectivePermissions =
  Target Subject Permissions
  ∩ DelegationGrant Scopes
  ∩ Credential Scopes
  ∩ Actor Delegable Permissions
  ∩ Tenant/Application Policy
```

显式拒绝优先。RunAs 始终限制在同一租户；跨租户应用访问必须改用 Provider 与 Consumer 双方显式批准的 AppGrant，不提供跨租户 RunAs 例外。

### 13.4 RunAs Session

```go
type RunAsSession struct {
	ID              string
	ParentSessionID string
	DelegationID    string
	Actor           Subject
	Subject         Subject
	CreatedAt       time.Time
	ExpiresAt       time.Time
}
```

浏览器 RunAs 创建独立的服务端子 Session，退出后恢复父 Session。RunAs Session 不能超过原 Session、DelegationGrant 和平台 RunAs 上限中的最短剩余时间。

### 13.5 审计

每次 RunAs 必须记录：

```text
actor
subject
委托 ID
租户 / 应用
认证方式
权限 / 资源
决策 / 原因
请求 ID / 链路 ID
来源 IP / 用户代理
开始 / 结束时间
```

## 14. 无统一用户中心的单点登录

### 14.1 身份联邦与本地账号

“无统一用户中心”表示没有统一保存所有用户密码、资料和业务权限的中心，但仍需要身份信任协议或轻量身份代理。

```text
外部 IdP
  -> OIDC / SAML
  -> Identity Broker
  -> One-time Authorization Code
  -> Business Application
  -> Local Account Mapping and Local Session
```

身份代理只负责验证外部身份和标准化声明。应用仍保存本地账号、组织、角色、权限和 Session。

### 14.2 FederatedIdentity

```go
type FederatedIdentity struct {
	ID         string
	TenantID   string
	AppID      string
	AccountID  string
	ProviderID string
	Issuer     string
	Subject    string
	Email      string
	Phone      string
	DisplayName string
	Status      string
	LinkedAt    time.Time
	LastLoginAt time.Time
}
```

外部身份唯一键使用 `issuer + subject`，不能只依赖邮箱或手机号。

### 14.3 首次登录供应策略

```go
type ProvisioningMode string

const (
	ProvisioningDisabled ProvisioningMode = "disabled"
	ProvisioningJIT      ProvisioningMode = "jit"
	ProvisioningApproval ProvisioningMode = "approval"
	ProvisioningInvite   ProvisioningMode = "invite"
)
```

- `Disabled`：必须预先绑定本地账号。
- `JIT`：首次登录自动创建本地影子账号。
- `Approval`：首次登录后等待审批。
- `Invite`：只有受邀外部身份可以创建账号。

### 14.4 SSO 流程

推荐 OIDC Authorization Code + PKCE：

```text
应用 A 没有本地会话
  -> Redirect to Broker
  -> Broker authenticates through IdP
  -> Broker issues one-time code
  -> Application backend exchanges code
  -> Map issuer + subject to local Account
  -> Create Application A local server-side Session
```

访问 Application B 时，Broker 可以复用自身登录状态，但 B 仍创建自己的本地 Session。应用之间不共享 Cookie，也不直接把 IdP Token 当作业务 Session。

### 14.5 多 IdP

```go
type IdentityProvider struct {
	ID           string
	TenantID     string
	Kind         string
	Issuer       string
	ClientID     string
	SecretRef    string
	RedirectURIs []string
	ClaimMapping ClaimMapping
	Enabled      bool
}
```

外部 group/role 声明只能作为属性输入，必须经过本地映射策略，不能直接授予高权限角色。

### 14.6 单点登出

支持：

- Local Logout：只撤销当前应用 Session。
- Tenant Logout：撤销同租户相关应用 Session。
- Global Logout：通过 Back-Channel Logout 协调身份代理和 IdP。

第三方 IdP 不一定支持可靠全局登出，系统不能做超出协议能力的保证。

### 14.7 SSO 与 RunAs

SSO 只建立原始操作者身份。完成外部身份到本地账号映射后，RunAs 再基于本地 DelegationGrant 执行：

```text
外部身份
  -> Local Account / Principal
  -> DelegationGrant
  -> RunAs Principal with Subject + Actor
```

RunAs 不继承或转发原始 IdP Refresh Token。

## 15. 错误模型

建议提供可判断的稳定错误：

```text
ErrNoCredentials
ErrInvalidCredentials
ErrExpiredCredentials
ErrCredentialConflict
ErrAudienceMismatch
ErrInsufficientAssurance
ErrScopeNotGranted
ErrTenantBoundary
ErrDelegationNotFound
ErrDelegationExpired
ErrDelegationScopeExceeded
ErrExplicitlyDenied
```

HTTP 层统一映射为 401、403 或适当的业务错误，不向外暴露密钥、账号存在性等敏感细节。

## 16. SDK 包结构

建议逐步演进为：

```text
authz-sdk/
  authn/
    authenticator.go
    manager.go
    principal.go
    policy.go
    errors.go
  authn/session/
    authenticator.go
    store.go
    revocation.go
  authn/token/
    verifier.go
    authenticator.go
  authn/apikey/
    authenticator.go
  authn/federation/
    provider.go
    identity.go
    provisioning.go
  authn/lifetime/
    policy.go
    resolver.go
  authz/
    authorizer.go
    decision.go
    constraint.go
  registry/
    capability.go
    permission.go
    api.go
    metadata.go
  resource/
    resource.go
    selector.go
  m2m/
    client.go
    scopes.go
  delegation/
    grant.go
    evaluator.go
    session.go
  middleware/
    gin/
    nethttp/
  audit/
    event.go
    sink.go
```

## 16.1 轻量开源库选型

本 SDK 的目标是作为可嵌入 Go 服务的认证与授权接入层，不默认依赖 Keycloak、OpenFGA 等独立平台。优先复用职责单一的 Go 库，并通过适配器隔离第三方类型，避免第三方库的数据结构进入 SDK 公共 API。

推荐组合：

| 能力 | 推荐库 | 用途 |
|---|---|---|
| 本地账号认证 | `github.com/aarondl/authboss/v3` | 注册、密码登录、邮箱确认、密码恢复、账号锁定和基础双因素流程 |
| 浏览器 Session | `github.com/alexedwards/scs/v2` | 随机 Session Token、服务端存储、Token 轮换、空闲及绝对超时 |
| JWT/JWK/JWS/JWE | `github.com/lestrrat-go/jwx/v3` | Token 签名、验证、JWK/JWKS、密钥轮换和标准 Claim 处理 |
| 外部 OIDC | `github.com/coreos/go-oidc/v3` | OIDC Discovery、授权码登录、ID Token 和外部身份验证 |
| 社交登录 | `github.com/markbates/goth` | Google、GitHub、Microsoft 等 OAuth Provider 适配 |
| OAuth2/OIDC 发证 | `github.com/ory/fosite` | Authorization Code、PKCE、Client Credentials、Refresh Token 和 OIDC Provider |
| TOTP | `github.com/pquerna/otp` | RFC 6238 TOTP 和 RFC 4226 HOTP |
| WebAuthn | `github.com/go-webauthn/webauthn` | Passkey、无密码认证和 WebAuthn MFA |
| 授权引擎 | `github.com/ory/ladon` | 主体、操作、资源、上下文条件、显式 Allow/Deny 和默认拒绝 |

### 16.1.1 GoTrue 的定位

Supabase Auth（原 GoTrue）实现了用户管理、密码和 Magic Link 登录、第三方登录、Session、JWT、Refresh Token、MFA、SAML 和 OAuth/OIDC Provider，可以显著减少认证服务的开发量。

但 GoTrue 的主要形态是独立 Auth API Server，并非以稳定的可导入 Go SDK 为边界；大量实现位于 `internal` 包，同时依赖自身配置、数据库迁移和 HTTP 路由。因此：

- 如果接受独立认证服务，可以采用 `GoTrue + 本 SDK + Ladon`。
- 如果要求当前项目保持为可嵌入 Go module，不应强行导入或复制整个 GoTrue。
- 可以参考 GoTrue 的 `users`、`identities`、`sessions`、`refresh_tokens`、MFA 和 Refresh Token 重用检测模型。
- Fork GoTrue 意味着需要长期跟随其安全修复，不应把一次性复制代码视为低维护成本方案。

本项目默认采用小型 Go 库组合，而不是直接嵌入 GoTrue。

### 16.1.2 认证组件边界

`Authboss` 可复用本地账号的通用流程，但不能代替统一认证模型。SDK 仍需实现：

- `Principal`、`AuthResult` 和认证三态。
- `Authenticator`、`AuthManager` 与 `First/Any/All` 编排。
- 多凭据冲突、无效凭据禁止降级和认证强度计算。
- 多租户账号隔离、身份绑定、JIT 供应和账号合并规则。

`SCS` 负责 Session 基础机制，SDK 在其外层实现：

- 分层 `LifetimeResolver`。
- 用户级 TTL 和最大活跃 Session 数。
- 全设备注销、风险状态、RunAs Session 和统一撤销。

`jwx` 负责 JOSE 和 Token 密码学操作。`TokenVerifier` 必须额外校验 issuer、audience、subject、tenant、有效期、认证强度和密钥版本，不能只解析 JWT。

`go-oidc` 和 `Goth` 只负责外部身份协议，最终结果统一转换为 `FederatedIdentity`，第三方 Claim 不直接作为本地授权依据。

只有当本系统需要向其他应用签发 OAuth2/OIDC Token 时才引入 `Fosite`；如果系统只验证外部 Token，则使用 `go-oidc` 和 `jwx` 即可。

### 16.1.3 使用 Ladon 作为默认授权引擎

默认授权实现采用 `github.com/ory/ladon`，不采用 Casbin 的位置参数模型，也不把 Warden 作为运行时依赖。Ladon 使用较直观的“主体、操作、资源、上下文、效果”模型：

```text
Subject + Action + Resource + Context -> Allow / Deny
```

Ladon 提供：

- Allow 和 Deny Policy，多个策略匹配时 Deny 优先。
- 无匹配策略时默认拒绝。
- Subject、Action 和 Resource 模式匹配。
- CIDR、字符串、布尔值、主体相等和资源包含等条件。
- 自定义 `Condition`。
- `Manager` 持久化接口和官方内存实现。
- `AuditLogger` 与指标扩展接口。

建议通过独立适配器接入，第三方类型不得进入 SDK 公共 API：

```go
type LadonAuthorizer struct {
	warden ladon.Warden
}

func (a *LadonAuthorizer) Authorize(
	ctx context.Context,
	subject Subject,
	permission string,
	resource Resource,
) (Decision, error) {
	err := a.warden.IsAllowed(ctx, &ladon.Request{
		Subject:  subjectKey(subject),
		Action:   permission,
		Resource: resourceURI(resource),
		Context: ladon.Context{
			"tenant_id":          subject.TenantID,
			"actor":              subject.Actor,
			"subject_attributes": subject.Attributes,
			"resource_attributes": resource.Attributes,
		},
	})
	return mapLadonDecision(err), nil
}
```

Registry、GrantStore 与 Ladon 的职责必须分开：

```text
Registry：声明 Capability、Permission、依赖关系和 API 映射
GrantStore：保存角色、主体授权、应用授权、委派和资源关系
Ladon：执行资源、上下文条件及显式 Allow/Deny 策略
```

Ladon 不提供完整的角色和关系管理，因此 RBAC 由 SDK 的 `GrantStore` 与权限展开逻辑实现。授权时先解析主体的有效权限，再由 Ladon 判断该权限是否可作用于目标资源。权限依赖仍由 Registry 维护，不能在 Ladon Policy 中重复定义依赖图。

#### Ladon 接入边界

1. Ladon 官方主要提供内存 `Manager`；生产环境需要实现本项目自己的 PostgreSQL 或其他持久化适配器。
2. 多租户不是 Ladon 的独立实体模型，所有 Policy、查询和缓存键必须显式包含 `TenantID`，禁止仅依赖调用方约定。
3. Ladon 不提供 Zanzibar 风格 ReBAC。SDK 已由 `relationship` 包提供关系 Schema、Tuple 状态机、Userset 重写、Caveat 求值和外部引擎契约；Ladon 只负责本地策略，不替代关系图求值。
4. Ladon 的核心结果是 Allow/Deny，设计中的 `EffectModify` 和结构化 `Constraints` 仍由 SDK 的约束评估器产生。
5. Ladon Policy 支持正则表达式，但资源匹配应优先使用稳定 URI 和精确前缀，避免不可控的复杂正则和低效数据库查询。
6. `AuditLogger` 只作为观测扩展，强制安全审计必须由 SDK 在最终决策后同步产生，不得依赖可忽略失败的日志回调。
7. 必须覆盖租户越权、Deny 优先、默认拒绝、Policy 冲突、缓存失效、并发更新和持久化故障测试。

### 16.1.3.1 Warden 仅作为实现参考

`github.com/xraph/warden` 不作为默认依赖，其设计可用于参考以下能力：

- 角色、权限、角色继承和资源范围分配的数据模型。
- ReBAC 关系元组、图遍历深度和循环保护。
- PBAC 时间窗口、优先级和 Obligations。
- 按租户和主体划分的缓存键及失效机制。
- PostgreSQL、SQLite、MongoDB Store 的接口拆分。
- 授权检查及角色、权限、关系、策略生命周期 Hook。

参考实现已经落在独立的 `relationship` 稳定接口中，不复制 Forge/Grove 依赖，也不暴露 Warden 的 ID、Store、Policy 或 CheckResult 类型。宿主可以继续使用内置 Snapshot，或通过 `Checker/BatchChecker` 接入 SpiceDB 等外部引擎，而不改变现有 `Authorizer` 公共协议。

### 16.1.4 建议依赖分层

第一阶段只引入：

```text
Authboss + SCS + jwx + Ladon
```

用于本地账号、浏览器 Session、JWT 和 RBAC/ABAC 授权。

第二阶段按实际需求加入：

```text
go-oidc / Goth + Fosite + pquerna/otp + go-webauthn
```

分别覆盖外部身份、OAuth2/OIDC 发证、TOTP 和 Passkey。避免在没有对应业务需求时一次性引入所有依赖。

无论采用哪些库，以下能力仍由本 SDK 实现并保持稳定：

- 统一 Principal、Subject、Actor 和认证结果。
- 认证编排与凭据冲突规则。
- Capability、Permission、API 注册和权限依赖。
- 用户、应用、Credential Scope 和 Delegation Scope 的联合决策。
- Tenant Boundary、AppGrant、DelegationGrant 和 RunAs。
- 生命周期分层策略、稳定错误模型和安全审计事件。
- Gin 和 `net/http` 中间件及第三方库适配边界。

## 17. 现有 SDK 状态

当前已实现：

- Capability、Permission、API、Module 和 Feature 注册；
- 权限依赖、传递闭包、拓扑排序、循环检测和安全撤销计划；
- 稳定元数据导出和并发安全 Registry；
- User、Service、Actor 与统一 Principal；
- Session、Bearer、API Key、mTLS 认证器和 First/Any/All 防降级编排；
- 分层 LifetimeResolver、空闲/绝对过期、认证版本和最大活跃 Session 扩展接口；
- Argon2id 密码、随机盐、Pepper Provider 和重哈希判断；
- API Key、Client Secret 一次性明文与 HMAC 摘要校验；
- 不含私钥的 Keyring 元数据、激活、轮换、退役和撤销状态机；
- Ed25519/EdDSA、RSA/RS256 JWT 签发、验签和 Token 状态校验扩展点；
- 不透明 Refresh Token Family、单次轮换和旧 Token 重用整族撤销；
- Client Credentials 的 Scope 降权、Audience 限制和短期 Token 签发；
- 必须经过 DelegationValidator 的 Token Exchange、Scope 交集和 Actor 保留；
- Tenant、Project、Role、RoleAssignment、Entitlement、Policy 和 ABAC；
- 租户隔离、项目范围、过期授权、角色继承、Deny 优先和 Subject/Actor 权限交集；
- 应用注册、发布、安装、卸载、Scope/Audience 和委托审批状态机；
- OIDC/SAML Federation Provider、ClaimMapping、Issuer+Subject 身份映射以及 JIT/Invite/Approval 供应状态机；
- TOTP 核心验证、Passkey 元数据和 SignCount 防回退、恢复码单次消费与账户恢复状态机；
- Local/Tenant/Global Logout 效果规划以及不支持 IdP Back-Channel 时的部分完成语义；
- `private_key_jwt` 严格验证、EdDSA/RS256 公钥适配和 JTI 重放扩展点；
- Provider-owned ApplicationDefinition、Consumer Installation 和 AppGrant 申请、审批、激活、撤销、过期状态机；
- ReBAC 关系 Schema、Tuple 状态机、Union/Intersection/Exclusion/Computed Userset、Caveat、深度/循环保护和外部关系引擎契约；
- OAuth Client、Consent、Authorization Code 单次消费和 PKCE S256 纯协议核心；
- 统一资源选择器的校验、匹配、包含、交集和 Delegation 适配；
- 数据保留、隐私删除、合规导出和审计聚合纯状态机；
- 设备可信、异常登录和泄漏信号的纯风险决策；
- Signing Key、Pepper 和 Digest Key 的轮换计划、迁移进度及旧材料保留协调；
- `net/http` 与 Gin 的请求提取、认证、授权和上下文适配器。

仍由宿主在生产接入层实现（不进入本纯 SDK）：

- OAuth2/OIDC Authorization、Token、Discovery 和 JWKS HTTP Endpoint；Authorization Code、PKCE、Client 和 Consent 的传输无关核心已由 `oauthflow` 实现；
- OIDC/SAML、社交登录和 Back-Channel Logout 的协议 Endpoint、外部签名验证与网络调用；
- WebAuthn ceremony Challenge 的生成/持久化、设备 UI 和通知流程；
- 数据库、Redis、KMS/HSM/Vault 和 JWKS 发布实现；
- 持久化 Token 撤销、Session Store、审计存储和可观测性；
- 宿主侧审批、风控、隐私工单、导出任务和轮换运营后台。

## 18. 后续演进路线

### 阶段一：宿主基础设施适配

1. 实现账号、凭证、Tenant/App 快照的数据库仓储；
2. 使用事务或 CAS 提交 SDK 返回的新状态和事件；
3. 对接 KMS/HSM/Vault 和公钥解析缓存；
4. 建立限流、风控、审计与监控。

### 阶段二：标准认证协议

1. 将现有 `oauthflow` Authorization Code + PKCE 核心接入宿主 Authorization/Token Endpoint；
2. 实现 OIDC Discovery、JWKS 和标准 HTTP Endpoint；
3. 使用现有 Federation 模型接入外部 OIDC/SAML Provider 的协议适配器；
4. 为现有登出效果实现宿主登录、刷新、撤销和 Back-Channel 协议。

### 阶段三：强认证和账号安全

1. 为现有 TOTP、恢复码和账户恢复状态机接入宿主交互；
2. 为现有 Passkey 元数据状态机接入 WebAuthn ceremony 适配器；
3. 为现有设备可信、异常登录和凭证泄漏决策接入事实采集；
4. 建立管理员解锁和高风险操作运营流程。

### 阶段四：高级授权生产接入

1. 将现有统一资源选择器和结构化约束接入宿主查询、字段脱敏和分页执行层；
2. 为现有跨租户 AppGrant 状态机建设审批运营入口；
3. 持久化现有 RunAs Session，并原子提交完整委托审计事件；
4. 根据规模通过现有 Checker 契约接入独立关系授权引擎。

### 阶段五：运营和合规生产接入

1. 为现有轮换协调状态机接入 KMS/Vault、调度器和运营后台；
2. 将统一审计事件送入宿主存储，并使用现有纯聚合模型生成权限变更和高风险操作报表；
3. 执行现有数据保留、隐私删除和合规导出效果，回传版本化完成证明；
4. 通过压测、故障注入和安全评审验证生产配置。

## 19. 最终安全公式

普通调用：

```text
Allow =
  Authenticated Principal
  AND Subject Permission
  AND Credential Scope
  AND Audience Match
  AND Resource Policy
  AND Tenant Boundary
  AND No Explicit Deny
```

服务代表用户或 RunAs：

```text
Allow =
  Authenticated Actor
  AND Valid Delegation
  AND Subject Permission
  AND Actor/App Permission
  AND Delegation Scope
  AND Credential Scope
  AND Resource Policy
  AND Tenant Boundary
  AND No Explicit Deny
```

这套模型允许身份来自多个系统，同时保证账号、权限、Session、租户边界和审计仍由本地安全域控制。
