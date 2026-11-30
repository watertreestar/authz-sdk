# authz-sdk

[![Verify](https://github.com/watertreestar/authz-sdk/actions/workflows/verify.yml/badge.svg)](https://github.com/watertreestar/authz-sdk/actions/workflows/verify.yml)
[![Cross-Platform](https://github.com/watertreestar/authz-sdk/actions/workflows/cross-platform.yml/badge.svg)](https://github.com/watertreestar/authz-sdk/actions/workflows/cross-platform.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/watertreestar/authz-sdk.svg)](https://pkg.go.dev/github.com/watertreestar/authz-sdk)
[![Go Version](https://img.shields.io/github/go-mod/go-version/watertreestar/authz-sdk)](https://github.com/watertreestar/authz-sdk/blob/main/go.mod)
[![Release](https://img.shields.io/github/v/release/watertreestar/authz-sdk?sort=semver)](https://github.com/watertreestar/authz-sdk/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/watertreestar/authz-sdk)](https://goreportcard.com/report/github.com/watertreestar/authz-sdk)

> 2026-10-30：IAM SDK 已完成 P0/P1/P2 二次复审复验。当前包括 OAuth 真实 AuthTime/AMR/Assurance、Public/Confidential Refresh 绑定、HTTP HMAC 真实请求签名、Cookie/CSRF、防撤销绕过的 AppGrant Token、组合授权管线、主体生命周期策略与可回滚的 Gin 路由权限注册。证据见 [二次复审审计](docs/review/IAM-SDK-设计方案二次复审审计.md) 和 [修复任务](docs/tasks/iam-design-reconciliation/IAM设计复审修复任务.md)。

主要领域包：

- `identity`：Account、IdentityBinding 和密码身份快照投影；
- `authn/session`：不执行持久化的 Session 生命周期状态机；
- `delegation`：审批式 Delegation/RunAs 状态机和校验适配器；
- `audit`：统一、无 Sink 的审计事件信封；
- `sdkerr`：稳定错误码和错误分类；
- `authz`：类型化 Constraints、规范化与 AND 合并。
- `oauthflow`：OAuth Client、Consent、Authorization Code 和 PKCE S256 纯协议核心；
- `oidc`：Discovery、ID Token 意图投影、UserInfo、RP-Initiated Logout、撤销与内省的传输无关核心；
- `authn`：HMAC、OIDC Callback、TOTP、WebAuthn、短信等可信认证适配器；
- `federation`：OIDC/SAML 信任证据、身份供应、账号链接与合并；可选 [`federation/oidcclient`](federation/oidcclient/README.md) 提供外部 OIDC 网络兼容适配；
- `mfa`、`recovery`：TOTP/Passkey 注册证明、恢复码和账户恢复证明闭环；
- `resource`：统一资源选择器、类型化 Predicate、匹配、包含和交集；
- `relationship`：ReBAC Schema、Tuple、Userset Rewrite、Caveat 和证明路径；
- `compliance`：数据保留、隐私删除、合规导出和审计聚合。

`authz-sdk` 是一个面向 Go 宿主系统的认证与授权领域 SDK。它提供凭证密码学、认证编排、Token、权限注册、多租户授权、应用安装与委托等模型和状态机，但不启动 HTTP 服务，也不直接访问数据库、Redis、文件系统或远程服务。

完整能力、使用场景和接入示例请阅读：[SDK 功能总览与场景指南](SDK-功能总览与场景指南.md)。OIDC 的支持子集、可信接口契约和宿主接入边界见 [OIDC 协议核心](docs/security/OIDC协议核心与宿主集成.md)。

## 安装

Go 根模块为 `github.com/watertreestar/authz-sdk`，仓库地址为 [watertreestar/authz-sdk](https://github.com/watertreestar/authz-sdk)。根模块仅依赖 Go 标准库与 `golang.org/x/crypto`（不引入 Gin、chi、Ladon 或外部 OIDC 客户端依赖）：

```bash
go get github.com/watertreestar/authz-sdk@v0.1.1
```

按需引入可选适配子模块（各自拥有独立 `go.mod`）：

| 子模块 | 用途 |
|---|---|
| `github.com/watertreestar/authz-sdk/middleware/gin` | Gin 路由与认证/授权/CSRF 适配 |
| `github.com/watertreestar/authz-sdk/middleware/chi` | chi 声明式路由适配 |
| `github.com/watertreestar/authz-sdk/authz/ladon` | Ladon 本地授权适配器 |
| `github.com/watertreestar/authz-sdk/federation/oidcclient` | 外部 OIDC/OAuth2 网络客户端适配 |
| `github.com/watertreestar/authz-sdk/example` | 本地示例与端到端参考模块（不建议作为库依赖引入） |

发布正式版本时，必须采用**两步法**同步发布根模块与子模块（因为 Go 工具链会忽略非主模块中的 `replace`，不得带着 `v0.0.0` 或本地 `replace` 直接打子模块 Tag）：

1. 先为根模块打 Tag 并推送（例如 `v0.1.0`）；
2. 再将依赖根模块的子模块 `go.mod`（`middleware/gin/go.mod`、`middleware/chi/go.mod`、`authz/ladon/go.mod`）中的 `require github.com/watertreestar/authz-sdk` 更新为 `v0.1.0`，**并删除其中的 `replace github.com/watertreestar/authz-sdk => ../..`**，分别执行 `go mod tidy` 提交后，再打并推送各子模块 Tag（例如 `middleware/gin/v0.1.0`、`middleware/chi/v0.1.0`、`authz/ladon/v0.1.0`、`federation/oidcclient/v0.1.0`；其中 `federation/oidcclient` 不依赖根模块）。

在主分支日常开发与 CI 验证阶段，依赖根模块的子模块保留本地 `replace => ../..` 以便离线和 PR 联调，发布提交中按上述两步法移除。

根包名为 `authz`：

```go
import authz "github.com/watertreestar/authz-sdk"
```

若仓库为私有，使用方需先为 Git 配置有权访问该仓库的凭据，并将模块路径加入自己的 `GOPRIVATE`，保留已有配置。`GOPRIVATE` 控制模块代理和校验服务的使用，不授予仓库访问权限。

## 设计边界

SDK 负责：

- 密码、API Key、Client Secret 和 Refresh Token 的纯计算与状态转换；
- JWT/独立 OIDC ID Token 签发验签、公钥 JWK/JWKS 编解码及签名密钥元数据轮换；
- OIDC Discovery 元数据、UserInfo scope 过滤、退出规划和撤销/内省接口编排；
- Session、Bearer、API Key、mTLS 等认证结果的统一编排；
- 完整安全上下文、凭证 Scope/Audience 交集和增强认证判断；
- Capability、Permission、Module、Feature 和依赖关系注册；
- 租户、项目、角色、授权、ABAC、显式拒绝和委托权限判断；
- Client Credentials、Token Exchange、应用注册和安装状态机；
- OAuth Client、Consent、Authorization Code 单次消费和 PKCE S256 校验；
- OIDC/SAML 信任元数据与验证证据复核、账号供应、链接和合并效果；
- TOTP/Passkey 注册证明、恢复码和账户恢复凭证替换证明；
- 统一资源选择器、ReBAC 关系求值和合规工作流；
- Subject/Actor、委托、凭证边界和约束合并的统一安全授权管线；
- Relationship Checker、Resource Selector 与 RBAC/ABAC 的 AND 组合；
- Session Cookie Policy、CSRF 校验以及 `net/http`/Gin 请求适配器；
- Active AppGrant 约束的短期 Token 签发与状态复核。

宿主系统负责：

- HTTP 登录、Authorization、Token、Refresh、Discovery、SAML 和 JWKS 等 Endpoint；
- 用户、凭证、状态快照、撤销记录和审计事件的持久化；
- KMS/HSM/Vault、私钥、Pepper 和 HMAC 摘要密钥；
- 事务、乐观锁、限流、防爆破、TLS、可信代理边界、Session/CSRF Token 生成与保存；
- 将客户端请求转换为 SDK 的命令、`Subject` 和 `Resource`。

## 当前 API 契约

身份、资源和决策仅使用 `authn.Principal`、`resource.Resource`、`authorization.Decision`（`github.com/watertreestar/authz-sdk/authz`）。完整契约与导入示例见 [无兼容层 API 契约](docs/security/无兼容层API契约.md)。认证强度和方法仅来自 Evidence；凭证边界零值拒绝空集合，不自动接受旧格式。

## 核心包

| 包 | 能力 |
|---|---|
| 根包 `authz` | Registry、M2M、Token 接口、Token Exchange、通用授权协议、[组合与批量鉴权](docs/security/组合与批量鉴权.md) |
| `authn` | Principal、安全上下文、Session/Bearer/API Key/mTLS/HMAC/OIDC/TOTP/WebAuthn/SMS 认证器、认证编排和 Step-up |
| `accountsystem` | 用户端/管理端等多账号体系、内部身份隔离、独立认证/授权入口；[接入文档](docs/security/多账号体系.md) |
| `security` | 统一装配、Public/Optional/Require/Anonymous/Shared/Embedded 路由策略、组合鉴权与 Safe 场景；[接入文档](docs/security/统一装配与声明式路由安全.md) |
| `authn/lifetime` | 多层凭证与 Token 生命周期策略交集、SubjectCredentialPolicy、Remember Me 固定期限选择 |
| `loginflow` | 原子登录/刷新/撤销、账号体系绑定的 Service、终端查询与退出其他设备；[接入文档](docs/security/会话管理终端查询与记住我.md) |
| `restriction` | 按应用/业务/等级封禁、定时解除、Subject/Actor 授权装饰器；[接入文档](docs/security/业务应用与等级封禁.md) |
| `safewindow` | 按场景的二次验证窗口、OpenSafe/CheckSafe/CloseSafe、真实证明与会话绑定；[接入文档](docs/security/场景化二次验证窗口.md) |
| `ticket` | 通用一次性业务票据、精确用途/资源绑定、原子消费和撤销；[接入文档](docs/security/通用业务票据.md) |
| `embedded` | 应用资格与资源范围检查、一次性启动码、短时嵌入授权、逐请求校验及撤销；[协议](docs/security/受限嵌入票据协议.md) |
| `sharing` | 匿名公开视图、默认只读、长期分享密钥及缩权短凭据、暂停/恢复/轮换/撤销；[接入文档](docs/security/匿名访问公开发布与长期分享凭据.md) |
| `trusteddevice` | 新鲜二次验证登记、设备凭据校验、秘密隔离的列表与撤销、风险信号；[接入文档](docs/security/可信设备.md) |
| `events` | 已提交 Outbox 订阅、过滤、持久回执、租约和重试；[接入文档](docs/security/已提交事件订阅.md) |
| `credential` | 通用凭证模型和不可变生命周期状态机 |
| `credential/password` | Argon2id、Pepper 和重哈希判断 |
| `credential/apikey` | API Key、Client Secret、HMAC 摘要和接口适配器 |
| `credential/refresh` | Refresh Token Family、单次轮换和重用检测 |
| `keyring` | 不含私钥的签名密钥元数据状态机 |
| `jose` | Ed25519/EdDSA、RSA/RS256 JWT、独立 ID Token、公钥 JWK/JWKS |
| `tenant` | 多租户、项目、角色、策略、授权计算和状态机 |
| `signet` | 管理授权边界、角色/分配变更分析、继承影响与提交重检查；[使用文档](docs/security/管理授权与角色成员权限.md) |
| `appreg` | 应用注册、安装、范围、委托和 AppGrant 约束发证 |
| `identity` | Account、IdentityBinding、密码身份投影和生命周期状态机 |
| `authn/session` | Session 创建、轮换、撤销和效果应用纯状态机 |
| `delegation` | Delegation、RunAs、资源范围和逐请求校验 |
| `oauthflow` | Client、Consent、Authorization Code、PKCE 和 TokenIssueIntent |
| `oidc` | Discovery、ID Token 投影、UserInfo、退出、RFC 7009/7662 核心 |
| `federation` | OIDC/SAML 信任、ClaimMapping、供应、账号链接与合并 |
| `mfa`、`recovery` | TOTP/Passkey、恢复码和账户恢复证明状态机 |
| `resource` | 统一 Selector、类型化 Predicate、Match/Contains/Intersect |
| `relationship` | ReBAC Schema、Tuple 状态机、Rewrite、Caveat 和外部 Checker 契约 |
| `compliance` | Retention、隐私删除、合规导出和审计聚合 |
| `audit`、`sdkerr` | 统一审计事件、稳定错误码和错误分类 |
| `dep` | DAG、闭包、拓扑排序和安全撤销计划 |
| `authz/ladon` | 可选的 Ladon 本地授权适配器 |
| `middleware/httpauth` | `net/http` 请求提取、认证、授权、Cookie Policy 和 CSRF 适配器 |
| `middleware/gin` | Gin 认证/授权/CSRF 适配器和权限路由注册器 |
| `middleware/chi` | chi 声明式路由适配，与 HTTP/Gin 共享安全策略及路径参数访问 |
| 根包 `AuthorizationPipeline` | 凭证 Scope、租户、Subject/Actor、委托、Selector、ReBAC 和 Constraint 交集 |

## 快速示例：声明权限

HTTP 服务可从 [统一装配与三框架路由接入](docs/security/统一装配与声明式路由安全.md) 开始。被外部页面嵌入时，参见 [访问方式选型](docs/security/外部嵌入访问方式选型.md)：免登录仪表盘及无需外部后端的 iframe 使用 [公开发布与分享](docs/security/匿名访问公开发布与长期分享凭据.md) 和 [接入示例](example/sharing/README.md)；需要验证外部应用的场景使用 [受限嵌入协议](docs/security/受限嵌入票据协议.md) 与 [iframe 握手示例](example/embedded/README.md)。权限来源与申请过程见 [权限授予案例](docs/security/嵌入与分享权限申请和授予.md)。

```go
registry := authz.NewRegistry()

_ = registry.RegisterCapability(authz.Capability{
	Code: "order.manage",
	Name: "订单管理",
})

_ = registry.RegisterPermission(authz.Permission{
	Code:       "order:read",
	Name:       "读取订单",
	Capability: "order.manage",
})

_ = registry.RegisterPermission(authz.Permission{
	Code:       "order:cancel",
	Name:       "取消订单",
	Capability: "order.manage",
	DependsOn:  []string{"order:read"},
})
```

`registry.Metadata()` 返回稳定排序的元数据；`registry.Expand("order:cancel")` 返回目标权限和全部传递依赖。

## 快速示例：多租户授权

```go
machine, _ := tenant.NewMachine(registry)
state := tenant.State{}

state, events, err := machine.CreateTenant(state, tenant.Tenant{
	ID: "acme",
	Name: "ACME",
}, "platform-admin")

evaluator, _ := tenant.NewEvaluator(registry)
decision, err := evaluator.Authorize(
	state,
	authn.Principal{Type: authn.PrincipalUser, ID: "alice", TenantID: "acme"},
	"order:read",
	resource.Resource{Kind: "order", ID: "o-1", TenantID: "acme"},
)

// state 和 events 是否持久化、如何原子提交，由宿主决定。
_, _, _ = events, decision, err
```

## 快速示例：JWT

```go
issuer, err := jose.NewIssuer(jose.IssuerConfig{
	Issuer:      "https://identity.example",
	Algorithm:   keyring.AlgorithmEdDSA,
	Keys:        mySigningKeyProvider,
	MaxTokenTTL: 15 * time.Minute,
})

verifier, err := jose.NewVerifier(jose.VerifierConfig{
	Issuer:            "https://identity.example",
	AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA},
	Keys:              myVerificationKeyResolver,
	MaxTokenTTL:       15 * time.Minute,
})
```

`issuer` 可传入 `NewClientCredentialsService` 和 `NewTokenExchangeService`；`verifier` 可直接作为根包 `TokenVerifier`，也可通过 `NewTokenAuthnAdapter` 接入 `authn.Manager`。

JWT 默认只支持非对称 EdDSA 和 RS256，不实现或接受 `none`、HS256 和算法自动降级。

## 移动端严格登录生命周期

需要空闲超时、立即踢下线或多端限额时，不应只使用上面的离线 JWT 配置。启用 `RequireUserSession` 与权威 `LifecycleResolver`，通过 `loginflow` 的登录、Public Client 刷新、撤销和条件 Touch 计划接入宿主原子事务。SDK 不提供生产仓储或自动注册 Endpoint。

完整内存集成旅程：`go test -count=1 ./loginflow -run TestMobileLifecycleIntegration -v`。它使用真实 JWT，但不是网络 E2E。Confidential Client 刷新、Refresh 内省和直接 OAuth Code 原子建链见 [适配接入](loginflow/ADAPTERS.md)。接入入口见 [loginflow](loginflow/README.md)，上线与迁移见 [发布检查](loginflow/RELEASE.md)。

## 多账号体系

`accountsystem` 支持同一应用中的 `user`、`admin`、`merchant` 等账号体系。每个体系配置独立认证器和授权管线；同名本地账号通过规范内部身份 ID 区分，复用现有 Session、JWT、Refresh 和撤销流程。`System` 可直接传入 HTTP/Gin 认证中间件，并用于应用服务授权。浏览器可使用不同 Cookie 名同时登录；账号体系名称本身不授予角色权限。见 [多账号接入与迁移](docs/security/多账号体系.md)。

## 文档索引

- [SDK 功能总览与场景指南](SDK-功能总览与场景指南.md)
- [会话管理、终端查询与 Remember Me](docs/security/会话管理终端查询与记住我.md)
- [按业务、应用和等级封禁](docs/security/业务应用与等级封禁.md)
- [组合与批量鉴权](docs/security/组合与批量鉴权.md)
- [场景化二次验证窗口](docs/security/场景化二次验证窗口.md)
- [通用业务票据](docs/security/通用业务票据.md)
- [受限嵌入票据协议 v1](docs/security/受限嵌入票据协议.md)
- [匿名公开页面与长期分享凭据](docs/security/匿名访问公开发布与长期分享凭据.md)
- [嵌入与分享：权限申请和授予](docs/security/嵌入与分享权限申请和授予.md)
- [可信设备](docs/security/可信设备.md)
- [事件订阅](docs/security/已提交事件订阅.md)
- [IAM 与 Authz SDK 设计方案](IAM-SDK-设计方案.md)
- [租户授权集成功能审查](FUNCTIONAL_REVIEW.md)
- [凭证与 Token 总体架构](docs/security/凭证与令牌总体架构.md)
- [凭证设计](docs/security/凭证设计.md)
- [签名密钥与 JWT](docs/security/签名密钥与JWT.md)
- [宿主接入指南](docs/security/宿主接入指南.md)
- [移动端生命周期实现任务](docs/tasks/mobile-session-lifecycle/移动端登录生命周期实施任务.md)
- [移动端迁移与发布检查](loginflow/RELEASE.md)
- [凭证与 Token 实现审查](docs/security/凭证与令牌实现审查.md)
- [凭证与 Token 任务清单](docs/tasks/credential-token/凭证与令牌实现任务.md)
- [安全上下文与增强认证设计](docs/security/安全上下文与增强认证设计.md)
- [安全上下文与增强认证任务清单](docs/tasks/security-context-step-up/安全上下文与增强认证任务清单.md)
- [IAM SDK 最终闭环说明](docs/security/IAM最终闭环说明.md)
- [IAM SDK 剩余差异实施清单](docs/review/IAM-SDK-设计方案剩余差异实施清单.md)
- [安全边界复审与修复验收](docs/review/安全边界复审与修复验收.md)

## 验证

```powershell
gofmt -w .
foreach ($dir in '.', 'middleware/gin', 'middleware/chi', 'authz/ladon', 'federation/oidcclient', 'example') {
    Push-Location $dir
    go mod verify; go vet ./...; go test -race ./...
    Pop-Location
}
go test '-coverprofile=coverage.out' ./...
```

当前覆盖率以 CI 的 Coverage summary 和 coverage artifact 为准；本地执行 `go tool cover -func=coverage.out` 查看，避免手工数字与代码漂移。

安全迁移：`AuthorizationPipeline.Authorize` 已删除，管线仅实现 `SecurityAuthorizer`，必须调用 `AuthorizeSecurity` 或 `RequireSecurity` / `RequireSecurityWithConstraints`；HTTP 安全路由必须接收可信认证结果的完整 `SecurityContext`，已删除 Principal-only 中间件与上下文 API。详见[宿主接入指南](docs/security/宿主接入指南.md)。

依赖最低 Go 版本为 1.26（由 `golang.org/x/crypto` 决定；`go.mod` 不再硬编码 `toolchain` 补丁指令，避免强迫宿主环境下载特定小版本工具链）；生产构建建议使用受支持且已修复安全公告的 Go 1.26.x 最新补丁版本。统一模型见 [无兼容层 API 契约](docs/security/无兼容层API契约.md)。module 地址为 `github.com/watertreestar/authz-sdk`；稳定版本与后续主版本策略见 [发布前检查清单](docs/review/发布前检查清单.md)。
