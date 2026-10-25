# authz-sdk

> 2026-10-25：IAM 核心闭环已完成。新增身份、应用认证策略、Session 状态机、Delegation/RunAs、Modify 约束、统一审计和稳定错误码。全仓语句覆盖率为 84.4%。详细设计见 [IAM 核心闭环设计与接入](docs/security/iam-core-closure.md)，任务证据见 [IAM 核心闭环任务清单](docs/tasks/iam-core-closure/README.md)。

新增核心包：

- `identity`：Account、IdentityBinding 和密码身份快照投影；
- `authn/session`：不执行持久化的 Session 生命周期状态机；
- `delegation`：审批式 Delegation/RunAs 状态机和校验适配器；
- `audit`：统一、无 Sink 的审计事件信封；
- `sdkerr`：稳定错误码和错误分类；
- `authz`：类型化 Constraints、规范化与 AND 合并。

`authz-sdk` 是一个面向 Go 宿主系统的认证与授权领域 SDK。它提供凭证密码学、认证编排、Token、权限注册、多租户授权、应用安装与委托等模型和状态机，但不启动 HTTP 服务，也不直接访问数据库、Redis、文件系统或远程服务。

完整能力、使用场景和接入示例请阅读：[SDK 功能总览与场景指南](SDK-功能总览与场景指南.md)。

## 设计边界

SDK 负责：

- 密码、API Key、Client Secret 和 Refresh Token 的纯计算与状态转换；
- JWT 签发、验签以及签名密钥元数据轮换；
- Session、Bearer、API Key、mTLS 等认证结果的统一编排；
- 完整安全上下文、凭证 Scope/Audience 交集和增强认证判断；
- Capability、Permission、Module、Feature 和依赖关系注册；
- 租户、项目、角色、授权、ABAC、显式拒绝和委托权限判断；
- Client Credentials、Token Exchange、应用注册和安装状态机；
- Subject/Actor、委托、凭证边界和约束合并的统一安全授权管线；
- `net/http` 与 Gin 的请求适配器。

宿主系统负责：

- HTTP 登录、Token、Refresh、JWKS 等 Endpoint；
- 用户、凭证、状态快照、撤销记录和审计事件的持久化；
- KMS/HSM/Vault、私钥、Pepper 和 HMAC 摘要密钥；
- 事务、乐观锁、限流、防爆破、TLS、CSRF 和 Cookie 策略；
- 将客户端请求转换为 SDK 的命令、`Subject` 和 `Resource`。

## 核心包

| 包 | 能力 |
|---|---|
| 根包 `authz` | Registry、M2M、Token 接口、Token Exchange、通用授权协议 |
| `authn` | Principal、安全上下文、认证器、Session/Bearer/API Key/mTLS、认证编排和 Step-up |
| `authn/lifetime` | 多层凭证与 Token 生命周期策略交集 |
| `credential` | 通用凭证模型和不可变生命周期状态机 |
| `credential/password` | Argon2id、Pepper 和重哈希判断 |
| `credential/apikey` | API Key、Client Secret、HMAC 摘要和接口适配器 |
| `credential/refresh` | Refresh Token Family、单次轮换和重用检测 |
| `keyring` | 不含私钥的签名密钥元数据状态机 |
| `jose` | Ed25519/EdDSA、RSA/RS256 JWT 签发与验签 |
| `tenant` | 多租户、项目、角色、策略、授权计算和状态机 |
| `appreg` | 应用注册、安装、范围和委托状态机 |
| `dep` | DAG、闭包、拓扑排序和安全撤销计划 |
| `authz/ladon` | 可选的 Ladon 本地授权适配器 |
| `middleware/httpauth` | `net/http` 请求提取、认证和授权适配器 |
| `middleware/gin` | Gin 薄适配器 |
| 根包 `AuthorizationPipeline` | 凭证 Scope、租户、Subject、Actor 和委托交集 |

## 快速示例：声明权限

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
	authz.Subject{Type: authz.SubjectUser, ID: "alice", TenantID: "acme"},
	"order:read",
	authz.Resource{Type: "order", ID: "o-1", TenantID: "acme"},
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

## 文档索引

- [SDK 功能总览与场景指南](SDK-功能总览与场景指南.md)
- [IAM 与 Authz SDK 设计方案](IAM-SDK-设计方案.md)
- [租户授权集成功能审查](FUNCTIONAL_REVIEW.md)
- [凭证与 Token 总体架构](docs/security/architecture.md)
- [凭证设计](docs/security/credentials.md)
- [签名密钥与 JWT](docs/security/keys-and-jwt.md)
- [宿主接入指南](docs/security/host-integration.md)
- [凭证与 Token 实现审查](docs/security/implementation-review.md)
- [凭证与 Token 任务清单](docs/tasks/credential-token/README.md)
- [安全上下文与增强认证设计](docs/security/step-up-and-security-context.md)
- [安全上下文与增强认证任务清单](docs/tasks/security-context-step-up/README.md)

## 验证

```powershell
gofmt -w .
go test ./...
go test -race ./...
go vet ./...
go test '-coverprofile=coverage.out' ./...
```

最近一次全仓语句覆盖率为 84.3%。
