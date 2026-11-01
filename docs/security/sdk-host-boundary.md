# SDK 与宿主职责边界

## 1. 文档目的

本文定义 `authz-sdk` 与宿主系统的长期产品边界，并把早期评审中列出的 12 项“未完善功能”重新分类。后续设计、实现和代码评审应以本文为基线，避免把基础设施、HTTP 服务或产品 UI 误加入 SDK，也避免因“由宿主负责”而遗漏必要的安全接口和失败关闭规则。

本文中的“宿主”是集成 SDK 的认证服务、API 网关、业务服务或 IAM 应用。

## 2. 总体定位

`authz-sdk` 是认证与授权领域 SDK，不是独立 IAM 服务。

```text
客户端
  -> 宿主 HTTP/RPC/消息入口
  -> 宿主加载状态、密钥引用和外部事实
  -> authz-sdk 执行验证、纯计算或状态转换
  -> SDK 返回新状态、Decision、Effects 和 Audit Events
  -> 宿主原子提交并执行外部效果
```

### 2.1 SDK 实现

SDK可以实现：

- 领域模型和稳定错误契约；
- 密码学计算以及签名、摘要和验证规则；
- 认证、授权、OAuth、Session、MFA、Delegation 等状态机；
- Scope、Audience、Tenant、Subject、Actor、Selector、ReBAC 和 Constraint 的组合决策；
- 安全策略、状态转换、Effect、Proof 和审计事件；
- 不依赖外部基础设施的序列化、规范化和校验；
- 基于标准 `net/http` 的请求提取、中间件、Cookie 构造和错误映射；
- 宿主实现 Provider 后可以复用的接口适配器；
- 测试 Fake、契约测试辅助和纯内存示例，但必须明确禁止生产使用。

### 2.2 SDK 定义、宿主实现

涉及外部状态或外部系统时，SDK可以定义最小安全接口，宿主负责实现：

- Snapshot 加载和 CAS 提交；
- Replay、Nonce、JTI 原子占用；
- 密钥、Secret、Pepper 和公钥解析；
- Token、Session、凭证和授权状态查询；
- CSRF Token、WebAuthn Ceremony、OIDC/SAML 断言的外部验证；
- Constraint/EnforcementPlan 的业务数据层执行；
- 审计事件、Effect 和外部操作的可靠执行。

接口必须表达安全语义，不能只暴露容易产生竞态的 CRUD。例如 Replay 接口应表达“原子检查并占用”，不能拆成 `Exists` 和 `Put`。

### 2.3 明确由宿主负责

宿主负责：

- 数据库、Redis、对象存储和文件系统；
- 数据库事务、CAS、Outbox、消息队列和幂等消费者；
- HTTP Endpoint、路由、服务启动、监听端口和响应页面；
- KMS/HSM/Vault 连接和真实私密材料；
- TLS、负载均衡器、WAF、可信代理和网络策略；
- 邮件、短信、Push、CAPTCHA 和设备交互；
- 在线限流、防爆破、异常检测和运营策略；
- SQL/ORM/Repository 查询执行；
- 审计落库、检索、告警和报表展示；
- 部署、监控、备份、容灾和多节点故障恢复。

### 2.4 SDK 禁止事项

核心 SDK 不得：

- 拥有或选择数据库、Redis、文件系统或远程存储；
- 内置 SQL Schema、数据库 Migration 或生产仓储实现；
- 启动 HTTP Server、监听端口或注册固定业务 Endpoint；
- 保存私钥、Pepper、Client Secret、密码、Refresh Token 或 Session Cookie 明文；
- 默认信任 `Forwarded`、`X-Forwarded-*` 或其他代理输入；
- 在核心状态机中直接发送网络请求、邮件、短信或消息；
- 拼接业务 SQL 或依赖具体 ORM；
- 提供产品管理后台或终端 UI；
- 用进程内 Map 冒充生产多节点 Replay、Session 或撤销存储。

## 3. 统一调用与提交模式

可变领域统一遵循：

```text
宿主加载 State + ExpectedVersion
  -> SDK 执行命令
  -> Transition {
       NextState,
       Effects,
       AuditEvents
     }
  -> 宿主比较 ExpectedVersion
  -> 原子保存 NextState + AuditEvents/Outbox
  -> 宿主幂等执行 Effects
  -> 必要时向 SDK 回传版本化 Proof
```

SDK返回成功只表示计算和状态转换合法，不表示状态已经持久化或外部效果已经执行。宿主事务提交成功后，转换才真正生效。

## 4. 十二项职责重新分类

### 4.1 Snapshot 仓储、迁移与版本兼容

**分类：SDK定义状态和版本契约；宿主实现存储。**

SDK应提供：

- 状态自身的业务 `Version`；
- Snapshot `SchemaVersion` 或等价格式版本；
- Snapshot 结构校验函数；
- 未知版本失败关闭规则；
- 纯函数迁移接口或迁移约定；
- CAS 冲突的稳定错误类型；
- Snapshot 与事件必须原子提交的契约说明。

宿主负责：

- 数据表、文档或事件存储结构；
- 序列化格式选择；
- 数据库 Migration；
- Snapshot 加载、保存、备份和恢复；
- 旧数据迁移任务。

SDK不得引入 `database/sql` Driver、ORM、数据库连接池或生产仓储实现。

后续实现候选：统一 `SnapshotEnvelope`、SchemaVersion 规则和 Snapshot Validator。

### 4.2 JTI、Nonce 与 Replay 状态

**分类：SDK定义原子安全接口；宿主实现共享状态。**

推荐语义：

```go
type ReplayProtector interface {
	Reserve(ctx context.Context, namespace, key string, expiresAt time.Time) (bool, error)
}
```

接口要求：

- 原子检查并占用；
- 已占用返回明确的 Replay 结果；
- 存储故障失败关闭；
- 保留时间包含允许的 Clock Skew；
- 多节点共享同一事实来源；
- 不允许 `Exists` 后再 `Put` 的竞态实现。

适用范围包括 `private_key_jwt` 的 `jti`、HMAC Nonce、OAuth State/Nonce、WebAuthn Challenge 和一次性验证码。

宿主可使用 Redis、数据库或专用安全服务，SDK不提供生产实现。

实施状态：已统一 `replay.Protector`，并通过 `challenge.Ticket/Proof/ReplayConsumer` 覆盖 OAuth State、OIDC Nonce、SAML Request、WebAuthn Challenge 和一次性验证码的原子消费边界。

### 4.3 事务、CAS、Outbox 与幂等效果

**分类：SDK定义 Transition/Effect 契约；宿主实现事务。**

SDK应提供：

- `ExpectedVersion`；
- 新状态、Effect、Audit Event 的完整提交单元；
- 稳定 Effect ID、Aggregate ID、State Version 和幂等键；
- Effect 执行证明与确认状态；
- CAS 冲突和 Proof 失效错误。

宿主负责：

- 开启和提交事务；
- 原子保存 Snapshot 与 Outbox；
- 处理 CAS 冲突和重新加载；
- 幂等消费、重试和死信；
- 跨聚合协调。

SDK不抽象通用 `Begin/Commit/Rollback`，避免把 SQL 事务模型强加给其他存储。

后续实现候选：统一 Transition 元数据和 Effect 幂等规范，不实现 Outbox。

### 4.4 HTTP、OAuth、OIDC、SAML 与 JWKS

**分类：SDK实现纯协议核心和 `net/http` 适配；宿主提供 Endpoint。**

SDK可以提供：

- 类型化请求、响应和协议错误；
- 参数解析和严格校验；
- Header、Cookie、Bearer、mTLS、HMAC 提取；
- `func(http.Handler) http.Handler` 中间件；
- `http.Handler` 适配接口；
- Cookie、Cache-Control 和安全响应头辅助；
- OAuth/OIDC/SAML/JWKS 所需的纯数据投影。

宿主负责：

- `/login`、`/authorize`、`/token`、`/refresh`、`/logout`；
- Discovery、JWKS 和 SAML Endpoint；
- 路由、页面、Consent 交互和响应模板；
- 服务启动、端口和 TLS。

SDK不得启动 Server 或绑定固定 URL。`net/http` 适配器不等于 SDK拥有 HTTP 服务层。

实施状态：已提供 OAuth/OIDC 严格 Decoder/Writer、JWKS Writer 和 SAML HTTP Binding Decoder；不提供完整 Endpoint。

### 4.5 邮件、短信、Push 与 WebAuthn Ceremony

**分类：SDK实现状态机和验证证明契约；宿主完成交互与外部调用。**

SDK应提供：

- MFA Enrollment、Challenge、Proof、过期和重放模型；
- TOTP 纯算法验证；
- WebAuthn 注册/认证结果状态转换；
- `ProofVerifier`、Challenge Consumer 等接口；
- VerifiedProof 的时效、Provider、Assurance 和 VerificationID 校验。

宿主负责：

- 邮件、短信和 Push 发送；
- WebAuthn Challenge 生成、保存和原子消费；
- Origin、RP ID Hash、签名和 Attestation 验证；
- 浏览器、移动端和设备 UI。

SDK不得集成具体短信、邮件、Push 或 WebAuthn SaaS 厂商。

实施状态：已统一一次性 Challenge 消费和版本化 Proof，并强制绑定认证与 Federation 验证结果；未增加 Sender 或 Ceremony 实现。

### 4.6 KMS、HSM、Vault 与密钥轮换

**分类：SDK定义 Provider 和轮换状态机；宿主连接密钥设施。**

SDK应提供：

- `SigningKeyProvider`、`VerificationKeyResolver`、Digest/Pepper Provider；
- 密钥元数据和时间窗口；
- Prepare、Activate、Retire、EmergencyRevoke 等轮换 Effect；
- 密钥类型、算法和用途校验；
- 版本化执行 Proof。

宿主负责：

- KMS/HSM/Vault API 调用；
- 私钥生成、保存、授权和删除；
- 轮换任务调度；
- 公钥发布和缓存失效。

SDK不得保存私钥或依赖具体云厂商 SDK。具体 Provider 可以作为独立扩展模块或宿主代码存在。

实施状态：已增加版本化 Provider 能力声明、Rotation Effect 元数据和执行 Proof；未增加厂商实现。

### 4.7 限流、防爆破、账号锁定与风险

**分类：SDK实现风险纯计算和状态转换；宿主实现在线计数与拦截。**

SDK可以提供：

- 风险信号和策略模型；
- Allow、Challenge、Block 决策；
- 登录失败、锁定、解锁状态转换；
- Step-up 要求；
- Attempt Guard 接口和审计事件。

宿主负责：

- IP、账号、设备和 Client 维度计数；
- 滑动窗口、Token Bucket 和 Redis Lua；
- WAF、CDN、防机器人和 CAPTCHA；
- 设备指纹与威胁情报。

SDK不提供分布式限流存储或网络封禁实现。

后续实现候选：定义统一 AttemptGuard/AttemptResult 契约，并与 `risk.Decision` 对齐。

### 4.8 TLS、可信代理与请求元数据

**分类：SDK提供安全解析接口；宿主负责网络信任边界。**

SDK可以提供：

- `RequestMetadataResolver`；
- `ExternalOriginResolver`；
- Origin、Host、Scheme、Client IP 和 Request ID 的规范化；
- 默认不信任转发头的规则；
- Cookie、CSRF、HMAC 所需的 `net/http` 校验。

宿主负责：

- TLS 终止；
- 证书和 Cipher 配置；
- 负载均衡器、Ingress 和可信代理网段；
- 验证直接上游后解析 `Forwarded`/`X-Forwarded-*`。

SDK不得默认信任任何代理 Header，也不加载 TLS 证书。

当前 `ExternalOriginResolver` 已用于 CSRF；后续可评估是否统一为通用请求元数据接口。

### 4.9 审计落库、检索、告警与报表

**分类：SDK定义事件和纯聚合；宿主实现可靠交付与展示。**

SDK应提供：

- 统一 Audit Event 信封；
- Category、Action、Outcome、Code 和资源引用；
- 敏感字段禁止规则；
- Event Schema Version；
- 事件校验和合规聚合纯函数。

状态机应返回事件，不应在核心路径同步调用 Audit Sink，否则无法与 Snapshot 事务保持原子性。

宿主负责：

- Snapshot 与 Audit Outbox 原子写入；
- Kafka、日志或审计系统发布；
- 留存、检索、告警、导出和展示；
- 数据脱敏、访问控制和合规保留。

SDK不得内置 Elasticsearch、Kafka Producer、日志数据库或报表页面。

后续实现候选：增加 Event Schema Version 和事件 Validator，不增加 Sink 副作用。

### 4.10 Constraint 与 EnforcementPlan

**分类：SDK生成并校验执行计划；宿主在数据层强制执行。**

`EffectModify` 表示请求可执行，但必须附带数据约束。SDK应把通用 Constraint 规范化为类型化 `EnforcementPlan`，例如：

```go
type EnforcementPlan struct {
	TenantID   string
	ProjectID  string
	Filters    []AttributeFilter
	FieldAllow []string
	FieldDeny  []string
	Limit      int
}
```

SDK负责：

- Tenant/Project 冲突检测；
- Filter 的类型校验与 AND 合并；
- Field Allow 交集；
- Field Deny 并集；
- Limit 取最严格值；
- 未知 Constraint 失败关闭；
- HTTP Context 和 Repository 适配所需的只读计划；
- Modify 缺少执行器时阻止 Handler。

宿主负责：

- 将 EnforcementPlan 转换为 SQL、ORM、搜索或下游 API 约束；
- 保证 Repository 不绕过计划；
- 验证返回字段和数量限制；
- 对执行适配器进行集成测试。

SDK不得拼接 SQL 或依赖具体 ORM。SDK也无法阻止宿主实现一个不执行任何约束却返回成功的适配器。

后续实现候选：正式引入 `EnforcementPlan` 和 Constraint-to-Plan 纯转换，保留宿主 `ConstraintApplier`/Repository 执行边界。

### 4.11 管理后台和租户运营界面

**分类：明确非目标，从“SDK未完善功能”中删除。**

SDK可以提供供后台使用的领域命令、元数据查询、错误码和审计事件，但不提供：

- 用户、角色、应用和租户管理页面；
- MFA 注册 UI；
- OAuth Consent 页面；
- 审计检索和运营报表页面；
- 前端组件或终端应用。

本项不进入 SDK 路线图和完成度统计。

### 4.12 真实数据库、Redis、KMS 和多节点集成验证

**分类：宿主验收责任，从“SDK未完善功能”中删除。**

SDK不启动 PostgreSQL、Redis、Vault 或真实云服务，不维护生产 Docker Compose，也不保证某个宿主的分布式事务。

SDK仓库可以选择提供不依赖具体基础设施的契约测试辅助，例如：

- ReplayProtector 并发只能成功一次；
- CAS 冲突不能覆盖新状态；
- Snapshot 和 Event 不允许部分提交；
- Constraint 不允许静默忽略。

契约测试辅助不是生产实现，也不是 SDK完成业务功能的前置条件。宿主必须在自己的仓库和部署环境中完成真实基础设施、多节点、故障恢复和压力验证。

本项不进入 SDK 功能路线图；若未来增加 Contract Test Kit，应作为开发辅助单独管理。

## 5. 重新分类后的路线图

### 5.1 SDK可继续完善

截至 2026-11-01，以下十项 SDK 范围能力已通过 P0–P3 完成；这里保留清单作为长期边界和回归基线，不表示仍待实现。

1. Snapshot SchemaVersion、校验和纯迁移契约；
2. 统一 ReplayProtector 的原子占用语义；
3. Transition、Effect、Proof 和幂等元数据；
4. 标准 `net/http` Decoder、Writer 和安全适配接口；
5. 一次性 Challenge 与 VerifiedProof 契约；
6. 密钥 Provider 能力声明与轮换证明；
7. AttemptGuard 与风险决策接口；
8. 请求元数据和可信代理解析契约；
9. Audit Event Schema Version 与 Validator；
10. 类型化 EnforcementPlan。

### 5.2 永久属于宿主

- 数据库、Redis、事务、Outbox 和消息消费；
- HTTP Endpoint、服务进程和交互页面；
- KMS/HSM/Vault 连接；
- 邮件、短信、Push 和 WebAuthn Ceremony；
- 分布式限流、WAF、TLS 和网络设施；
- 审计落库和告警系统；
- SQL/ORM/Repository 权限执行；
- 部署、运维、容灾和真实多节点验收。

### 5.3 永久非目标

- 管理后台和租户运营 UI；
- 具体基础设施的生产实现；
- 替宿主完成真实环境集成验收。

## 6. 后续实现优先级

### P0：安全契约

1. EnforcementPlan 与未知约束失败关闭；
2. Replay 接口原子语义统一；
3. Snapshot SchemaVersion 和未知版本拒绝；
4. Audit Event Schema Version。

### P1：集成一致性

1. Transition/Effect/Proof 元数据统一；
2. AttemptGuard 接口；
3. RequestMetadata/TrustedProxy 接口；
4. OAuth/OIDC HTTP Decoder/Writer 辅助。

### P2：开发者体验

1. 可选 Contract Test Kit；
2. 更多无基础设施依赖的 E2E 示例；
3. Provider 实现清单和宿主接入模板。

### P3：安全契约收尾

1. Replay 全场景与 Challenge 原子消费；
2. SAML/JWKS HTTP Codec；
3. VerifiedProof 强绑定；
4. Provider 能力声明与版本化轮换 Proof。

P0/P1/P2/P3 都不得引入具体存储、服务进程或产品 UI。

## 7. 设计与评审检查表

新增能力进入 SDK 前，应回答：

1. 它是否可以表达为纯计算、状态转换或验证规则？
2. 是否需要持久化？如果需要，能否只定义原子语义接口并由宿主实现？
3. 是否需要 HTTP？如果需要，是否只提供 `net/http` 适配而不启动服务？
4. 是否涉及外部调用？如果涉及，是否以 Effect/Provider/Proof 隔离？
5. 是否会把秘密材料写入 State、Event、日志或错误？
6. Provider 不可用时是否失败关闭？
7. 是否需要多节点共享状态？若需要，接口是否明确原子和 TTL 语义？
8. 是否把数据库、ORM、云厂商或 UI 绑定进核心包？
9. 宿主遗漏执行时，SDK是否能尽可能失败关闭？
10. 文档是否明确 SDK能力、宿主责任和禁止事项？

任何无法满足边界的功能，应留在宿主或独立扩展模块，不进入核心 SDK。
