> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/无兼容层API契约.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# IAM-SDK 设计方案二次复审审计

> 初次复审日期：2026-10-29  
> 修复复验日期：2026-10-30  
> 复审基线：当前工作区  
> 对照文档：`IAM-SDK-设计方案.md`  
> 状态定义：原语已实现不等于端到端闭环；只有代码、拒绝路径测试、接入文档和边界审查均完成后，任务才可标记完成。

## 1. 结论

SDK 此前已具备身份、凭证、Session、RBAC/ABAC、Delegation/RunAs、OAuth Authorization Code、Federation、MFA、ReBAC、资源选择器和合规工作流等领域原语，但“全部闭环”的结论过宽。本审计识别的 P0、P1、P2 差异现已完成代码、拒绝路径测试和接入文档闭环，实施证据见 `docs/tasks/iam-design-reconciliation/IAM设计复审修复任务.md`。

以下事项继续属于宿主基础设施职责：HTTP Endpoint、数据库/Redis、KMS/HSM/Vault、外部 IdP 网络调用、WebAuthn Ceremony UI 与 Challenge 持久化、通知、调度和审计落库。SDK 仍应提供让宿主能够失败关闭的模型、验证契约和 HTTP 中间件。

## 2. P0：直接安全边界（已修复）

### 2.1 OAuth 机密客户端认证证明

原实现只校验调用方提交的认证方法枚举，没有消费可信的客户端认证证明。现已增加 `ExchangeAuthorizationCodeWithVerifier`；旧入口对 Confidential Client 失败关闭，Public Client 继续使用 PKCE S256。

修复要求：Confidential Client 必须由注入验证器完成 `client_secret_basic`、`private_key_jwt` 或 mTLS 验证；Public Client 继续使用 PKCE S256；旧入口对 Confidential Client 失败关闭；秘密和 Assertion 不进入状态或事件。

### 2.2 Session Cookie 与 CSRF

原实现只能从 Cookie 提取 Session ID，没有 Cookie 属性契约或 CSRF 防护。现已增加安全 Cookie Policy、创建/清除辅助、Session-aware CSRF 和 Gin 适配器。

安全要求：

- Session Cookie 默认 `Secure`、`HttpOnly`、`SameSite=Lax`，支持更严格配置；
- `SameSite=None` 必须同时启用 `Secure`；`__Host-` Cookie 必须 `Secure`、`Path=/` 且无 Domain；
- 只有携带 Session Cookie 的非安全方法强制 CSRF；纯 Bearer/API Key/mTLS 请求不误判；
- 校验重复 Cookie/Header、Origin/Host、`Sec-Fetch-Site` 和宿主注入的 Session-bound Token；
- 反向代理头只有在宿主显式建立可信代理边界后才能使用。

## 3. P1：端到端组合缺口（已修复）

1. `ClientID`、Nonce、真实 AuthTime、AMR 与 Assurance 已从授权时主体认证证据贯通 TokenIdentity/JOSE；Refresh Family 保留同一认证证据并执行客户端绑定、收窄与重放撤销。Public Client 使用 ID 绑定，Confidential Client 必须额外消费可信客户端认证证明。
2. HTTP HMAC canonical request 由真实 Method、escaped Path、原始 Query 和 Body Digest 构造，并执行请求体大小限制、恢复与防重放；OIDC Callback、TOTP、WebAuthn 和短信统一输出带 VerificationID 的可信证据并参与策略/Step-up。
3. Relationship Checker 与 Resource Selector 已进入 `AuthorizationPipeline`，同 RBAC/ABAC、Delegation 和 Constraint 按 AND 合并。
4. `AppGrantTokenService` 已按 Active Grant、Consumer Client、Permission/Audience 和剩余 TTL 签发短期 Token；`AppGrantTokenStatusValidator` 在 JOSE 验证阶段复核撤销与过期，含 AppGrant Claim 但缺少状态验证器时失败关闭。

## 4. P2：模型与文档收敛（已修复）

1. 已增加可序列化 `SubjectCredentialPolicy`、具名主体层选择和严格 Lifetime 交集。
2. Account/OpenID 使用 `Account.ID` + `IdentityBinding`；ParentID 不重复建模；Group 由 Role/ReBAC 表达；跨租户 RunAs 保持禁止并使用 AppGrant；Gin Router 同步登记 API 权限元数据，路由冲突会回滚本次元数据。
3. README、最终闭环、功能审查、主设计、功能指南和宿主指南已按本审计纠偏。

## 4.1 修复证据

| 优先级 | 闭环证据 |
|---|---|
| P0 | `oauthflow.ExchangeAuthorizationCodeWithVerifier`；验证器 error/伪造/过期证明测试；`middleware/httpauth` Cookie/CSRF；拒绝审计、重复 Header/Cookie、跨站 Origin 测试 |
| P1 | 真实 AuthTime/AMR/Assurance 与 Refresh 往返测试；HTTP HMAC Method/Path/Query/Body 篡改测试；组合授权失败关闭测试；AppGrant 缺少状态验证器、撤销、过期与状态源不可用测试 |
| P2 | `authn/lifetime.SubjectCredentialPolicy`；Gin 路由冲突元数据回滚测试；统一后的 Account/Group/RunAs 模型决策与宿主接入文档 |

## 5. Cookie/CSRF 边界

SDK 负责 Cookie 安全配置校验、构造/清除辅助、请求分类、Origin/Fetch Metadata 检查、CSRF Token 验证器协议、Gin/net/http 适配和稳定错误。宿主负责生成与保存 Session/CSRF Token、TLS、可信代理配置、登录/登出 Endpoint、响应提交以及密钥轮换。

## 6. 统一验收

- [x] `go test ./...`
- [x] `go test -race ./...`
- [x] `go vet ./...`
- [x] `git diff --check`
- 拒绝路径覆盖客户端验证器 error、伪造/陈旧证明、HMAC 请求篡改与重放、重复 Cookie/Header、跨站 Origin、空约束、跨租户、AppGrant 撤销及外部状态源不可用。
- 静态扫描确认密码、Secret、Cookie、CSRF Token、Assertion、授权码和 Refresh Token 明文不进入状态、效果或审计事件。

最终复验日期：2026-10-30。敏感材料扫描只发现短期调用参数、一次性返回值和测试夹具；持久化状态保存摘要、引用及非敏感认证证据，审计仅保存标识、结果和非敏感证明编号。
