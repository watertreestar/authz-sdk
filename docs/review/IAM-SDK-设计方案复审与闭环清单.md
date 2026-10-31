> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# IAM-SDK 设计方案复审与闭环清单

> 复审基线：`973ead5 feat: 完成 IAM 核心能力闭环`  
> 复审日期：2026-10-27  
> 对照文档：`IAM-SDK-设计方案.md`

> 历史说明：本文件记录 2026-10-27 的阶段性复审。其“中长期能力”已在 2026-10-28 的最终闭环中继续实现；当前状态以 [剩余差异实施清单](IAM-SDK-设计方案剩余差异实施清单.md) 和 [最终闭环说明](../security/iam-final-closure.md) 为准。

## 1. 复审结论

当前实现已经具备 IAM 核心模型、纯状态机、认证凭证、授权决策和宿主适配能力，可以作为应用集成和安全加固的基线；但“七项核心能力已有实现”不等于《IAM-SDK-设计方案》的长期蓝图全部完成。

本清单把差异分为三类：

1. SDK 核心安全语义：属于本轮闭环范围，必须实现并测试后才能勾选。
2. SDK 中长期能力：继续保留为未勾选路线图，不因本轮加固而宣称完成。
3. 宿主基础设施职责：不应进入 SDK，不作为 SDK 缺陷处理。

## 2. 不可突破的产品边界

- [x] SDK 不启动 HTTP Server；`net/http` 和 Gin 代码仅作为宿主 Handler 的适配器。
- [x] SDK 不连接数据库、Redis、消息队列，不执行文件持久化写入。
- [x] SDK 状态机接收宿主已加载的快照，返回新快照、领域效果和审计事件；事务和 CAS 由宿主负责。
- [x] SDK 不保存私钥、Pepper、密码、API Key、Client Secret、Refresh Token、Session Cookie 或 Token 明文。
- [x] KMS/HSM/Vault、Endpoint、Cookie、限流、防爆破、审计落库和约束的数据层执行由宿主负责。

## 3. 已具备的能力

- [x] Account、IdentityBinding 和密码身份快照投影。
- [x] Password、API Key、Client Secret、Session、Bearer、mTLS 认证器及防降级编排。
- [x] ApplicationAuthPolicy 模型、状态机和应用级认证方法白名单。
- [x] Session 创建、Touch、撤销、按主体撤销和纯数据副作用。
- [x] Delegation Grant 的申请、审批、激活和撤销状态机。
- [x] Token Exchange 的委托校验、Scope 交集和有效期限制。
- [x] Allow、Deny、Modify 决策以及内置 Constraint 规范化和 AND 合并。
- [x] Subject/Actor 双重授权的基础管线。
- [x] 统一审计事件基础信封；SDK 只返回事件，不调用 Sink。
- [x] `sdkerr` 错误码、错误分类和 HTTP 参考映射基础设施。
- [x] 分层生命周期 Resolver、JWT 签发/验证、Keyring 元数据和 Refresh Token Family 状态机。

## 4. 本轮安全闭环任务

### 4.1 Delegation 与 RunAs

- [x] Actor 请求必须经过 DelegationAccessValidator；未配置校验器时失败关闭。
  - 差异：当前仅在校验器非空时验证 Grant，任意非空 DelegationID 可能被当作有效委托。
  - 验收：缺失校验器、无效 Grant、越权 Scope/Resource 均拒绝并产生稳定错误/审计结果。
- [x] Restricted 与 Impersonation 具有不同的授权语义。
  - Restricted：Subject 权限、Actor 业务权限、Grant Scope、Credential Scope 取交集。
  - Impersonation：Subject 权限与 Grant 边界取交集；Actor 必须具备专用 `iam:impersonate` 权限并满足强认证、新鲜度和审批要求。
- [x] RunAs 创建验证父 Session 快照，并限制 TTL。
  - 验收：父 Session 必须存在、有效、未撤销、同租户且属于 Actor。
  - TTL：`min(parent expiry, delegation expiry, now + platform RunAs max TTL)`。
- [x] 父 Session 撤销可通过纯状态机级联结束 RunAs；已结束或过期 RunAs 不得投影有效 SecurityContext。
- [x] 委托拒绝、RunAs 开始失败和结束均产生不含敏感数据的统一审计事件。

### 4.2 Session 不变量

- [x] 普通 Rotate 不得改变 Principal、Tenant、App、Kind、Delegation、Scope、Audience 或 AuthVersion。
- [x] replacement.ParentSessionID 必须等于当前 Session ID，且新过期时间不得晚于旧 Session。
- [x] 一次 Rotate 只递增一次聚合 State.Version，并使用一致的最终版本生成事件。

### 4.3 Modify、Constraint 与 Audience

- [x] Decision 提供明确的 `RequiresEnforcement`，Modify 不再被适配器当作无条件 Allow。
- [x] HTTP/Gin 旧入口在未配置 ConstraintApplier 时对 Modify 失败关闭；安全入口仅在约束应用成功后放行业务 Handler。
- [x] 未知 Constraint Kind 默认拒绝；只有显式注册的扩展类型才能通过规范化和合并。
- [x] AudienceBound 凭证必须匹配明确的目标 Audience；目标缺失、空集合和不匹配均失败关闭。

### 4.4 密码、身份和应用策略

- [x] PasswordAuthenticator 的 AppID 只能来自 AuthRequest，凭证属性不得覆盖安全边界字段。
- [x] PasswordIdentity.AppID 必须与请求 AppID 一致。
- [x] 密码 `NeedsRehash` 以纯数据 CredentialEffect 返回宿主，SDK 不直接更新凭证。
- [x] Identity 标识采用 Provider-specific Normalizer；本地用户名/邮箱可大小写折叠，OIDC/SAML subject 默认保持大小写。
- [x] Provider 在 Bind 和 Lookup 时进行相同的稳定规范化。
- [x] Binding 停用/解绑提升 Account.AuthVersion，并表达宿主应撤销相关 Session/凭证的效果。
- [x] ApplicationAuthPolicy 对实际成功使用的每种方法校验 MinimumAssurance、MaximumAge 和可信 Provider 证据。
- [x] Manager 使用可注入 Clock，并拒绝策略中没有对应已注册 Authenticator 的启用方法。

### 4.5 生命周期、审计与错误

- [x] `RequireRecentAuth` 可转换为统一 StepUpRequirement，并由 Session/Token 创建辅助决策消费。
- [x] 审计信封提供 EventID、RequestID、CorrelationID、TraceID、Source IP、User-Agent、认证方法和 Assurance 稳定字段。
- [x] 授权 error/deny 路径也能把审计事件交给宿主适配层。
- [x] HTTP 错误映射返回安全公开消息，不暴露内部 `err.Error()`；Unavailable 统一为 503。
- [x] 本轮涉及的公开 API 使用稳定 sdkerr Code/Class；生产代码中的裸 `errors.New` 已清零，内部解析错误仍由公开边界包装为稳定错误。

## 5. 中期 SDK 路线图

以下 IAM 蓝图能力已经按纯 SDK 边界完成。协议 Endpoint、存储和外部系统调用仍按第 6 节由宿主负责：

- [x] OIDC/SAML Federation 模型、Issuer + Subject 标识和 ClaimMapping。
- [x] JIT、Invite、Approval 账户供应决策状态机。
- [x] TOTP、WebAuthn/Passkey、恢复码和账户恢复模型。
- [x] Local/Tenant/Global Logout 协调效果模型。
- [x] `private_key_jwt` 客户端认证。
- [x] Provider-owned ApplicationDefinition 与 Consumer Installation/AppGrant 的完整申请、审批、激活、撤销和过期状态机。
  - [x] Application 注册、发布、Tenant Installation、暂停、卸载及 Scope/Audience/Project 边界。
  - [x] AppGrant 基础数据模型。
  - [x] Provider Tenant 所有权与 Consumer Tenant 授权边界。
  - [x] AppGrant 申请、审批、激活、撤销和过期状态机。
- [x] ReBAC/关系授权模型或外部关系引擎适配契约。
- [x] 风险策略、设备可信和异常登录的纯数据决策模型。
- [x] 密钥、Pepper 和摘要密钥轮换的运营协调模型。
  - [x] Keyring staged/active/retired/revoked 状态与 Rotate 状态机。
  - [x] Pepper Provider、Pepper ID 与 NeedsRehash 判断。
  - [x] HMAC 摘要密钥 Provider 与历史 KeyID 校验能力。
  - [x] 自动轮换计划、旧密钥保留窗口、迁移进度和运营审计协调模型。
- [x] OAuth Client、Consent、Authorization Code 摘要状态、PKCE S256 和单次兑换纯协议核心。
- [x] Federation 信任证据复核、VerifiedEmail/Strict/ManualApproval 链接策略和账号合并证明。
- [x] MFA 注册证明与账户恢复凭证替换证明，旧无证明入口失败关闭。
- [x] 统一资源选择器的 Validate/Normalize/Match/Contains/Intersect 和 Delegation 适配。
- [x] ReBAC Schema、Tuple 状态机、Userset Rewrite、Caveat 和证明路径。
- [x] Retention、隐私删除、合规导出和脱敏审计聚合。

## 6. 明确不进入 SDK 的长期能力

以下事项由宿主或独立认证服务实现，不应通过在 SDK 内增加网络服务或持久化来“勾选完成”：

- OAuth2/OIDC Authorization、Token、Discovery、JWKS HTTP Endpoint。
- Session Cookie 设置、CSRF、防爆破、在线限流和验证码。
- 数据库、Redis、对象存储、审计仓库和撤销列表持久化。
- KMS/HSM/Vault 具体接入和私钥托管。
- 邮件、短信、Push、恢复流程编排和运营后台。

## 7. 设计取舍

- 安全不变量默认失败关闭；兼容 API 可以保留，但不能保留可绕过委托、Audience 或 Modify 约束的行为。
- SDK 负责生成和验证 EnforcementPlan/Constraint，宿主负责把约束安全地应用到查询和响应；SDK 不拼接 SQL。
- RunAs 和 Session 状态机只消费宿主传入的快照，不自行读取 Session Store。
- Account.OpenID 可由稳定 Account.ID 或 IdentityBinding 表达，暂不为追求文档字段一致而重复建模。
- ParentAccountID 仅在明确存在子账号/RAM 需求时引入，避免过早固化账户层级。
- Application 应长期拆分为 Provider 拥有的定义与 Consumer Tenant 的安装/授权，避免把全局应用和租户应用混成一个所有权模型。

## 8. 最终验收命令

- [x] `gofmt` 检查通过。
- [x] `go test ./...` 通过。
- [x] `go test -race ./...` 通过。
- [x] `go vet ./...` 通过。
- [x] 覆盖率测试通过并记录结果：全仓语句覆盖率 84.2%。
- [x] 静态扫描确认没有 HTTP Server、数据库/Redis 驱动、持久化写入和敏感明文事件。
- [x] 阶段性差异已全部闭环；后续新增能力的最终状态已转入 2026-10-28 实施清单。

## 9. 宿主接入变更

本轮采用失败关闭策略，宿主升级时需要显式处理以下变化：

1. 带 Actor 的 `AuthorizationPipeline` 必须通过 `WithDelegationAccessValidator` 注入校验器；缺失校验器不再继续授权。
2. `AudienceBound` 凭证要求明确目标 Audience。默认读取 `Resource.AppID`；非 AppID 场景应通过 `WithAuthorizationAudienceResolver` 注入解析函数。
3. `EffectModify` 不再由旧 `Require`/`RequireSecurity` 直接放行。宿主应改用 `RequireWithConstraints` 或 `RequireSecurityWithConstraints`，并实现 `ConstraintApplier`。
4. 自定义 Constraint Kind 必须先通过 `NewConstraintRegistry` 注册，再使用 `WithAuthorizationConstraintRegistry` 注入授权管线。
5. `BeginRunAs` 需要额外传入一个 `ParentSessionSnapshot`；宿主负责加载快照，SDK 负责验证，不会自行读取 Session Store。
6. 自定义 RunAs 最大时长使用 `NewMachineWithRunAsTTL`；默认上限为 15 分钟。
7. RunAs 投影优先使用 `SecurityContextAt` 取得显式错误；兼容的 `SecurityContext` 在已结束或过期时返回空上下文。
8. 绑定状态变化优先调用 `SetBindingStatusWithEffects`/`UnbindWithEffects`，在宿主事务中处理返回的 Session/凭证撤销意图。
9. 密码认证成功后检查 `SecurityContext.CredentialEffects`；遇到 `rehash_required` 时由宿主重新哈希并原子更新凭证。
10. 使用 `NewManagerWithOptions(..., WithManagerClock(...))` 可统一测试和策略评估时钟；生产环境不传时继续使用系统时钟。
11. TOTP 注册改用 `ActivateTOTP`，Passkey 注册改用包含 `AttestationEvidence` 的 `ActivateWebAuthn`；旧 `Activate` 失败关闭。
12. 账户恢复改用 `PrepareCredentialReplacement` 与 `ConfirmCredentialReplacement`，旧 `Complete` 失败关闭。
13. Authorization/Token Endpoint 应围绕 `oauthflow.Machine` 实现，并以 `State.Version` 做 CAS；SDK 不返回 HTTP 响应。
14. Federation 账号链接/合并与 Compliance 删除/导出效果执行后必须提交版本化证明，不能提前标记完成。
