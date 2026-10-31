> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# IAM-SDK 设计方案剩余差异实施清单

> 建立日期：2026-10-28  
> 完成日期：2026-10-28  
> 对照基线：`IAM-SDK-设计方案.md`、`docs/review/IAM-SDK-设计方案复审与闭环清单.md`  
> 状态规则：未完成使用 `- [ ]`；代码、测试、文档和边界审查全部通过后改为 `- [x]`。

## 1. 产品边界

- [x] 新增能力只实现模型、纯状态机、密码学验证器、决策、效果和审计事件。
- [x] 不启动 HTTP Server，不提供 OAuth/OIDC/SAML/JWKS HTTP Endpoint。
- [x] 不连接数据库、Redis、IdP、KMS、HSM 或 Vault，不执行文件持久化。
- [x] 敏感材料仅由宿主 Provider 临时提供，不进入状态、效果或审计事件。
- [x] 状态转换保持输入快照不变，由宿主使用事务或 CAS 提交新快照。

## 2. T01：MFA 注册证明闭环

- [x] Pending TOTP 只有验证首次验证码后才能激活，并记录 `LastTimestep` 防止重放。
- [x] TOTP Secret 继续通过宿主 Secret Provider 临时获取。
- [x] 旧无证明 `Activate` 失败关闭并返回稳定 Proof Required 错误。
- [x] WebAuthn 注册要求 CredentialID、RP、Challenge、User Verification 和结构化 AttestationEvidence。
- [x] 重复 Credential、错误 RP、无效 Attestation 和 SignCount 回退测试通过。

## 3. T02：账户恢复与凭证替换闭环

- [x] 恢复审批与凭证替换拆成 Approved、Replacing、Completed 阶段。
- [x] Approved 先返回 ReplaceCredential 效果，不直接完成。
- [x] 宿主提交 Tenant、Account、Credential、版本和完成时间证明后才完成。
- [x] 完成后返回 AuthVersion 提升、Session 撤销和恢复凭证撤销效果。
- [x] 旧无证明 `Complete` 失败关闭，错误证明和重复完成测试通过。

## 4. T03：Authorization Code、PKCE、OAuth Client 和 Consent

- [x] Public/Confidential Client、Redirect URI、Grant Type、认证方法、Scope、Audience、PKCE 策略和生命周期已建模。
- [x] Client 注册、启用、暂停、撤销状态机及 M2M 安全投影已实现。
- [x] Authorization Request 校验 Client、回调、Response Type、Scope、Audience、State、Nonce。
- [x] Public Client 强制 PKCE S256，拒绝 Plain 和未知方法。
- [x] Consent 申请、批准、拒绝、撤销、过期已实现，批准范围只能收窄。
- [x] Authorization Code 状态只保存摘要，支持单次兑换、撤销、过期、重放和版本冲突。
- [x] Code 绑定 Client、Redirect URI、Subject、Scope、Audience、Nonce 和 PKCE Challenge。
- [x] 兑换只返回 `TokenIssueIntent`，Endpoint 与实际签发由宿主负责。

## 5. T04：Federation 信任配置与账号链接/合并

- [x] OIDC ClientID、Audience、Redirect URI、算法以及 SAML EntityID、Audience、Callback 已建模。
- [x] 断言要求签名、算法、Audience、Nonce/InResponseTo 和重放验证证据。
- [x] ClaimMapping 支持安全多值属性，并拒绝直接映射本地角色、权限和 Scope。
- [x] Strict、VerifiedEmail、ManualApproval 链接策略已实现，未验证邮箱失败关闭。
- [x] 链接/合并申请、审批、拒绝、准备、证明完成和过期状态机已实现。
- [x] 合并完成后返回旧账号 Session、Token 和身份绑定撤销效果。

## 6. T05：统一资源选择器和结构化约束

- [x] `resource.Selector` 提供稳定 Validate、Normalize、Match、Contains 和 Intersect。
- [x] 支持 Tenant、App、Kind、Namespace、Project、资源 ID 集合和类型化 Predicate。
- [x] 未知操作符、属性类型错误和不兼容交集使用稳定错误失败关闭。
- [x] Delegation 旧 ResourceSelector 已适配统一 Selector。
- [x] SDK 只做纯求值，不生成 SQL，不执行宿主查询。

## 7. T06：完整 ReBAC 核心语义

- [x] Relation Schema、Subject Type 和 Subject Set 已实现。
- [x] Union、Intersection、Exclusion、Computed Relation 和 Tuple-to-Userset 已实现。
- [x] Tuple 添加、删除、State.Version 和统一审计事件已实现。
- [x] Caveat 只使用宿主传入 Context 纯求值。
- [x] 未知 Caveat、缺失 Context、越租户、循环和超深路径失败关闭。
- [x] 保留证明路径以及外部 Checker/BatchChecker 契约。

## 8. T07：运营与合规模型

- [x] RetentionPolicy、资源类型、期限、生命周期和归档/匿名化/删除效果已实现。
- [x] PrivacyDeletionRequest 的申请、审批、计划、证明完成、拒绝、取消和过期已实现。
- [x] 删除效果明确 Tenant、Subject、资源范围和法律保留例外。
- [x] ComplianceExportRequest 的申请、审批、生成效果、证明完成、失败重试和过期已实现。
- [x] 导出效果只包含范围与引用，不包含导出正文。
- [x] 权限变更和高风险事件的纯审计聚合报告已实现。

## 9. T08：稳定错误、审计和兼容迁移

- [x] 新公开错误使用稳定 `sdkerr.Code` 和 `sdkerr.Class`。
- [x] 新状态转换产生统一 `audit.Event`，关键拒绝与证明失败路径也产生脱敏事件。
- [x] 事件和错误不暴露验证码、Secret、Code、Verifier、私钥或恢复材料。
- [x] 旧读取类型尽量兼容，新字段使用零值或显式版本策略。
- [x] MFA Activate 和 Recovery Complete 迁移方式已写入宿主接入指南。
- [x] HTTP 错误映射继续按错误 Class 输出安全公开消息。

## 10. T09：文档纠偏

- [x] 已修正“ReBAC 未来实现”等过期描述。
- [x] 已区分 Authorization Code/PKCE 纯协议核心与宿主 HTTP Endpoint。
- [x] 已更新 SDK 包结构、功能总览、宿主接入和最终闭环说明。
- [x] 已明确 Endpoint、存储、KMS、通知、调度和运营后台仍由宿主负责。

## 11. T10：最终验收

- [x] `gofmt` 检查通过。
- [x] `go test ./...` 通过。
- [x] `go test -race ./...` 通过。
- [x] `go vet ./...` 通过。
- [x] 全仓语句覆盖率达到 84.2%。
- [x] 新增核心包覆盖率均不低于 80%：oauthflow 87.5%、compliance 89.5%、relationship 82.3%、resource 80.6%。
- [x] 静态扫描确认没有 HTTP Server、数据库/Redis 驱动和文件持久化写入。
- [x] 静态扫描确认状态、效果和事件没有敏感明文；`SecretRef` 仅是宿主引用。
- [x] 本清单已逐项对照并更新为完成状态。
- [x] 使用中文提交信息提交代码和文档。
