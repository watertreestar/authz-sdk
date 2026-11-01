# 移动端登录生命周期：实现设计

> 状态：部分实现。T01/T02 及 T03 的 Access 在线校验已落地，实际 API、接入限制和测试路径见 [实现说明](../../loginflow/README.md)。本文其余命令/规划接口仍为设计候选，T04 的本地单次授权记录登录路径已落地（见 [接入说明](../../loginflow/LOGIN.md)），T05 的 Public Client 刷新/重用撤销已落地（见 [刷新接入](../../loginflow/REFRESH.md)），Confidential Client 刷新证明、Refresh 内省及直接 OAuth Code 原子适配已补齐（见 [适配说明](../../loginflow/ADAPTERS.md)）；T06 本地退出/踢出/Subject 版本屏障已落地（见 [撤销接入](../../loginflow/REVOKE.md)）；T07 条件 Touch 已落地（见 [活动续活接入](../../loginflow/TOUCH.md)）；T08 SDK 内存集成/迁移及本地发布检查已完成（见 [发布检查](../../loginflow/RELEASE.md)），不代表宿主生产验收或其余待办关闭；以 [任务清单](../tasks/mobile-session-lifecycle/README.md) 的勾选为准。安全约束以 [边界定义](mobile-session-boundary.md) 为准。

## 1. 总体方案

采用短期 JWT Access Token、稳定服务端 Session、一次性轮换 Refresh Family 和权威 Token 绑定记录。

```text
可信登录证明 / OAuth Code + PKCE
  -> SDK 生成 LoginPlan（含准入/版本守卫）
  -> 宿主签名候选 JWT、装配跟踪记录
  -> 宿主原子提交 Session + Family + Token + 证明消费 + 审计
  -> 提交成功后返回明文

资源请求 -> JWT 密码学校验 -> 统一在线生命周期判定
         -> SecurityContext -> Step-up -> 业务授权 -> 可选业务提交栅栏

Refresh -> 校验 Client/所有权与 Session -> 轮换计算
        -> 签名候选 JWT -> 原子提交 -> 返回

退出/踢下线 -> 操作者授权 -> 撤销计划
           -> 原子撤销 Session + Family + Token + 审计
```

SDK 提供纯领域模型、评估器、计划及最小宿主适配契约。宿主控制加载、签名调用、事务提交、HTTP 响应。不得把签名 Provider/KMS 调用假设为可回滚的数据库操作。

## 2. 包与依赖方向

建议新增 `authn/loginstate` 作为用户登录生命周期领域包（名称实施时确认）：

- 不依赖根 `authz` 包、`jose` 或 `oidc`，避免循环；
- 包含标识/绑定、纯输入输出、生命周期评估、准入/撤销计划、守卫及错误契约；
- `authn/session`、`credential/refresh` 继续拥有各自状态机；不复制 Refresh 密码学实现；
- JOSE 适配器放在 `jose`，将已验证 Claims 投影到领域输入；
- 跨 Session/Refresh/Token 的计划装配放在独立顶层 `loginflow` 包，可依赖这些领域包；不反向被它们依赖；
- `oidc` 使用同一评估规则，保留协议主体投影、Caller 授权和内省信息隐藏；
- HTTP/Gin 仅做结果转换，不执行隐式事务。

实现前绘制实际 Go import 图并做编译检查；不得为了复用而把所有协议模型塞进 `authn`。

## 3. 数据模型与所有权

### 3.1 不可变关联

候选逻辑模型：

```go
// 设计示意；不是现有 API。
type Binding struct {
    SchemaVersion uint32
    Issuer        string
    TenantID      string
    SubjectType   string
    SubjectID     string // 内部账号 ID，不是 OIDC public/pairwise sub
    AppID         string
    ClientID      string
    SessionID     string
    FamilyID      string
    AuthVersion   uint64
}
```

完整索引身份至少包含 issuer/tenant，不能以用户 ID、ClientID 或 jti 单独跨租户查询。对外 OIDC `sub` 继续通过现有投影生成，不能与内部账号 ID 直接比较。

权威所有权：

| 对象 | 新增/补充字段 | 事实所有者 |
|---|---|---|
| 移动 Session | 稳定 ID、Issuer、ClientID、可信 PlatformClass、固定 AbsoluteExpiresAt | Session 状态 |
| Refresh Family | Binding（FamilyID 等于自身 ID）、固定 ExpiresAt | Refresh 状态 |
| Access Token 跟踪记录 | Binding、jti、Token Kind、时间、Scope/Audience、摘要 | Token 状态 |
| 账号安全状态 | Enabled、当前 AuthVersion | 宿主账号安全聚合 |
| 并发分组 | GroupKey、Version、有效成员或等价准入事实 | 宿主准入聚合 |

初版一个 Session 最多一个有效 Family；更换 Family 必须原子撤销旧 Family 并建立新绑定。历史记录保留只用于撤销、重放和审计，不参与活跃计数。

当前 Session 的 `AuthVersion` 为 `int64`，JWT 为 `uint64`：新增模式统一使用正 `uint64`；旧类型转换必须拒绝负数、零值缺失和溢出，不能强制转换。通用旧 Session 行为是否迁移另行受审，不能悄悄改变。

新增模式需要 SchemaVersion 和严格 Validator；未知版本、空绑定、跨对象不一致拒绝。公开构造结构体不能产生“已验证证明”，可信来源由宿主契约和计划检查共同保证。

### 3.2 JWT Profile

扩展 Access Token 相关链路，新增签名保护字段：

| Claim | 含义 |
|---|---|
| `sid` | 稳定移动 Session ID |
| `refresh_family_id` | Family ID（不是 Refresh 明文或可兑换凭据） |
| `credential_profile` | 显式用户模式标识，例如 `user_session_v1` |
| `auth_version` | 初始认证时读取且原子守卫的账号版本 |

保留既有 `iss/tid/sub/app_id/client_id/jti/iat/nbf/exp/auth_time/amr/assurance` 和 Scope/Audience 语义。ID Token 已有的 `sid` 与新增 Access Token 字段保持语义一致，但两种 Token 的类型、签名验证入口和用途不能混用。

字段必须贯穿根 TokenIdentity、JOSE wire/Claims、Issuer、Verifier、OAuth Intent、BearerIdentity、TokenAuthnAdapter 和 SecurityContext 投影。Issuer 不能替换或丢失绑定；签发后再次校验最终 Claims 与计划完全一致。

**模式由服务端装配策略要求，而不是由 Token 自己选择。** 面向移动用户的入口配置 `RequireUserSession`；缺少 profile、sid、family、版本或状态 Provider 直接拒绝。不能删除 profile 后按普通 JWT 放行。服务端签发配置也必须要求完整绑定。

FamilyID 出现在 JWT 中用于一致性校验，不赋予刷新权限。任何刷新仍需验证完整 Refresh Token 摘要和 Client 规则。

### 3.3 时间规则

对于可信服务器时间 `now`：

```text
sessionDeadline = min(Session.ExpiresAt, Session.AbsoluteExpiresAt,
                      CreatedAt + 当前策略 SessionAbsoluteTTL [若配置])
idleDeadline    = LastSeenAt + 当前策略 SessionIdleTTL [若配置]
familyDeadline  = Family.ExpiresAt
accessExp       <= min(now + AccessTokenTTL, sessionDeadline, familyDeadline)
```

固定截止时间在首次创建时确定，策略变严格可以提前失效，放宽策略不能突破原固定上限。时间截止统一采用 `now < deadline`，恰好到期拒绝。领域在线状态不加 ClockSkew 宽限；JOSE 的有限 skew 不能延长在线 Session/Family 寿命。

不强制把 JWT exp 截断到当时的 idleDeadline：空闲有效性由每次在线检查保证，活动后旧 JWT 可在自身 exp 内继续使用。Family 的固定截止时间不得晚于 Session 固定截止时间。Refresh 轮换不会改变 Family.ExpiresAt。

CreatedAt、LastSeenAt、AuthenticatedAt 不得未来化；LastSeenAt 单调递增，Touch 不接受客户端时间。

## 4. 统一在线校验

### 4.1 读取契约

候选 `LifecycleSnapshotResolver.Resolve(ctx, lookup)` 一次返回判定所需的一致事实：Token 记录、Session、Family、安全版本、账号/Client/App 状态和有效策略。lookup 由密码学校验后的 Claims 或已验证 Refresh Token 定位；不能直接使用请求 Header 作为绑定。

Resolver 不要求具体数据库形态，但必须给出单一判定时间点的自洽状态以及可用于后续提交的守卫版本。多次独立查询、无版本验证的 Cache 拼接不满足契约。读取期间状态变化时，宿主使用快照事务或前后版本校验重读；不允许把新旧状态拼成有效登录。

严格模式禁止正向陈旧缓存。拒绝缓存可减少查询，但账号恢复等场景应有明确刷新规则；不能缓存 Provider 故障为永久身份拒绝。

### 4.2 纯评估器

建议 `EvaluateLifecycle(input) -> Evaluation`；输入是已加载事实，不做 I/O。固定顺序：

1. 检查 profile、SchemaVersion、字段及完整绑定；
2. 检查 tenant/subject/app/client/issuer 一致，Token.Kind 必须是 Access；
3. 校验 Token 跟踪记录与 jti、时间、Scope/Audience 和 Claims 一致；
4. 检查账号、Client、App 当前启用和用户模式资格；
5. 检查当前 AuthVersion 与 Token/Session/Family 版本一致；
6. 检查 Token、Session、Family 未撤销且在有效期内；
7. 检查 Session 空闲/绝对期限及当前更严格策略；
8. 返回稳定绑定、只读有效状态、截止时间、版本栅栏和可选活动意图。

不得把 Session 的更广 Scope/Audience 覆盖到 JWT；SecurityContext 保留凭证自身的最窄边界。Family 轮换后只要 Family 仍有效，之前未过期的 Access Token 默认仍有效；若产品要求每次刷新撤销旧 Access，必须作为独立策略并在同一事务更新，不能隐式改变。

在线检查是准入，不执行 Step-up、不更新认证证据，也不在每次 API 请求重新做登录数量淘汰。登录数量是登录事务的职责。

### 4.3 适配现有入口

现有 `TokenStatusValidator.ValidateToken` 仅返回 error，无法携带 Touch 意图和栅栏。实施时应引入可返回 `Evaluation` 的用户模式验证入口，旧接口保留为只读适配：

- JOSE 验证完成后只做一次生命周期加载与判定；结果绑定最终 Claims，不能依赖全局变量或任意 Context Key 偷传；
- Bearer 适配器显式携带验证结果，SecurityContext 中的 SessionID 来自匹配后的绑定；
- 旧 `VerifyToken` 如用于严格模式，也必须执行在线检查，但可以不返回活动意图；
- UserInfo、API、中间件与内省共用领域评估器；Refresh 使用同样规则但验证其当前 Token 状态和秘密摘要；
- 不能保留一个“遗漏 Provider 也成功”的备用用户入口；
- AppGrant 验证器和用户模式不互相替代。暂不支持混合 profile；错误组合拒绝。

内省仍先做 Caller 授权；合法 Caller 查询未知/无效 Token 返回 `active:false`。状态源不可用返回协议服务错误，不能伪装成有效或普通 inactive。

## 5. 活动续活

活动分类由宿主路由/业务规则确定：

- `Interactive`：通过认证和业务准入的用户前台操作，可产生 Touch；
- `Background`：推送轮询、后台同步、健康检查，不 Touch；
- `Refresh`：初版不视为用户活跃，不 Touch；
- 客户端 `active=true` 不能自行升级分类。

纯评估器生成 `TouchIntent{SessionID, ObservedVersion, At, Deadlines}`。宿主在条件提交时重新检查 Session/Family/账号版本和到期条件：已经到期或撤销时不能通过迟到 Touch 复活。初版先采用每次合格活动条件写入，不引入延迟批量写；后续节流设计必须说明对空闲超时精度的影响。

合格活动请求只有在 Touch 提交成功后才算续活成功。提交失败严格模式返回不可用，不能宣称已延长。应在业务 Handler 的不可逆副作用前完成续活准入；这不保证业务成功，只证明经服务端准入的交互活动。禁止在 Handler 已产生不可逆结果后因 Touch 失败盲目重放整个请求。

Touch 只更新 LastSeenAt，不更新 AuthenticatedAt/AMR/Assurance，不延长固定 Session/Family/JWT 截止时间。

## 6. 原子提交契约

候选统一计划：

```text
LifecyclePlan
  SchemaVersion / OperationID / OperationKind / RequestFingerprint
  ExpectedVersions: AccountSecurity, AdmissionGroups[], Sessions[], Families[], Tokens, OAuthProof
  ReadGuards: Enabled / AuthVersion / Deadlines / ClientPolicyVersion
  NextStates / TokenTrackingChanges / AuditEvents / OutboxEvents
```

计划不包含 Access/Refresh 明文。明文候选只存在请求内存；Token 记录仅存摘要和元数据。宿主签名后用 Finalize 验证最终 Claims 并加入跟踪修改，避免提交计划与实际 JWT 脱节。

候选提交接口只表达：`CommitLifecycle(ctx, plan) -> CommitReceipt`。宿主实现必须：

1. 原子验证所有写版本和只读守卫，包括受并发登录影响的分组版本；
2. 使用提交时可信时间重新检查有效期限，不能只检查计划计算时未过期；
3. 全有或全无持久化状态、证明消费、操作记录及审计/Outbox；
4. 返回区分 `Committed`、`Conflict`、`Rejected`、`Unavailable/Unknown` 的结果；
5. OperationID 与请求指纹匹配时不重复执行，冲突指纹拒绝；
6. Receipt 绑定操作 ID、计划摘要/版本；不是客户端可以提交的“登录证明”。

SDK 不需要一个通用数据库事务抽象。宿主可以把相关事实放在一个聚合中 CAS，也可以在数据库事务内比较多份版本，但不能按顺序独立调用现有 CommitTokens、Family CAS、Session CAS 来满足此接口。

Session/Family 的单独 Version 不能防止“全端退出扫描结束后新 Session 插入”；账号安全版本和登录分组版本也必须是登录/刷新提交的守卫。

## 7. 登录流程

1. 宿主验证密码/Passkey 或完成 Code+PKCE 流程；识别可信用户、App/Client、平台分类。授权码消费候选与登录计划合并，不能先永久消费再独立建 Session。
2. 加载账号安全状态、客户端资格、策略、所有相关准入组及有效成员；同一时间过滤已到期/撤销记录。
3. `PlanLogin` 校验可信认证证据，产生稳定随机 SessionID、Family，确定不可变截止时间和初始 AuthVersion。
4. 执行并发准入：`RejectNew` 拒绝；`EvictOldest` 计算必须淘汰的会话并同时生成 Family/Token 撤销修改。
5. 用新 Family 生成 Refresh 候选；生成 Access Intent，签名后 Finalize 校验 Claims 并跟踪。
6. 宿主原子提交所有状态、授权码/单次证明消费、组更新、审计和操作记录。
7. 只有收到确定成功的 Receipt 才返回 Token；失败候选全部丢弃。

如果认证证明已在外部系统先消费，不能声称实现跨系统原子性。宿主须把验证结果转换为短时、用户/App 绑定且可在本地登录事务消费的内部授权记录；外部验证本身不可回滚，失败后允许重新验证，不允许复用裸请求绕过消费检查。

准入淘汰排序使用 `LastSeenAt, CreatedAt, SessionID`，最后一项确保时间相同也确定。只影响同一可信分组，不能从客户端传入待淘汰列表。

## 8. 刷新流程与竞态

1. 根据高熵 Refresh 的 Family locator 定位有限候选，只是查找提示；验证完整摘要后才确认所有权。
2. 按现有规则处理 Public/Confidential Client；Public ClientID 只是绑定，不是客户端身份秘密。
3. 加载绑定 Session、账号版本、Client/App、Family 和策略；检查空闲/绝对期限。无有效 Access Token也可以刷新，但不能绕过 Session 校验。
4. 调用现有 Refresh 轮换核心；Scope/Audience 只能收窄，原 AuthTime/AMR/Assurance 保留。
5. 签名候选 JWT，过期上限受剩余固定寿命约束；原子提交旧 Refresh 消费、新 Refresh 摘要、Access 跟踪及审计。
6. 返回结果前确认提交成功。初版刷新不 Touch Session。

### 8.1 重用检测是必须提交的结果

已消费 Refresh 的摘要匹配时，按现有策略撤销 Family；在本模式下同时撤销所属 Session 和关联 Access Token，防止旧 JWT 继续访问。失败或攻击请求不得仅凭猜中的 FamilyID 触发撤销。

撤销提交失败返回不可用且不返回新 Token；不能把未落库的重用撤销当成已完成。

### 8.2 两次并发刷新

同一版本计算的两个候选最多一个提交。失败方丢弃秘密候选并重载；若发现旧 Token 已消费，执行并提交上述重用撤销。这意味着客户端双重刷新也可能导致整次登录失效，移动端必须 single-flight，不允许默认为合法并发开放重放宽限。

### 8.3 刷新与撤销并发

- 撤销先提交：刷新守卫失败，不能产生有效新 Token；
- 刷新先提交：撤销重载并覆盖新加入的 Token/Family 状态；即使响应稍后才到客户端，也不可在线使用；
- 不得用仅包含旧 Token ID 的撤销快照漏掉新 Token；Session/Family 根状态始终是在线拒绝依据。

## 9. 退出、踢下线与全端失效

命令明确区分 `RevokeSession`、`RevokeGroup`、`RevokeSubject`，不能用可选空字段悄悄扩大范围。

- 本端退出：验证发起者对当前 Session 的所有权，原子撤销 Session、该 Session 全部 Family、关联 Token并记录事件；
- 指定设备踢出：管理员或账号所有者先通过授权/必要 Step-up，目标标识只能用于定位，必须复核 tenant/subject/app；
- 平台退出：按服务端可信分组枚举并撤销，不能直接信任请求 Kind；
- 全端退出/密码重置/账号冻结：原子提升账号 AuthVersion，撤销相关记录并更新组；新登录和刷新提交均比较该版本；
- 已撤销的同范围操作可以幂等成功，不得重复产生业务撤销事件；权限和范围检查仍必须执行。

大规模全端失效可以由 AuthVersion 提升提供即时权威屏障，旧记录清理/通知异步完成；清理不是安全前提。但需保证所有相关用户入口都检查版本，不能仅更新版本后仍允许某条纯 JWT 路径绕过。全端命令的成功必须表示屏障已提交，不能只发布撤销消息。

现有 `logout.Plan`/`LogoutCommitter` 可复用外层语义，但必须扩展到真实 Refresh Family，不能只调用 `ApplyTokenLogout` 更新副本。Push/通知/远端 IdP Logout 通过 Outbox 执行，不属于本地立即撤销的前置条件。

## 10. 多平台准入策略

采用多个服务端分组约束的交集，例如：

```text
tenant + subject + app + all        <= 3
 tenant + subject + app + mobile    <= 1  // ios/android 合计
 tenant + subject + app + web       <= 2
```

`PlatformClass` 从注册 Client 和服务端平台映射推导；同一 Client 承载多平台时可使用受审映射，但不得把自报平台当作设备真实性保证。设备 ID 仅用于展示/风险线索，不作为唯一可信主键。

登录计划携带所有匹配组的 ExpectedVersion。锁/CAS 包括空组和成员变化，防止幻读；多组淘汰计算应确定且不重复计数，原子提交后所有组同时满足上限。策略变化也要有版本守卫；后台收紧策略的即时淘汰是独立受审命令，不在每次 API 请求隐式执行。

## 11. 幂等、超时与响应丢失

- 初版采用严格一次性 Refresh，不提供“重复返回上一份 Token”的幂等缓存。
- OperationID 与规范化请求指纹原子记录；指纹涉及秘密时只保存合适的单向摘要，不保存请求正文。
- SDK 不自动重试已消费证明；宿主只有在确定未提交时才可基于新快照重新计算。
- 提交返回未知时，按 OperationID 查询状态；确认已提交但客户端没有收到秘密，返回 `reauthentication_required` 或等价恢复提示，不能生成第二份 Token 冒充同次结果。
- 重复请求不返回旧明文、不重新签发；客户端如仍持有旧 Refresh 应放弃自动循环刷新并重新认证。
- 普通查询、撤销可以安全幂等重试；必须先明确前一提交结果和操作指纹。

此选择牺牲部分网络重试体验以保留不持久化秘密和严格重用检测。未来若增加恢复协议，需要独立威胁模型与设计，不在本期偷偷加入宽限。

## 12. 错误、审计与可观测性

新增稳定错误码候选，实施时纳入 `sdkerr` 命名规范：绑定无效、Session 失效、版本失效、准入拒绝、提交冲突、状态不可用、提交结果未知、需要重新认证。

| 场景 | 外层语义 |
|---|---|
| 无效/撤销/过期/版本失效 | 认证拒绝；HTTP 401；Token Endpoint 合规 `invalid_grant` |
| Step-up 不足 | 保留 `auth.step_up_required`，不可降级成普通刷新 |
| 登录数量拒绝 | 显式受控业务错误，不伪装密码错误，不泄漏其他设备详情 |
| 存储/Provider 不可用 | unavailable；HTTP 503 或合规协议服务错误 |
| 内部 CAS 冲突 | 不返回候选秘密，受控重载或恢复提示 |
| 未知提交结果 | 不宣称成功或回滚，指导查询/重新认证 |

审计包括 OperationID、计划版本、作用域、原因、Session/Family 引用、认证版本变更、淘汰数量；不含任何秘密。拒绝事件和未提交的候选事件应明确区分，不能将签发候选记为登录成功。指标包括状态读取延迟、拒绝原因、CAS 冲突、重用检测、撤销提交延迟、Touch 失败、未知提交结果，不以账号/Token 原文作为高基数标签。

## 13. 兼容与上线

1. 新模式显式配置；普通 M2M/OIDC 等现有模式不自动变为用户 Session 模式。
2. 严格入口不接受无绑定旧 Token；推荐重新登录，而非解析旧 JWT 后补一条“可信绑定”。
3. 历史 Family 没有可靠来源时不可自动挂靠；可以在隔离旧入口完成旧寿命后强制重登，但不能称其具备新模式保证。
4. 增量扩展公共字段时评估 JSON、严格解码和外部调用方；迁移文档说明 AuthVersion 类型、profile 与 SchemaVersion。
5. 新模式开启前校验 Provider、所有认证入口、时钟、事务能力、版本索引、准入组语义及生命周期策略。缺配置时启动/构造失败，不能运行时静默离线放行。
6. 示例使用内存事务 Fake 和故障注入，明确不是生产存储。真实宿主验收包括多节点、数据库隔离、提交未知、网络丢包、主从切换与业务栅栏。

## 14. 验收与关联文档

详细测试矩阵及交付顺序见 [任务清单](../tasks/mobile-session-lifecycle/README.md)。既有依据：

- [SDK 与宿主边界](sdk-host-boundary.md)
- [宿主接入指南](host-integration.md)
- [凭证与 Refresh](credentials.md)
- [签名密钥与 JWT](keys-and-jwt.md)
- [OIDC 协议与状态](oidc.md)
- [安全上下文与增强认证](step-up-and-security-context.md)

本设计不把现有单聚合 CAS 或已通过的 Refresh 并发示例等同于未来跨聚合事务已完成。所有新增接口、故障语义和安全保证必须有对应测试后才能宣布实现。
