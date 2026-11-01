# 移动端登录生命周期：SDK 与宿主边界定义

> 状态：边界规范；代码部分实现，尚无完整登录/刷新/撤销端到端能力。实际实现范围见 [实现说明](../../loginflow/README.md) 和 [实施任务清单](../tasks/mobile-session-lifecycle/README.md)，方案见 [实现设计](mobile-session-design.md)。

## 1. 目标与适用范围

建立用户移动端的以下安全闭环：

1. JWT Access Token、服务端 Session、Refresh Family 之间具有可验证、不可由客户端替换的关联；
2. 在线请求、刷新、内省和退出使用一致的当前状态判定；
3. 登录、刷新、踢下线在宿主原子提交边界中执行，防止并发登录超限、撤销后继续刷新、未提交 Token 泄漏；
4. 支持短期 JWT、空闲超时、绝对超时、按平台并发控制及全端失效；
5. 保留现有 Step-up 语义，不把刷新、续活或换设备视为重新认证。

本设计是显式启用的 `UserSession` 安全模式，不把服务端在线检查强加给所有 JWT。M2M、Client Credentials、AppGrant、Token Exchange、RunAs 等继续使用各自的凭证生命周期；不得套用普通用户模式而跳过原来的验证器。

沿用 [SDK 与宿主职责边界](sdk-host-boundary.md)：SDK 不启动服务、不选择数据库、不实现 Redis/SQL/Outbox、不存储明文 Token。

## 2. 当前事实与缺口

以下为设计编写时的基线缺口；新增实现进度以任务清单为准，不是对历史评审中“已闭环”结论的扩大解释。

| 当前能力 | 实现位置 | 本设计需补齐的边界 |
|---|---|---|
| JWT 签名与时间校验、可注入状态检查 | `jose/issuer.go`、`jose/verifier.go` | 用户模式必须启用状态检查，且不能按缺失字段降级 |
| JWT `auth_version` | `jose/model.go` | 普通验签不自动比较账号当前版本；统一版本类型和检查 |
| Session 空闲/绝对时间、认证版本、数量检查 | `authn/session_evaluator.go` | Bearer 链路未自动调用；数量限制不是登录原子准入 |
| Session Touch、Revoke、超额淘汰 | `authn/session/machine.go` | 现有 Rotate 改 ID 并重置 CreatedAt；不能直接当作稳定移动登录根 |
| Refresh 轮换、Client 绑定、重用撤销 | `credential/refresh/refresh.go` | Family 未绑定 Session/App/认证版本，刷新未自动检查 Session |
| Refresh 兑换并保留原认证时间 | `oauthflow/refresh.go` | 需纳入统一提交单元和生命周期校验 |
| Token 跟踪、撤销、内省、CAS | `oidc/token_state.go` | 有 SessionID/FamilyID 元数据，但不是完整可信关联；现有后端只检查 Token 记录 |
| 退出计划和宿主提交接口 | `logout`、`oidc/logout_binding.go` | 必须同时撤销真实 Refresh Family，不能仅撤销跟踪副本 |
| 认证强度/方式/新鲜度检查 | `authn/stepup.go` | 本设计仅衔接可信证据，不实现交易级二次认证 |

## 3. 不可违反的安全约束

### B01：身份和关联来源

- Tenant、Subject、App、Client、Session、Family 和平台分组均来自可信认证结果、注册信息和服务端记录。
- 客户端提供的 `sid`、`family_id`、设备 ID、平台 Header、JWT 未验证 Payload 只能作为非可信输入；不能决定加载哪个账号或扩大撤销范围。
- 移动端是 Public Client，不给 App 内置 Client Secret 充当可信客户端证明。初始 OAuth 登录使用 Authorization Code + PKCE。
- 服务端验证后的 JWT Claims 与持久化绑定必须逐项一致，签名有效不代表关联有效。

### B02：稳定登录根

- 一个 Session 表示一次可独立撤销的设备登录，是该次登录的稳定根。
- 一个 Family 只能属于一个 Session，绑定在 Family 创建后不可修改；一个 Session 可以持有多个历史 Family，但初版最多一个有效 Family。
- Refresh 轮换只改变当前 Refresh Token，不改变 SessionID、FamilyID、原始登录时间、绝对截止时间或认证版本。
- 不能用现有 Session Rotate 重置时间来实现续期；需要更换传输凭据时保留稳定登录根，或另行设计完整的原子关联迁移。

### B03：撤销和时间单调性

- 撤销不可恢复；重新认证创建新的 Session/Family，不“激活”旧记录。
- 空闲截止时间基于可信 `LastSeenAt + IdleTTL`；绝对截止时间基于原始登录时间和固定截止时间，两者都必须满足。
- Family 轮换不延长其固定截止时间；JWT 到期不能通过 Touch 改写。
- Refresh 不更新 `AuthenticatedAt`、AMR 或 Assurance，不能刷新出“刚完成 MFA”的证据。
- 有效状态由 Token、Session、Family、账号/Client/App 状态和认证版本共同决定，缺失、矛盾或未知版本一律拒绝。

### B04：安全写入必须原子

以下内容不能通过几个独立 CAS 假装实现原子事务：

- 登录准入和计数、淘汰旧登录、新 Session/Family/Token、授权码消费、认证版本/账号状态守卫、审计和 Outbox；
- 刷新旧 Token 消费、新 Token 与 JWT 跟踪、Session 活动更新、Family 版本和撤销守卫；
- 撤销 Session、Family、关联 Token 以及审计；全端退出时还包括认证版本提升和并发新登录守卫。

宿主必须提供同一原子提交域、可串行化事务或具备等价条件检查能力的聚合 CAS。若当前基础设施做不到，则不能启用本文的严格模式。异步补偿不能充当“立即失效”的依据。

### B05：提交前不发布秘密

- 签发计算成功不代表登录/刷新成功。
- Access/Refresh 明文只能在原子提交确定成功后返回；签名候选、CAS 失败候选、响应丢失后的旧候选不得发布。
- 未知提交结果必须查询操作状态或重新建立登录，不能凭超时判定回滚后盲目重试。
- State、Event、Outbox、幂等记录、日志和错误不包含 Token、密码、验证码或 WebAuthn 响应明文。

### B06：立即失效有明确的一致性边界

严格模式下，成功撤销提交之后开始的在线校验，必须看到撤销状态并拒绝。校验采用可信权威数据源/具有同等一致性保证的读取；禁止异步副本或普通正向 TTL 缓存继续放行。

已经在撤销之前通过检查的在途请求可能继续完成。转账等要求“撤销后业务也不得提交”的操作，必须在业务提交点再次检查版本/栅栏，且与业务状态修改处于同一有效原子边界；普通中间件无法提供这项保证。

若未来允许有界陈旧模式，必须单独命名、显式声明最长撤销延迟，不能称为立即失效，不能静默降级。

### B07：并发上限是准入约束

登录事务检查并更新服务端权威分组计数/版本，而不是先数再分别创建。仅锁已有 Session 行不能防止空集合中的并发插入。

允许 `RejectNew` 或 `EvictOldest` 两种明确策略；新登录淘汰旧登录时，必须同时撤销旧 Family 和关联 Token。多组约束必须全部满足，任何失败都不产生部分淘汰。

### B08：错误不能被弱化

身份无效、撤销、超时、版本不匹配等认证拒绝与存储不可用必须区分。存储故障禁止回退到离线 JWT 放行。未知/跨租户目标对外返回一致的低信息错误，管理端详情必须经过授权并审计。

## 4. 职责分配

| 项目 | SDK 实现/定义 | 宿主实现 |
|---|---|---|
| 可信关联 | 模型、不可变性、一致性校验、版本规则 | 从认证结果装配、唯一约束、查询及持久化 |
| 生命周期 | 纯时间/状态/版本判定、错误码 | 时间同步、当前账号/应用事实、策略加载 |
| 在线验证 | Resolver 契约、纯评估、JOSE/认证适配 | 权威一致读取、隔离、故障处理 |
| 活动续活 | 活动类型、Touch 计划、截止时间校验 | 接口标记、节流、条件提交，防后台保活 |
| 登录/刷新/撤销 | 命令、计划、守卫集合、事件和提交契约 | 跨聚合原子事务、锁/CAS、重试和查询提交结果 |
| 并发登录 | 规范化分组、确定性淘汰算法 | 可信平台分类、分组原子计数/版本 |
| 幂等 | 操作 ID、指纹、重放规则 | 原子操作记录，不保存秘密响应 |
| HTTP/设备 | 可复用错误及认证适配 | Endpoint、UI、Push、设备列表和访问控制 |
| Step-up | 现有证据和要求检查 | 实际密码/OTP/Passkey 验证、交易绑定 |

SDK 可定义专门的原子提交接口，但不抽象通用 `Begin/Commit/Rollback`，也不在状态机内部隐式调用多个仓储提交。

## 5. 明确非目标

- 完整 IAM 服务、移动端 SDK、设备指纹引擎、可信硬件认证；
- 平台 Header/设备 ID 的密码学真实性；平台分类不是设备证明；
- 交易级签名、一次性支付授权和完整 Passkey Ceremony；
- 对所有 M2M/委托 Token 强制有用户 Session；
- 跨独立数据库的通用分布式事务或自动 Saga；
- 撤销已经完成的业务操作，或让普通 JWT 中间件阻止所有在途请求；
- 服务端保存可恢复的 Refresh 明文，用于网络重试返回相同秘密。

## 6. 完成定义

只有 [实施任务清单](../tasks/mobile-session-lifecycle/README.md) 中对应验收完成，才能更新“已实现”说明。SDK 的单元/内存契约测试不替代宿主的真实数据库、多节点、故障恢复和业务栅栏验收。

发生冲突时：本设计不能放宽既有 Scope/Audience、Tenant、Delegation、AppGrant、OAuth/OIDC 和 Step-up 边界。后续修改需要同步两份设计和测试矩阵。
