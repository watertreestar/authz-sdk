# 移动端登录生命周期实施任务

> 状态：T01、T02 已实现；T03 已实现 Access JWT 在线判定及 API/UserInfo/内省适配，Refresh 真实秘密只读内省已补齐；T04 已实现（本地单次授权记录路径）；T05 的 Public Client 原子刷新路径已实现，Confidential Client 证明适配及 Refresh 内省已补齐；T06 已实现本地命名空间撤销与版本屏障；T07 条件活动续活已实现；T08 的 SDK 内存集成、迁移文档及本地发布检查已完成；不代表全部产品待办或宿主生产验收关闭。勾选只代表对应范围已验收，不代表宿主生产事务已落地。

当前实现路径：`authn/loginstate`（绑定、版本、守卫、评估器），`loginflow/plan.go`（计划与宿主原子提交契约），`jose/user_session.go`、`jose/finalize.go`（严格模式与签发校对），`oidc/user_session_backend.go`（Access 内省）。登录规划器见 `loginflow/login.go`、签发/提交入口见 `loginflow/finalize.go`、多组准入见 `loginflow/admission.go`。`loginflow/login_test.go` 的内存宿主示例验证原子提交、故障回滚与并发；不是生产数据库。Public Client 刷新规划器见 `loginflow/refresh.go`，接入边界见 `loginflow/REFRESH.md`；独立撤销与本地 OIDC 退出适配见 `loginflow/{revoke,revoke_validate,logout_adapter}.go`，接入约束见 `loginflow/REVOKE.md`。

## 设计入口

- [SDK 与宿主边界定义](../../security/mobile-session-boundary.md)
- [实现设计](../../security/mobile-session-design.md)

目标：可信 JWT—Session—Refresh Family 绑定、统一在线判定、登录/刷新/撤销原子编排。遵循纯 SDK 边界，不引入生产数据库、Redis、HTTP Server 或设备 UI。

## T01：模型、版本与安全契约（P0）

- [x] 确认 `authn/loginstate`、`loginflow` 包划分和无循环依赖。
- [x] 定义 Binding、SchemaVersion、稳定 Session 根、不可变 Family 归属。
- [x] 定义正 uint64 AuthVersion 及现有 int64 安全转换规则。
- [x] 定义计划、ExpectedVersions、只读守卫、OperationID、CommitReceipt 和提交结果分类。
- [x] 增加稳定 sdkerr 错误码，说明对外信息隐藏规则。

验收：空值、负数转换、溢出、未知版本、跨 tenant/issuer/subject/app/client/session/family 绑定全部拒绝；纯转换不修改输入快照，失败无部分变更。

## T02：JWT 与认证上下文贯通（P0，依赖 T01）

- [x] 扩展 TokenIdentity、JOSE Claims/wire、Issuer、OAuth Intent、BearerIdentity 和认证适配。
- [x] 定义 Access profile 与 Access `sid`、`refresh_family_id`；不混用 ID Token。
- [x] 定义服务端强制 `RequireUserSession` 配置，缺 Provider/字段时失败关闭。
- [x] 签发后 Finalize 比较最终 Claims 与预先固定的 Access 候选，保留 Scope/Audience 和认证证据；完整跨聚合计划装配归 T04。

验收：Claims 签发/验签/认证往返；删除 profile/sid/family/version 无法降级；Issuer 替换绑定被拒绝；ID Token 不能冒充 Access；M2M/AppGrant/委托路径不退化。

## T03：统一在线生命周期判定（P0，依赖 T01/T02）

- [x] 实现一致快照 Resolver 契约和纯 EvaluateLifecycle。
- [x] 检查账号/Client/App、认证版本、Token/Session/Family 状态和期限。
- [x] 保留 JWT 最窄 Scope/Audience，不从 Session 扩权。
- [x] 为 JOSE/Bearer/UserInfo/Access Introspection 提供统一适配，避免重复加载和 Context 偷传。
- [x] 补齐 Refresh Introspection 真实秘密验证和统一生命周期适配；独立 RefreshIntrospector，先授权 Caller，故障不伪装 inactive。
- [x] 明确严格读取、禁用陈旧正向缓存及 unavailable 错误传播。

验收：未知 Token、撤销、空闲/绝对到期、Family 到期、版本不一致、Claim/记录不一致均拒绝；恰好到期拒绝；存储故障不离线放行；内省 Caller 隔离与 inactive/服务错误分类正确。

## T04：登录准入及跨聚合提交（P0，依赖 T01–T03）

- [x] 实现 PlanLogin、FinalizeLogin、CommitAndPublishLogin、Login 与跨聚合 Committer 契约。
- [x] 内部单次授权记录与直接 OAuth Code 两种路径均支持原子建链；PlanOAuthLogin 复用 code/PKCE/consent 验证，OAuth 状态同计划提交。
- [x] 实现多个并发组、RejectNew/EvictOldest、确定性淘汰。
- [x] 登录比较账号安全版本、策略版本、整份 Session/Family/Token 版本及所有受影响分组版本（含空组）。
- [x] 内存宿主契约示例提供全有或全无提交、冲突和故障注入；持久状态/事件/操作记录不保存秘密。

实现与测试：`loginflow/{login,login_model,admission,finalize,validate}.go`；`loginflow/{login,admission,validate}_test.go`。覆盖真实 EdDSA 签发后在线验证、空组并发单赢家、多组淘汰、淘汰回滚、签名/替换/审计失败、账号/策略/分组冲突、提交时超时、未知结果查询、重放禁止发布、完整计划无 Token 明文。宿主仍需实际数据库多节点验收。

验收：两个节点面对空组并发登录仍不超限；多组限额同时满足；同时间淘汰顺序确定；淘汰 Session/Family/Token 与新登录一起提交；签名失败、版本冲突、事件提交失败不消费证明、不返回候选秘密。

## T05：Refresh 原子编排（P0，依赖 T04）

- [x] Family 加入创建时不可变绑定，复用现有摘要/轮换核心；旧轮换入口拒绝绑定 Family。
- [x] 刷新前检查 Session 空闲/绝对期限及账号版本，定义提交时守卫并在宿主示例再次检查。
- [x] 旧 Refresh 消费、新摘要、Access 跟踪及事件原子提交（Public Client 路径）。
- [x] 重用检测原子撤销 Family、所属 Session 和关联 Access，并推进相关分组。
- [x] Refresh 不续活、不更新 AuthTime/AMR/Assurance，不延长固定截止时间。
- [x] 明确 single-flight、未知提交结果与无明文重试恢复规则。
- [x] Confidential Client 可信客户端证明适配：独立 verifier 入口、注册版本守卫；Public 入口不接受客户端自报已认证。

实现：`credential/refresh/inspect.go`、Family.LoginBinding、`loginflow/{refresh,refresh_validate}.go`；验证：`loginflow/{refresh,refresh_race,refresh_boundary}_test.go`。接入与限制见 [REFRESH.md](../../../loginflow/REFRESH.md)。

验收：并发轮换最多一个提交；失败候选不可发布；重载后重用撤销必须持久化；猜测 FamilyID 不能撤销别人；跨 Client/tenant 拒绝；Scope/Audience 只能收窄；签名和提交失败不泄漏；响应丢失不返回旧秘密也不自动二次签发。

## T06：退出、踢下线与全端版本屏障（P0，依赖 T04/T05）

- [x] 显式区分 Session/Group/Subject 撤销范围，要求可信 Authority 所有权/管理权限及提交时版本/期限重检查。
- [x] 与现有 logout/OIDC 本地退出计划衔接，撤销真实 Family 而非仅 Token 副本；不隐式承接远端/跨租户退出。
- [x] 本端退出原子撤销关联记录；Subject 命令提升账号/认证版本，可冻结账号。密码重置需宿主将密码变更与该计划同事务提交。
- [x] 登录/刷新/撤销冲突后受控重载示例，覆盖新增 Token/Session；未知提交不自动重试。
- [x] Session/Group 已撤销命令不重复发业务事件；Subject 同操作 ID 幂等，新操作 ID 刻意再次推进屏障。通知通过 Outbox，未交付不影响本地撤销。

实现与验收：`loginflow/{revoke,revoke_validate,logout_adapter}.go`；`revoke_test.go`、`revoke_race_test.go`、`revoke_online_test.go`。详见 [REVOKE.md](../../../loginflow/REVOKE.md)。全端指完整 issuer/tenant/subject 命名空间，跨组织/远端 IdP 退出不是本期完成范围。

验收：刷新与撤销两种提交顺序都安全；全端退出与新登录无漏网插入；提交后的在线检查立即拒绝；跨账号/应用/租户目标不能扩大撤销；通知失败不恢复登录；已通过校验的在途请求边界被明确测试和说明。

## T07：活动续活（P1，依赖 T03/T06）

- [x] 定义可信 Interactive/Background/Refresh 分类和 TouchIntent。
- [x] PlanTouch 在线重校验，CommitTouch 条件提交；宿主契约及示例重查版本、撤销及原截止时间。
- [x] 明确宿主在业务不可逆副作用之前完成续活准入；测试失败不进业务、不因旧成功回执重放业务（不自动安装 HTTP 路由）。
- [x] 每次合格交互条件写入，不做延迟批量/节流；未来节流须单独设计精度边界。

实现：`loginflow/touch.go`；验收：`loginflow/touch_test.go`。接入顺序及原子提交责任见 [TOUCH.md](../../../loginflow/TOUCH.md)。

验收：只有合格活动更新 LastSeenAt；后台与刷新不能永久保活；到期后迟到 Touch 不复活；时间不回退/未来化；Touch 与撤销并发安全；固定寿命不延长，Step-up 证据不变。

## T08：集成、迁移及发布检查（P1，依赖 T01–T07）

- [x] 增加完整 SDK 内存集成旅程：登录 → 真实 JWT/Bearer API → 后台无续活/前台 Touch → 刷新 → 踢出 → API/刷新拒绝；不是网络 E2E。
- [x] 汇总交叉故障/并发矩阵，执行非缓存全仓测试、race、vet 与 govulncheck。
- [x] 更新 README、功能指南、宿主接入、example 验收范围和实际测试路径，明确新旧模式保证。
- [x] 给出旧 Token/Family 重新登录迁移策略、已有构造/调用期配置检查与宿主装配阻断项；SDK 无法证明外部 Provider 的事务能力。
- [x] 给出宿主真实数据库、多节点、主从切换、提交未知及业务栅栏验收清单（保持未勾选，宿主负责执行）。

实现：`loginflow/lifecycle_integration_test.go: TestMobileLifecycleIntegration`。迁移/矩阵/发布与宿主清单见 [RELEASE.md](../../../loginflow/RELEASE.md)。本轮 Go 1.26.10 下 `go test -count=1 ./...`、`go test -race -count=1 ./...`、`go vet ./...` 通过；`govulncheck@v1.9.0` 符号可达漏洞 0，另有 2 个导入包漏洞（x/net，修复版 v0.62.0）及 1 个未使用模块包公告（x/crypto/openpgp），未在本任务中升级依赖或宣称依赖全无漏洞。

## 尚未关闭的工作

- [x] T03：Refresh 内省，验证真实秘密和当前状态。
- [x] T05：Confidential Client Refresh 可信客户端证明适配。
- [x] 直接 OAuth Code 消费与登录建链专门原子适配；原始认证版本零值/屏障后旧 code 拒绝。

补齐实现与审查见 [ADAPTERS.md](../../../loginflow/ADAPTERS.md) 和 [审查记录](../../review/mobile-session-adapters-review.md)。真实数据库与多节点明确不在本轮范围内。
- [ ] 宿主真实生产环境验收与可选 HTTP 网络旅程（不作为已完成内存 SDK 集成的替代说法）。
- [ ] 维护者评估 x/net v0.62.0 安全升级及 openpgp 公告，发布前重新扫描。

## 最低竞态/故障矩阵

| 场景 | 必须结果 |
|---|---|
| 两次并发登录，同组空集合 | 不超过上限，无部分淘汰 |
| 多组交叠约束 | 原子满足所有约束，不重复淘汰 |
| 两次刷新同一旧 Token | 最多一个轮换提交；重用撤销可可靠提交 |
| 刷新 vs 本端撤销 | 不存在撤销之后可继续使用的新链 |
| 登录/刷新 vs 全端失效 | 旧认证版本不能提交，新认证需读取新版本 |
| Touch vs 过期/撤销 | 不复活，不覆盖撤销状态 |
| 签名/审计/状态写任一失败 | 不部分提交、不返回候选 Token |
| 提交成功但响应丢失 | 不保存/重放秘密，不盲目重试消费证明 |
| 提交结果未知 | 先查操作结果，不能猜测回滚 |
| 状态源不可用/陈旧读取 | 失败关闭，不退回离线 JWT |
| 普通刷新后再次 Step-up | 原认证时间不变，不能刷新出 MFA 新鲜度 |
| 撤销前已准入的业务请求 | 普通中间件允许的边界明确；强保证需业务提交栅栏 |

## 交付约束

每项任务附实现路径、正向/负向/边界/并发测试和宿主契约说明。既有测试通过不代表本清单完成；真实基础设施验收永久属于宿主，内存示例只能证明契约和算法。
