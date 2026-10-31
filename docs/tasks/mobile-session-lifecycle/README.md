# 移动端登录生命周期实施任务

> 状态：设计完成，代码待实现。以下勾选只代表后续验收完成，不能因现有局部能力存在而提前勾选。

## 设计入口

- [SDK 与宿主边界定义](../../security/mobile-session-boundary.md)
- [实现设计](../../security/mobile-session-design.md)

目标：可信 JWT—Session—Refresh Family 绑定、统一在线判定、登录/刷新/撤销原子编排。遵循纯 SDK 边界，不引入生产数据库、Redis、HTTP Server 或设备 UI。

## T01：模型、版本与安全契约（P0）

- [ ] 确认 `authn/loginstate`、`loginflow` 包划分和无循环依赖。
- [ ] 定义 Binding、SchemaVersion、稳定 Session 根、不可变 Family 归属。
- [ ] 定义正 uint64 AuthVersion 及现有 int64 安全转换规则。
- [ ] 定义计划、ExpectedVersions、只读守卫、OperationID、CommitReceipt 和提交结果分类。
- [ ] 增加稳定 sdkerr 错误码，说明对外信息隐藏规则。

验收：空值、负数转换、溢出、未知版本、跨 tenant/issuer/subject/app/client/session/family 绑定全部拒绝；纯转换不修改输入快照，失败无部分变更。

## T02：JWT 与认证上下文贯通（P0，依赖 T01）

- [ ] 扩展 TokenIdentity、JOSE Claims/wire、Issuer、OAuth Intent、BearerIdentity 和认证适配。
- [ ] 定义 Access profile 与 Access `sid`、`refresh_family_id`；不混用 ID Token。
- [ ] 定义服务端强制 `RequireUserSession` 配置，缺 Provider/字段时失败关闭。
- [ ] 签发后 Finalize 比较最终 Claims 与计划，保留 Scope/Audience 和认证证据。

验收：Claims 签发/验签/认证往返；删除 profile/sid/family/version 无法降级；Issuer 替换绑定被拒绝；ID Token 不能冒充 Access；M2M/AppGrant/委托路径不退化。

## T03：统一在线生命周期判定（P0，依赖 T01/T02）

- [ ] 实现一致快照 Resolver 契约和纯 EvaluateLifecycle。
- [ ] 检查账号/Client/App、认证版本、Token/Session/Family 状态和期限。
- [ ] 保留 JWT 最窄 Scope/Audience，不从 Session 扩权。
- [ ] 为 JOSE/Bearer/UserInfo/Introspection 提供统一适配，避免重复加载和 Context 偷传。
- [ ] 明确严格读取、禁用陈旧正向缓存及 unavailable 错误传播。

验收：未知 Token、撤销、空闲/绝对到期、Family 到期、版本不一致、Claim/记录不一致均拒绝；恰好到期拒绝；存储故障不离线放行；内省 Caller 隔离与 inactive/服务错误分类正确。

## T04：登录准入及跨聚合提交（P0，依赖 T01–T03）

- [ ] 实现 PlanLogin、Finalize、跨聚合 Committer 契约。
- [ ] 将授权码/内部单次授权记录消费纳入同一提交单元。
- [ ] 实现多个并发组、RejectNew/EvictOldest、确定性淘汰。
- [ ] 登录比较账号安全版本、策略版本及所有分组版本。
- [ ] 内存示例提供全有或全无提交、冲突和故障注入；不保存秘密。

验收：两个节点面对空组并发登录仍不超限；多组限额同时满足；同时间淘汰顺序确定；淘汰 Session/Family/Token 与新登录一起提交；签名失败、版本冲突、事件提交失败不消费证明、不返回候选秘密。

## T05：Refresh 原子编排（P0，依赖 T04）

- [ ] Family 加入不可变绑定，复用现有摘要/轮换核心。
- [ ] 刷新前检查 Session 空闲/绝对期限及账号版本，提交时再次检查。
- [ ] 旧 Refresh 消费、新摘要、Access 跟踪及事件原子提交。
- [ ] 重用检测原子撤销 Family、所属 Session 和关联 Access。
- [ ] Refresh 不续活、不更新 AuthTime/AMR/Assurance，不延长固定截止时间。
- [ ] 明确 single-flight、未知提交结果与无明文重试恢复规则。

验收：并发轮换最多一个提交；失败候选不可发布；重载后重用撤销必须持久化；猜测 FamilyID 不能撤销别人；跨 Client/tenant 拒绝；Scope/Audience 只能收窄；签名和提交失败不泄漏；响应丢失不返回旧秘密也不自动二次签发。

## T06：退出、踢下线与全端版本屏障（P0，依赖 T04/T05）

- [ ] 显式区分 Session/Group/Subject 撤销范围，校验所有权或管理权限。
- [ ] 与现有 logout/OIDC 计划衔接，撤销真实 Family 而非仅 Token 副本。
- [ ] 本端退出原子撤销关联记录；全端退出/冻结/密码重置原子提升版本。
- [ ] 登录/刷新/撤销相互冲突后受控重载，避免漏掉新 Token 或新 Session。
- [ ] 已撤销命令幂等；通知和远端退出仅通过 Outbox。

验收：刷新与撤销两种提交顺序都安全；全端退出与新登录无漏网插入；提交后的在线检查立即拒绝；跨账号/应用/租户目标不能扩大撤销；通知失败不恢复登录；已通过校验的在途请求边界被明确测试和说明。

## T07：活动续活（P1，依赖 T03/T06）

- [ ] 定义可信 Interactive/Background/Refresh 分类和 TouchIntent。
- [ ] 条件提交 Touch，重新检查版本、撤销及提交时期限。
- [ ] 在业务不可逆副作用之前完成续活准入；不因迟到 Touch 重放业务。
- [ ] 初版不做延迟批量 Touch；未来节流必须单独设计精度边界。

验收：只有合格活动更新 LastSeenAt；后台与刷新不能永久保活；到期后迟到 Touch 不复活；时间不回退/未来化；Touch 与撤销并发安全；固定寿命不延长，Step-up 证据不变。

## T08：集成、迁移及发布检查（P1，依赖 T01–T07）

- [ ] 增加端到端内存示例：登录 → API → 活动 → 刷新 → 踢出 → API/刷新拒绝。
- [ ] 增加交叉故障/并发矩阵，运行全仓测试、race、vet 与安全扫描。
- [ ] 更新 README、功能指南、宿主接入和实际测试路径，明确新旧模式保证。
- [ ] 给出旧 Token/Family 重新登录迁移策略及构造时配置检查。
- [ ] 给出宿主真实数据库、多节点、主从切换、提交未知及业务栅栏验收清单。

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
