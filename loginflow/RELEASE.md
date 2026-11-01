# 移动端生命周期迁移与发布检查（T08）

## 1. 真实完成范围

已落地：可信绑定/版本契约、严格 Access 在线校验、Public Client 登录与轮换、重用级联撤销、Session/平台/Subject 撤销、版本屏障、本地 OIDC Logout、条件活动续活，以及完整 SDK 内存集成旅程。

Confidential Client Refresh 可信证明、Refresh 内省、直接 OAuth Code 原子建链已在后续补齐，见 [ADAPTERS.md](ADAPTERS.md)。本页原上线责任划分不变。真实数据库、多节点、远端 IdP 和产品 UI 永久属于宿主。本期完成不代表所有待办关闭，也不代表示例 HTTP 服务已经切换到这些严格生命周期入口。

## 2. 可执行验收入口

```bash
# 完整 SDK 内存旅程，不是网络 E2E
go test -count=1 ./loginflow -run TestMobileLifecycleIntegration -v

# SDK 级故障、并发顺序与边界矩阵
go test -count=1 ./loginflow ./authn/loginstate ./credential/refresh ./jose ./oidc
go test -race -count=1 ./...
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

`lifecycle_integration_test.go` 使用真实 EdDSA、严格 Resolver 和 BearerAuthenticator，覆盖登录 → API → 后台无写入 → 前台 Touch → 越过原空闲期限仍可访问 → Refresh → MFA 新鲜度仍不足 → Provider 故障 → 踢出 → 旧/新 API 与 Refresh 均拒绝。

| 风险 | 实际回归路径 |
|---|---|
| 空组并发登录、单赢家与证明不误消费 | `login_test.go: TestConcurrentEmptyGroupLoginSingleWinner` |
| 多组、确定性淘汰、拒绝优先 | `admission_test.go` |
| 签名/替换/审计/版本/期限/未知提交失败 | `login_test.go`、`refresh_test.go` |
| 两次 Refresh 最多一个提交，重用撤销可靠保存 | `refresh_test.go: TestConcurrentRefreshSingleWinnerThenPersistReuseRevocation` |
| Refresh 与 Session 撤销两个顺序 | `revoke_race_test.go` |
| 全端屏障与新登录两个顺序 | `revoke_race_test.go` |
| 刷新与登录淘汰两个顺序 | `refresh_race_test.go` |
| Touch 与撤销、迟到过期、失败不进业务 | `touch_test.go` |
| JWT 撤销即时检查与在途栅栏边界 | `revoke_online_test.go` |
| 状态源故障与 refresh 不伪造 MFA | `lifecycle_integration_test.go`、`jose/user_session_test.go` |
| 绑定 Family 不能走旧 Refresh 入口 | `refresh_boundary_test.go` |

两种顺序测试用于验证冲突与重载语义，真正并发测试还包括登录/刷新单赢家及 race 检查。它们不证明具体生产数据库的隔离等级。

## 3. 迁移方案

### 新旧 Token 不混用

1. 新严格入口使用服务端强制 `RequireUserSession=true` 和权威 Resolver；缺 Provider 构造失败。
2. 旧 JWT 即使签名有效，只要没有完整 profile/sid/family/auth_version，就不得进入严格入口。不能自动补默认值，不能按“缺字段”降级。
3. 没有可信来源的旧 Family/Session 不挂靠，不使用客户端提交的 sid/family 回填元数据；推荐重新登录，创建全新可信链。
4. 如业务必须保留旧模式，用显式隔离的入口/客户端策略和固定下线时间，不声称其具备立即撤销/空闲超时保证。不能把普通 M2M、RunAs、AppGrant 混入用户命名空间。
5. 绑定 Family 不接受旧 `Rotate` / `RotateForClient` 或原 OAuth Refresh 入口；新链调用 `loginflow.Refresh`。Public Client 用普通入口；Confidential Client 用 WithClientVerifier 专门入口。

### 数据与序列化

- Scope 主键含 issuer/tenant/internal subject；不能只用 sub 或 jti 查询全局记录。
- 使用 SchemaVersion=1；未知版本拒绝。AuthVersion 使用正 uint64，legacy int64 转换拒绝零、负数和溢出。
- 首次生成 Family 时设置不可变 LoginBinding，SessionRoot/FamilyRoot 与真实聚合保持同一事务一致。
- Token 跟踪的 `Consumed` 默认为 false，已轮换 Refresh 设为 true；不能把消费误作整个 Family 撤销。
- 所有写入口采用同一整用户聚合版本与 Scope 规则；禁止一条旧 CRUD 写路径绕过版本推进。
- Resolver 的 Record 必须来自签发时持久化事实，不得将请求 Claims 原样视作权威记录。完整认证证据投影应原子保存或从可信持久记录还原。
- PlanDigest 采用 SDK 的完整计划规范 JSON+SHA-256；不要用数据库自行排序/裁剪字段后的表示替代。未来格式变化需要版本化。

### 回滚策略

新模式失败时关闭新登录入口/提示重新认证，而不是切回离线验证。回滚代码前先停发新 profile，评估绑定 Family 的低层轮换拒绝与序列化兼容；不要删除版本屏障或撤销事实以恢复旧版本可用。秘密候选/响应不纳入迁移文件、审计或幂等缓存。

## 4. 上线前装配检查

这些是宿主上线阻断项，不是 SDK 可以用布尔字段替宿主证明的能力：

- [ ] 严格 Issuer/Verifier 在所有相关 API、UserInfo、Access 内省上统一启用；无弱备用入口。
- [ ] Resolver 使用权威一致数据源，Provider 错误传播为 unavailable；无正向陈旧缓存放行。
- [ ] LoginProof 与 RevocationAuthority 是可信内部事实；权限/Step-up、版本和期限在提交时重新检查。
- [ ] 提交比较全部存在/不存在版本，空组并发不超限；跨 Session/Family/Token、Proof、组、账号屏障与事件全有或全无。
- [ ] 账号启用/认证版本变化推进 AccountVersion；App/Client/策略变化推进相应 PolicyVersion。
- [ ] 初始登录时钟对齐 JWT 秒精度；Issuer/RefreshMachine/Plan 使用一致时刻；提交使用可信当前时间再次判断原期限。
- [ ] 操作记录绑定 Scope+OperationID+Fingerprint；未知提交可权威查询，不能误判回滚；重复结果不重放秘密。
- [ ] Interactive 分类来源于服务端，Touch 成功后才进不可逆业务；后台/Refresh 不保活。
- [ ] 客户端刷新 single-flight；安全保存 Refresh，避免日志/崩溃收集上传凭证。
- [ ] 通知和远端效果通过幂等 Outbox；通知失败不影响撤销。
- [ ] 强业务提交比较账号/Session 栅栏，且与业务写入处于有效共同原子边界。

构造器只能检查字段/Provider 是否存在，无法检查某个宿主 Provider 实际使用主库还是副本、SQL 隔离是否正确；不能将构造成功当成以上验收完成。

## 5. 宿主真实多节点故障验收

- [ ] 至少两个服务实例同时对空组登录和同一 Refresh 操作，证明至多一次提交。
- [ ] 登录/刷新与全端退出、账号冻结、密码重置并发，无旧版本漏网插入。
- [ ] 在状态/证明/审计/Outbox 写入各阶段故障注入，无部分提交；签名失败不消耗证明。
- [ ] 数据库主从切换、网络分区、事务提交响应丢失后查询操作结果；未知不能盲目消费重试。
- [ ] 撤销成功后跨实例新检查立即拒绝；异步读副本/缓存不能继续放行。
- [ ] 跨租户、跨账号、平台/应用范围攻击、Authority 过期/撤权在重放时仍拒绝。
- [ ] 迟到 Touch 不复活；后台心跳不能无限延长；时间回退/漂移有监控和失败策略。
- [ ] 转账等业务栅栏实测，而非只验证中间件返回状态码。
- [ ] 审计/Outbox 重试幂等、无秘密；性能/容量/限流、备份恢复和密钥轮换完成验收。

以上项目由宿主团队记录环境、版本、证据及负责人，SDK 仓库不代填完成。

## 6. 本轮本地验证记录

Go toolchain：`go1.26.10 windows/amd64`。

已运行 `govulncheck@latest`：扫描工具解析为 `golang.org/x/vuln v1.9.0`，符号可达结果为 **0 个影响当前调用路径的漏洞**。另报告导入包 2 个、依赖模块 1 个未被当前代码调用的漏洞；这不是“依赖完全没有漏洞”，verbose 明细：GO-2026-6866、GO-2026-6860 位于 x/net v0.60.0，修复版 v0.62.0；GO-2026-5932 是 x/crypto/openpgp 不安全/不维护公告，当前代码不使用它，公告无修复版本。本任务未自动升级依赖，发布前仍需维护者评估与升级。扫描随漏洞数据库变化，应在发布 CI 重跑，不能永久依赖此结果。

本轮非缓存 `go test -count=1 ./...`、`go test -race -count=1 ./...` 和 `go vet ./...` 均通过；具体结果以任务清单和本次实际执行输出为准，不将已有 HTTP 示例历史验收数据冒充新增生命周期网络验收。
