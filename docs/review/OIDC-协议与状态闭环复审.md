# OIDC 协议与状态闭环复审

## 范围与原则

复审覆盖 `oidc/`、`jose/oidc.go`、`jose/jwks.go` 及 `oauthflow/` 的集成。不引入 HTTP Server、网络请求、数据库或后台任务；宿主提供可信输入、快照加载、原子提交和效果执行。JWE、隐式/混合流、Pairwise Subject、动态注册、Front/Back-Channel Logout 不在本次范围。本验收不等同于 OIDC Conformance Suite 认证。

## 六项发现与实施验收

| 编号 | 优先级 | 发现 | 修复与验收证据 | 状态 |
|---|---|---|---|---|
| OIDC-01 | 高 | 请求缺少 prompt/max_age；MaxAge=0 无法区分未指定 | `oauthflow/interaction.go` 增加显式可选 max_age、交互决策；授权码签发前复核。`jose.IDTokenValidation.MaxAgeSet` 表示显式零值。`interaction_test.go` 覆盖静默失败、登录、选择账号、同意；`oidc/closure_test.go` 覆盖跳过 UI 时仍拒绝旧认证 | 核心闭环完成 |
| OIDC-02 | 高 | ID Token 与 UserInfo sub 未统一，跨租户有碰撞风险 | `oidc/subject.go` 按 issuer/tenant/account JSON 元组生成稳定 public subject；两个输出入口共用，Source 不再能覆盖 sub。闭环测试验证一致性与跨租户隔离 | 核心闭环完成 |
| OIDC-03 | 高 | 内部 audience 必填；state/nonce 被 trim；安全要求未明确 | `PrepareAuthorization` 使用可信每客户端配置推导 audience、绑定接收时间，强制 S256；OAuth 核心原样保留 state/nonce。明确本 SDK 额外要求 state/nonce 非空。闭环测试覆盖空白原值保留 | 核心闭环完成 |
| OIDC-04 | 中 | Discovery 缺少 RS256 约束、各端点认证元数据及一致性校验 | 补齐 Token/Revocation/Introspection 认证方法/算法；要求 RS256；`ValidateCapabilities` 对照已装配能力、Client grant/scope/PKCE/认证方法。`capabilities_test.go` 验证配置漂移、缺失算法与认证方法被拒绝 | 核心闭环完成 |
| OIDC-05 | 中 | 撤销/内省/退出主要是接口，缺少实际状态闭环 | `token_state.go` 提供摘要跟踪、归属/租户规则、Refresh Family/Session 撤销、CAS 适配、jose 状态验证器。`BoundLogoutHintVerifier` 真实验签并绑定 Session；Complete 只有提交成功才返回跳转。兑换 Code 再次检查 Consent。闭环测试覆盖授权码→ID Token/UserInfo→Family 撤销→验签/UserInfo/内省拒绝，以及退出失败无重定向 | 核心闭环完成 |
| OIDC-06 | 低 | JWKS 接受 null/缺失 keys；零值输出 keys:null | 拒绝非对象、缺失/null keys；零值输出空数组。`jose/jwks_structure_test.go` 覆盖结构异常并添加 FuzzParseJWKS | 已完成 |

## 验收命令与结果

- `go test ./...`：通过。
- `go vet ./...`：通过。
- `go test ./jose -run '^$' -fuzz '^FuzzParseJWKS$' -fuzztime=3s`：通过，约 58 万次执行，无崩溃。
- 主要新增测试：`oidc/closure_test.go`、`oidc/token_state_test.go`、`oidc/capabilities_test.go`、`oauthflow/interaction_test.go`、`jose/jwks_structure_test.go`。
- `oauthflow/machine_test.go` 增加 Consent 在 Code 签发后被撤销时拒绝兑换的回归测试。

## 宿主 HTTPS 端到端补充验收

此前 `oidc/closure_test.go` 属于 SDK 集成测试，不等同于 HTTP 端到端验收。现已增加可运行的 `example/server/cmd/server/main.go` 主工程、事务锁保护的内存数据库和真实 HTTPS 客户端测试。

- `go test -v -count=1 ./example/server/...`：`TestHTTPSOIDCEndToEnd`、`TestTokenTransactionRollbackAndConcurrentReplay` 均通过。
- `go test -race -count=1 ./example/server/...`：通过，无数据竞争报告。
- `go test ./...`、`go vet ./...`：通过。
- 发现并修复示例宿主 AuthTime 纳秒精度与 JWT 秒精度不一致导致当秒发证失败的问题。
- 覆盖 HTTPS Discovery/JWKS、公钥独立验签、登录 Cookie、授权/PKCE、Token、UserInfo、撤销/内省、退出、事务失败回滚与并发 Code 单次消费。
- 本例不实现 Refresh Grant；Family 撤销仍由 SDK 集成测试覆盖，不能宣称已通过 Refresh HTTP E2E。演示 Consent/固定登录凭证不是生产 UI。

完整用法与覆盖清单见 [内存宿主说明](../../example/server/README.md)。

## 保留的宿主契约与限制

- Host 必须将认证/选择账号/同意证据绑定当前请求；RequestedAt、AccountSelectedAt 和 Caller 不得直接取自客户端输入。
- 发布 Discovery 前，Capabilities 必须来自真实适配器/签发器装配；不能简单复制 Metadata；宿主确保声明算法有真实密钥。
- Code 单次消费、Refresh 单次轮换、TokenState 跟踪和审计需在同一宿主事务中提交。CAS 冲突返回失败供宿主重试，不能先返回 Token 明文。
- Refresh Family 的生成/单次消费/重用检测复用 `credential/refresh`；撤销事务需同时同步该 Family 快照及 TokenState。SDK 不自行调度或持久化。
- LogoutCommitter 必须原子复核和撤销 Session、应用 Token 效果、持久化审计；`ApplyTokenLogout` 将本地退出限制在匹配 Session。
- BoundLogoutHintVerifier 当前只接受有效期内 Hint，需要宿主提供原始 nonce 和 Session 绑定；过期 Hint 和无 Hint UI 流程仍不在此子集。
- Token 状态索引/分片、清理、存储加密、HTTP 标准错误映射、外部 IdP 网络调用仍属于宿主。
