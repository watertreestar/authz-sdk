# 移动端生命周期适配实现与审查

## 范围

本轮补齐 Confidential Client Refresh 可信证明、Refresh 只读内省、直接 OAuth Code 消费与登录建链原子计划。审查 SDK 代码、协议适配和内存事务契约，不实现/验收真实数据库、多节点、网络部署或 UI。

## 审查发现与处理

| 发现 | 处理 | 证据 |
|---|---|---|
| Confidential 证明验证后注册状态可能变化 | 增加 client_registration CAS 守卫，绑定可信 Client.Version；宿主需比较权威注册版本 | TestConfidentialProofFreshnessAndRegistrationCAS |
| 旧 OAuth Code 可能在认证版本屏障后被补成新版本 | Code 保存原始 AuthenticationVersion，兑换时零/不一致拒绝；不能传当前版本伪造 | TestOAuthLoginRejectsPreBarrierCodeAndStaleCandidate |
| 通用 OAuth core 可接受无 challenge 的 code | 严格移动登录适配额外要求 Public S256 challenge | PlanOAuthLogin |
| 独立 code 消费可能在登录失败后不可恢复 | OAuth NextState 与登录同 Plan、同版本守卫；审计失败回滚 | TestOAuthCodeAndLoginAtomicCommitRollbackAndReplay |
| Refresh 内省可误把已消费 token 或 locator 当有效 | 完整 HMAC 验证 + Current 状态 + 统一生命周期；Caller 先授权 | TestRefreshIntrospectionSecretConsumptionAndOutage |
| 未分类存储故障伪装 inactive | Source 故障映射 unavailable，wrapped unknown 特例 inactive | RefreshIntrospector |

## 安全约束

- 输入注册、授权事实与快照均为宿主可信来源；公开 Go 结构体不等于客户端授权 API。
- one-time 客户端证明由 verifier 真实验证并消费防重放，不由 SDK 存储秘密。外部证明消费不是本地事务，失败重新认证/重新提供 assertion。
- code/consent 的提交时截止重检查、注册/账号/策略版本更新是 Committer 必须执行的安全契约；仅元数据校验不能证明持久化实现正确。
- 内省不轮换、不 Touch，不得由 hint 绕过完整验证；Access 与 Refresh 路径独立装配。
- OAuth 适配仅原子建 Access 登录链，ID Token/nonce/标准 HTTP 响应仍由宿主按 OIDC 规则装配。

## 本地验收

执行全仓非缓存测试、race、vet、govulncheck 与 diff/link 检查，具体输出以本轮命令为准。新增适配测试使用真实 EdDSA 签发及现有真实摘要/PKCE核心；客户端证明 fake 用于验证注入契约，实际 private_key_jwt/mTLS verifier 的密码学校验由各包既有测试负责。

不据此宣称独立外部 IdP 互操作、完整 OAuth/OIDC 合规认证或生产事务验收。依赖安全扫描已有 x/net/openpgp 非可达公告仍是维护者发布评估事项，未混入本轮自动升级。
