# 凭证与 Token 实现审查

> 最终复审（2026-10-28）：IAM 设计剩余差异已经按纯 SDK 边界闭环。在中期路线图基础上补齐 MFA/恢复证明、OAuth Authorization Code/PKCE/Consent 纯核心、Federation 信任与账号合并、统一资源选择器、完整 ReBAC 和合规状态机；网络 Endpoint、持久化、KMS/Vault 和交互流程仍由宿主负责。完整状态见 `docs/review/IAM-SDK-设计方案剩余差异实施清单.md`。全仓语句覆盖率为 84.2%。

新增验证覆盖应用策略防降级与必需证据、密码认证投影、Session 创建/轮换/撤销/效果应用、委托审批与资源/Scope 越界、约束冲突、HTTP 错误映射以及审计事件合法性。最终命令与最新覆盖率以本次提交的验收记录为准。

审查日期：2026-10-28

## 结论

实现符合已批准的纯 SDK 设计。密码、API Key、Client Secret、签名密钥元数据、JWT、Refresh Token、安全上下文、Step-up 和统一安全授权已接入现有协议，没有引入 HTTP 服务、持久化动作、私钥状态或凭证明文事件。

## 设计与代码追踪

| 设计不变量 | 实现证据 | 测试证据 |
|---|---|---|
| 凭证生命周期不可变 | `credential.State` 和 Machine 生命周期方法 | 失败原子性、重复记录和生命周期测试 |
| 密码使用有上限的 Argon2id | 调用 `argon2.IDKey` 前验证参数 | 畸形输入、参数上限、错误密码和 Pepper 轮换测试 |
| Pepper 由宿主提供 | `PepperProvider`；校验值只包含 Pepper ID | Provider 缺失和 `NeedsRehash` 测试 |
| API/Client 明文只出现一次 | `apikey.Issued.Plaintext`；记录只保存 HMAC | 篡改、过期、撤销、适配器和事件脱敏测试 |
| 签名状态不含私钥 | `keyring.Key` 元数据与 Provider 接口 | 激活、轮换、退役和撤销测试 |
| JWT 非对称且默认拒绝 | EdDSA/RS256、算法白名单和密钥类型检查 | 往返、`none`、HS256、篡改、未知 `kid`、弱 RSA 测试 |
| JWT Claims 有边界 | issuer/audience/时间/最大寿命/密钥窗口检查 | 错误 audience、过期、未来 `nbf`、状态拒绝测试 |
| Refresh Token 单次轮换 | `refresh.Machine.Rotate` 消费当前 Token | 连续轮换和状态版本测试 |
| Refresh 重用撤销 Family | `OutcomeReuseDetected` 返回已撤销状态 | 已消费 Token 重用测试 |
| 完整安全上下文 | `SecurityContext` 分离 Principal 与凭证边界 | 克隆隔离、多凭证 Scope/Audience 交集和最早过期测试 |
| Step-up 失败关闭 | 强度、时效和必需方式联合判断 | 过旧、未来时间、缺失方式、旧 Token 和成功路径测试 |
| 统一安全授权 | `AuthorizationPipeline` 固定顺序执行边界与双重授权 | 空 Scope、越权 Scope、Actor、委托和约束合并测试 |
| Session 无写动作 | `EvaluateSession` 只返回 `SessionEffect` | Touch/超额撤销意图及旧写接口不调用测试 |
| Refresh 默认最小化 | M2M、委托默认拒绝并受生命周期策略约束 | 默认拒绝、显式 Service 开放和策略 TTL 测试 |
| 宿主拥有全部 I/O | Store、Resolver、Provider 均为接口 | 导入和调用点审查 |
| 外部身份不直接提权 | Federation 使用 Issuer+Subject，ClaimMapping 只生成属性 | 错误 Issuer、JIT、审批、邀请和停用测试 |
| MFA 不保存秘密 | TOTP Secret、Passkey 密钥和恢复码明文由宿主持有 | TOTP 重放、SignCount 回退和恢复码单次消费测试 |
| 跨租户授权显式化 | Provider/Consumer 双边界和 AppGrant 状态机 | 越界申请、权限收窄、撤销和过期测试 |
| 运营协调无外部写入 | Risk、Logout、Rotation 只返回决策或效果 | 部分登出、风险分级、迁移和保留窗口测试 |
| OAuth 授权码不落明文 | `oauthflow` 状态仅保存摘要，Public Client 强制 PKCE S256 | 错 Client/回调/Verifier、过期、撤销、重放和版本冲突测试 |
| MFA/恢复必须有证明 | 注册和凭证替换分阶段，旧无证明入口失败关闭 | 错 RP、无效 Attestation、错租户/账号/版本和重复完成测试 |
| Federation 证据绑定 | SDK 复核 Provider、Issuer、算法、Audience、Nonce/InResponseTo 和重放证据 | 未验证邮箱、错误算法/Audience、账号链接和合并证明测试 |
| ReBAC 失败关闭 | Schema、Rewrite、Caveat、租户、深度和循环保护 | 并/交/差、Subject Set、缺失 Context、循环与越租户测试 |
| 合规动作只返回效果 | Retention、Deletion、Export 均要求宿主执行，完成需证明 | 法律保留、失败重试、错误证明、过期和脱敏聚合测试 |

## 现有接口兼容性

- `jose.Issuer` 实现根包 `TokenIssuer`；
- `jose.Verifier` 实现根包 `TokenVerifier`；
- `apikey.APIKeyVerifier` 实现 `authn.APIKeyVerifier`；
- `apikey.ClientCredentialVerifier` 实现根包 `ClientCredentialVerifier`；
- `TokenIdentity` 只增加 `IssuedAt`、`NotBefore` 和 `AuthenticationVersion` 字段，旧复合字面量仍可编译；
- Client Credentials 和 Token Exchange 保留自身计算的主体、Scope、Audience 和最大过期时间，同时接收 Issuer 产生的 issuer、`jti`、时间与版本元数据。
- `AuthResult.Principal`、旧 `Authorizer`、`PrincipalFromContext` 和 `Require` 保持兼容；新代码优先使用 `SecurityContext`、`SecurityAuthorizer` 和 `RequireSecurity`；
- 旧 JWT 可继续普通验证，但没有 `auth_time`、`amr`、`assurance` 时不能满足对应 Step-up；
- 旧 API Key 未声明边界时保持兼容的不受限语义，新记录应显式设置 `ScopeBound` 和 `AudienceBound`。

## 边界审查

生产 Go 文件静态扫描结果：

- 没有 `ListenAndServe` 或 `http.Server` 创建；
- 没有 `database/sql`、数据库驱动、Redis、MongoDB、GORM 或 SQLX 依赖；
- 没有 `sql.Open`、持久化写入或文件写入调用；
- 状态和事件中没有私钥、Pepper 值、摘要密钥、密码、API Key、Client Secret、Refresh Token、Authorization Code、PKCE Verifier 或恢复材料明文。

已有 `middleware` 包属于请求适配器，不会启动服务。本次新增的单向校验值、API/Refresh HMAC 摘要和密码编码值可以序列化，用于宿主保存快照。

## 验证结果

以下命令全部通过：

```text
gofmt -w .
go mod tidy
go test ./...
go test -race ./...
go vet ./...
go test '-coverprofile=coverage.out' ./...
```

语句覆盖率：

| 包 | 覆盖率 |
|---|---:|
| 全模块 | 84.2% |
| `authn` | 85.7% |
| 根包（含统一安全授权） | 82.6% |
| `credential` | 85.9% |
| `credential/apikey` | 86.0% |
| `credential/password` | 81.6% |
| `credential/refresh` | 83.5% |
| `jose` | 83.3% |
| `keyring` | 80.3% |
| `federation` | 84.8% |
| `mfa` | 85.7% |
| `oauthflow` | 87.5% |
| `compliance` | 89.5% |
| `relationship` | 82.3% |
| `resource` | 80.6% |
| `rotation` | 84.5% |
| `middleware/gin` | 62.8% |
| `middleware/httpauth` | 76.5% |

`coverage.out` 是生成的合并覆盖率文件，不作为源码提交。密码校验值、Opaque Key、JWT 和 Refresh Token 解析器的 Fuzz Seed 会随普通 `go test` 执行。

## 剩余运行责任和风险

1. 宿主必须原子比较并提交快照版本，Refresh Token 并发轮换尤其需要事务或 CAS；
2. 旧 Pepper 和 HMAC 摘要密钥必须保留到对应密码重新哈希或凭证/Family 到期；
3. 私钥和公钥 Provider 必须与密钥元数据轮换协调，旧 Token 到期前需保留旧公钥；
4. Go 无法保证清除不可变字符串在内存中的全部副本，宿主还必须脱敏日志和进程转储；
5. JWT 解码器使用严格配置并拒绝未知 Claim；需要兼容宽松第三方 OIDC Token 时，应实现独立 `TokenVerifier`；
6. 在线限流、弱密码检查、MFA/WebAuthn 交互、TLS、审计留存、JWKS 发布和撤销状态存储仍由宿主负责。

## 验收结论

凭证与 Token、安全上下文、IAM 核心、中期路线图和最终剩余差异均已满足纯 SDK 验收标准。只要宿主提供密钥/协议 Provider、状态读取、效果执行、完成证明和原子提交能力，全部安全能力即可在不引入 SDK 内网络服务或持久化的前提下投入集成。
