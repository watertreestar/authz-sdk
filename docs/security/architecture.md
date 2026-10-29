# 凭证与 Token 总体架构

> 2026-10-29：认证凭证、Session、Delegation/RunAs、OAuth 纯协议核心、Federation、MFA/恢复证明、ReBAC 和合规工作流均已按失败关闭原则完成加固。最终验收项和设计取舍见 `docs/review/IAM-SDK-设计方案剩余差异实施清单.md`。

## 目的

本 SDK 提供确定性的凭证模型、状态转换和密码学操作，但不拥有网络 Endpoint、数据库、缓存、文件系统或密钥管理系统。

宿主应用负责 I/O 和事务协调：

1. 加载凭证、密钥环或 Refresh Token Family 快照；
2. 从 KMS、HSM、Vault 或等效 Provider 解析敏感密钥；
3. 调用 SDK 的纯计算或状态转换；
4. 必要时原子保存返回的新快照和领域事件。

## 信任边界

| 数据 | SDK 中的表示 | 保存责任方 |
|---|---|---|
| 密码 | 仅作为调用参数 | 禁止保存明文 |
| 密码校验值 | Argon2id 编码值 | 宿主快照存储 |
| API Key/Client Secret | 一次性生成结果 | 宿主只交付一次 |
| API/Client 校验值 | HMAC 摘要和密钥 ID | 宿主快照存储 |
| Refresh Token | 一次性签发或轮换结果 | 仅客户端持有 |
| Refresh 校验值 | HMAC 摘要和密钥 ID | 宿主快照存储 |
| JWT 私钥 | Provider 返回的 `crypto.Signer` | KMS/HSM/Vault/宿主 |
| Pepper/HMAC 密钥 | Provider 返回的字节 | KMS/HSM/Vault/宿主 |
| 签名密钥元数据 | Key ID、算法和生命周期窗口 | 宿主快照存储 |
| TOTP Secret | 仅通过 `SecretProvider` 临时返回；状态只保存引用 | Vault/KMS/宿主 |
| Passkey 私钥 | 不进入 SDK；状态只保存 CredentialID、公钥引用和计数器 | 设备与宿主 Provider |
| Authorization Code | 仅作为调用参数；状态保存 SHA-256 摘要 | 明文只在客户端与宿主 Endpoint 间短暂存在 |
| PKCE Verifier | 仅作为兑换调用参数 | Public Client 临时持有 |
| 合规导出正文 | 不进入 SDK；状态只保存 ArtifactRef | 宿主受控对象存储 |

私钥、Pepper、HMAC 密钥、密码、API Key、Client Secret 和 Refresh Token 明文禁止进入领域事件和持久化状态。单向校验值可以序列化，以便宿主保存快照；SDK 本身不执行保存。

## 组件

- `credential`：凭证元数据和不可变生命周期转换；
- `credential/password`：Argon2id 哈希、验证、Pepper 选择和重哈希判断；
- `credential/apikey`：API Key 与 Client Secret 生成、HMAC 验证及现有认证接口适配；
- `credential/refresh`：支持重用检测的不透明 Refresh Token Family；
- `keyring`：不含私钥的签名密钥元数据与轮换状态机；
- `jose`：实现根包 `TokenIssuer` 和 `TokenVerifier` 的非对称 JWT 签发与验证。
- `oauthflow`：Client、Consent、Authorization Code 摘要、PKCE S256 和 `TokenIssueIntent`；
- `mfa`、`recovery`：TOTP/Passkey 注册证明、恢复码与凭证替换证明；
- `federation`：外部断言验证证据复核、身份供应和账号链接/合并；
- `relationship`、`resource`：ReBAC 与统一资源范围纯求值；
- `compliance`：保留、删除和导出效果规划，不接触业务数据正文。

## 威胁模型和不变量

实现默认拒绝以下风险：凭证猜测结果泄漏、JWT 算法混淆、Token 篡改、错误 issuer/audience、过期或尚未生效的 Token、过长 Token 生命周期、无效签名密钥、Refresh Token 重放和跨租户身份替换。

SDK 自身无法阻止在线密码爆破、撞库、宿主进程被攻陷后的内存泄漏或宿主持久化竞态。宿主必须提供限流、锁定/风控、密钥访问策略、审计留存，以及快照更新的事务或乐观锁。

## 明确不提供的能力

- OAuth/OIDC HTTP Endpoint 和发现文档；Client、Consent、Authorization Code 和 PKCE 的传输无关核心已经实现；
- JWKS HTTP 发布；
- 数据库、Redis、文件系统或远程仓储实现；
- 私钥自动生成和私钥持久化；
- 进程级全局凭证或撤销单例。
