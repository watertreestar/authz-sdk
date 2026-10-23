# 凭证设计

## 通用生命周期

`credential.Record` 将凭证绑定到租户范围内的主体，只保存元数据和单向 `Verifier`。凭证支持 Active、Suspended 和 Revoked 状态；轮换会在同一个不可变转换中撤销旧记录并注册替代记录。

领域事件只包含记录、主体、转换、操作者和时间，不包含 `Verifier.Value` 或凭证明文。

## 密码

密码使用 Argon2id 和每个密码独立的随机盐。编码后的校验值包含算法版本、工作参数、Pepper ID、盐和派生密钥；Pepper 通过宿主 Provider 解析，不写入编码值。

默认参数适合交互式登录，并允许宿主显式配置。解析不可信校验值时，会在执行 Argon2 前限制内存、迭代次数、并行度、盐和输出长度，避免恶意记录触发无限资源消耗。

验证结果会指出是否需要因为参数或当前 Pepper 已变化而重新哈希。无 Pepper 模式只能通过名称明确的构造函数启用；生产环境建议使用 Pepper Provider。

## API Key 和 Client Secret

格式如下：

```text
ak_<public-id>_<base64url-random-secret>
cs_<public-id>_<base64url-random-secret>
```

Public ID 供宿主建立索引。完整明文使用宿主提供的摘要密钥执行 HMAC-SHA-256；保存的记录只包含 Public ID、摘要和摘要密钥 ID。严格解析后使用恒定时间比较。

API Key 适配器通过宿主 `RecordResolver` 加载记录，并返回现有 `authn.APIKeyIdentity`。Client Secret 适配器还使用 `ClientResolver`，实现根包 `ClientCredentialVerifier`。Provider 是否访问数据库由宿主决定，SDK 不实现查询或持久化。

## Refresh Token

Refresh Token 使用不透明随机值，不使用 JWT。Family 快照在到期前保留当前 Token 和已消费 Token 的摘要。成功使用当前 Token 后会将其标记为已消费，并只返回一个替代 Token。

如果再次提交一个已消费且校验有效的 Token，状态机会返回 `reuse_detected` 领域结果、撤销整个 Family 并产生事件。该结果不是技术错误，因为宿主必须提交返回的撤销状态。格式错误或摘要不匹配则返回错误并保持原状态。

宿主必须原子比较并保存 `State.Version`，否则两个并发刷新请求可能在 SDK 外部同时被接受。
