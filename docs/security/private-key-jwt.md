# `private_key_jwt` 客户端认证

## 1. 定位

`private_key_jwt` 是 OAuth 2.0 / OpenID Connect 的 Confidential Client 认证方式。客户端用自己的私钥签发一枚短期 JWT Assertion，Token Endpoint 使用预先登记的客户端公钥验证它。

这枚 Assertion 只证明“正在请求 Token 的客户端持有对应私钥”，不是 Access Token，也不代表最终用户。认证服务验证 Assertion 后，才使用认证服务自己的签名密钥签发 Access Token。

```text
客户端私钥签名                     认证服务私钥签名
private_key_jwt Assertion  ──验证──>  Access Token
```

客户端私钥、认证服务的 Access Token 私钥以及它们的 `kid` 应当属于不同的密钥域，不能混用。

## 2. JOSE Header

典型 Header：

```json
{
  "alg": "EdDSA",
  "kid": "order-service-key-2026-01",
  "typ": "JWT"
}
```

| 字段 | 要求 | 含义 |
|---|---|---|
| `alg` | 必需 | 客户端使用的签名算法。当前 SDK 仅允许显式配置的 `EdDSA` 或 `RS256`，拒绝 `none`、HMAC 和算法降级。 |
| `kid` | 必需 | 客户端公钥标识。认证服务使用 `(client_id, kid, alg)` 解析公钥。它不是密钥内容。 |
| `typ` | 可选 | 存在时必须为 `JWT`。 |

## 3. Claims

典型 Payload：

```json
{
  "iss": "order-service",
  "sub": "order-service",
  "aud": "https://iam.example.com/token",
  "iat": 1790000000,
  "nbf": 1790000000,
  "exp": 1790000060,
  "jti": "cZVQv5qGJj4H4xUu0hPtAw"
}
```

| 字段 | 要求 | 含义与校验规则 |
|---|---|---|
| `iss` | 必需 | Assertion 签发者。用于客户端认证时必须等于请求中的 `client_id`。 |
| `sub` | 必需 | Assertion 主体。用于客户端认证时同样必须等于 `client_id`。 |
| `aud` | 必需 | 接收 Assertion 的认证服务标识，通常是 Token Endpoint URL。可编码为字符串或字符串数组；必须包含服务端配置的精确 Audience。 |
| `iat` | 必需 | 签发时间，使用 NumericDate（Unix 秒）。不能明显晚于服务端当前时间。 |
| `nbf` | 可选 | 在此时间之前不得接受。存在时必须满足 `iat <= nbf < exp`。 |
| `exp` | 必需 | 过期时间。必须晚于 `iat`，且 `exp - iat` 不得超过服务端配置的 `MaxTTL`。Assertion 应保持很短的寿命。 |
| `jti` | 必需 | 本次 Assertion 的唯一 ID。宿主必须按 `(client_id, jti)` 原子占用到 `exp + clock_skew`，任何重放都应拒绝。 |

`scope`、业务权限、用户身份和租户资源权限不应放入 Client Assertion。请求的 Scope/Audience 由 OAuth Token 请求单独携带，并继续受 Client 注册信息和授权策略约束。

## 4. HTTP 请求示例

```http
POST /token HTTP/1.1
Host: iam.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_id=order-service&
scope=orders.read&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJFZERTQSIsImtpZCI6Ii4uLiJ9.eyJpc3MiOiIuLi4ifQ.signature
```

宿主 HTTP 层负责解析表单，并转换为：

```go
authz.ClientCredential{
	ClientID: "order-service",
	Type:     clientassertion.CredentialType,
	Value:    rawAssertion,
}
```

`clientassertion.Verifier` 实现根包 `ClientCredentialVerifier`，因此可直接注入 `NewClientCredentialsService`。验证成功后，服务继续执行 Client Enabled、Scope、Audience、生命周期策略和 Access Token 签发。

## 5. 宿主 Provider

宿主必须实现：

- `KeyResolver`：根据 Client、`kid` 和算法加载已登记公钥；
- `ClientResolver`：加载当前 Client 状态；
- `ReplayValidator`：在共享状态源中原子检查并占用 `(client_id, jti)`。

SDK不保存客户端公钥、不连接数据库或 Redis，也不生成客户端 Assertion。生产多节点部署不能使用仅进程内有效的 Replay Map。

```go
verifier, err := clientassertion.NewVerifier(clientassertion.Config{
	Audience:          "https://iam.example.com/token",
	AllowedAlgorithms: []keyring.Algorithm{keyring.AlgorithmEdDSA},
	Keys:              clientKeyResolver,
	Clients:           clientResolver,
	Replay:            sharedReplayValidator,
	MaxTTL:            2 * time.Minute,
	ClockSkew:         30 * time.Second,
})
```

## 6. 与其他凭证的选择

| 客户端类型 | 推荐方式 |
|---|---|
| 移动端、桌面端、SPA 等 Public Client | Authorization Code + PKCE，不配置 Client Secret 或 `private_key_jwt` |
| 普通受控后端 | `client_secret_basic`，配合 TLS、秘密存储和轮换 |
| 高安全后端、KMS/HSM 工作负载 | `private_key_jwt` |
| 已有双向 TLS 基础设施 | mTLS |

无论使用哪种 Client 认证方式，最终 Access Token 都是另一枚独立凭证。当前 `jose.Issuer` 默认签发短期 JWT Access Token；宿主也可以通过根包 `TokenIssuer` 接口接入其他 Token 格式。

## 7. 安全要求

- 私钥只存在于客户端的安全存储、KMS 或 HSM；
- Assertion 必须短期有效，每次请求生成新的 `jti`；
- `aud` 必须精确绑定认证服务，不使用宽泛域名匹配；
- 公钥解析失败、Replay Store 不可用或 Client 状态不可用时失败关闭；
- 不记录完整 Assertion、签名或私钥；审计只记录 Client、`kid`、`jti` 等非秘密引用；
- 即使使用签名 Assertion，Token Endpoint 仍必须强制 TLS；
- 公钥轮换期间按明确的 `kid` 窗口同时验证新旧公钥，过渡结束后撤销旧 Key。
