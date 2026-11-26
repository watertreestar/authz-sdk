# 签名密钥与 JWT

## 密钥元数据状态机

`keyring.State` 不包含任何私钥材料。每个 Key 只记录 issuer、Key ID、算法、生命周期状态、签名窗口、验签窗口和元数据版本。

添加密钥不会自动激活。激活新密钥时会退役同一 issuer 和算法下的现有 Active 密钥；轮换会在一个转换中完成添加和激活。Retired 密钥可以在 `VerifyUntil` 之前验证已有短期 Token；Revoked 密钥不能签名或验签。

实际密钥由宿主通过以下接口提供：

```go
type SigningKeyProvider interface {
	ActiveSigningKey(context.Context, string) (Key, crypto.Signer, error)
}

type VerificationKeyResolver interface {
	ResolveVerificationKey(context.Context, string, string, string) (Key, crypto.PublicKey, error)
}
```

## JWT 配置

JWT 使用紧凑 JWS 格式。支持 Ed25519/EdDSA 和至少 2048 位的 RSA/RS256。对称 JWT、`none` 和算法回退被明确禁止。

受保护 Header 必须包含 `alg`、`kid` 和 `typ=JWT`。Claims 包括：

- `iss`、`sub`、`aud`、`iat`、`nbf`、`exp` 和 `jti`；
- `tid` 和 `principal_type`；
- Scope 和可选的已签名主体属性；
- 委托调用中的可选 Actor；
- 用于宿主主动失效 Token 的可选认证版本。

验签流程检查签名、issuer、预期 audience、带上限的时钟偏差、最大 Token 生命周期、主体与租户结构、密钥生命周期窗口和可选的宿主 `TokenStatusValidator`。

## 轮换顺序

1. 在宿主密钥基础设施中准备新公私钥；
2. 在 `keyring.State` 中添加并原子激活或轮换元数据；
3. 让 Signing Provider 返回新密钥；
4. 在旧 Token 验签窗口结束前继续解析旧公钥；
5. 确认没有有效 Token 引用旧 `kid` 后，再撤销元数据并删除密钥材料。

`jose.PublicJWK`、`jose.JWKS`、`jose.ParseJWKS` 提供公钥 JWK/JWKS 的严格编解码；公钥枚举、HTTP 发布、可信远程获取和缓存仍属于宿主。公钥可以来自本地、缓存或远程服务，不改变 SDK 的 Token 验证协议。

OIDC 使用独立的 ID Token Claims 和签发/验证入口，不与 SDK Access Token profile 混用。详情见 [OIDC 协议核心](OIDC协议核心与宿主集成.md)。
