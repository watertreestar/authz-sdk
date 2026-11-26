# P3-03 VerifiedProof 强绑定

状态：已完成

- `authn.VerifiedProof` 必须携带有效 `challenge.Proof`。
- Proof 绑定 Tenant、App、Purpose、VerificationID、消费时间和过期时间。
- OIDC/SAML `ValidatedAssertion` 同样要求类型化 Challenge Proof，替代只依赖布尔 `ReplayVerified` 的弱边界。
- OIDC、TOTP、WebAuthn、SMS 和 Federation 的缺失、错绑、过期 Proof 均失败关闭。
