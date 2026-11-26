# P3-02 SAML/JWKS HTTP Codec

状态：已完成

- 新增 `federation/httpadapter` 的 SAML POST Response 与 Redirect Request 严格 Decoder。
- 限制 Method、Content-Type、参数集合、重复参数、RelayState、编码和消息大小。
- Decoder 不解析 XML、不解压 Redirect Payload、不验证签名，防止把宿主密码学责任隐藏在 HTTP 层。
- OAuth/OIDC Writer 新增 JWKS 输出，重新执行严格公钥集合解析并要求显式缓存时长。
- 不注册 Endpoint，不启动 HTTP Server。
