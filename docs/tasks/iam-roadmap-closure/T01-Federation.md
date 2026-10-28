# T01：Federation 与声明映射

- [x] OIDC/SAML Provider、Issuer、ClaimMapping 和启停状态。
- [x] 使用 `issuer + subject` 作为外部身份唯一边界，Subject 保持大小写。
- [x] 只消费宿主已验证的断言，不实现协议 Endpoint。
- [x] 外部组和角色只能映射为普通属性，不能直接提升本地权限。
- [x] 外部身份绑定、停用及 Session 撤销效果。

实现包：`federation`。
