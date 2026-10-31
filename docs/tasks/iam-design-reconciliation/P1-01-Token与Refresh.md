# P1-01 Token Claims 与 Refresh Grant

- [x] ClientID、Nonce、真实 AuthTime、AMR 与 Assurance 从授权时可信主体证据贯通 TokenIdentity 和 JOSE。
- [x] 提供 Intent 到 Token 的安全投影。
- [x] 增加 refresh_token Grant；Public Client 绑定 ClientID，Confidential Client 额外消费可信客户端证明；Scope 收窄并校验 Audience。
- [x] 复用 Refresh Family 的轮换、重放检测和撤销。
