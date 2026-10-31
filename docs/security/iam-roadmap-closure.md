# IAM 中期路线图闭环设计

## 边界

本轮增加 Federation、供应、MFA、登出、客户端断言、跨租户 AppGrant、ReBAC、风险决策和轮换协调。所有包遵守相同调用方式：宿主加载快照和外部事实，SDK 校验并返回新快照、效果和审计事件，宿主使用事务或 CAS 提交。

SDK 不提供登录、Token、SAML、Back-Channel Logout 等 HTTP Endpoint，不连接数据库、Redis、IdP、KMS 或 Vault，也不发送邮件、短信和 Push。

## 安全不变量

1. 外部身份键是 `issuer + subject`，邮箱、手机号和组声明不能替代稳定 Subject。
2. Federation 只接受宿主已完成密码学验证的断言；SDK 还会复核 Provider、Issuer、算法、Audience、Nonce/InResponseTo、验证编号和重放证据的绑定。
3. TOTP Secret、Passkey 私钥、恢复码明文、客户端私钥和轮换材料不进入 SDK 状态或事件。
4. `private_key_jwt` 必须校验算法、公钥类型、Audience、时间窗和 JTI 重放。
5. 跨租户授权必须同时保留 Provider 和 Consumer 身份，审批只能缩小申请权限。
6. ReBAC 通过 Schema 限制 Subject/Subject Set，支持 Union、Intersection、Exclusion、Computed Userset 和 Caveat；求值不跨租户，并限制深度和循环。
7. 风险模型只对传入事实决策，不把缺少数据误报为已完成在线风控。
8. Global Logout 对不支持 Back-Channel 的 IdP 返回部分完成。
9. 轮换协调只产生操作意图，旧材料在验证窗口结束前由宿主保留。
10. MFA 注册与账户恢复必须提交验证证明；无证明的 MFA Activate / Recovery Complete 入口已删除。

> 本文记录中期路线图范围。OAuth 纯协议核心、账号合并、统一资源选择器和合规工作流等后续闭环见 [IAM SDK 最终闭环说明](iam-final-closure.md)。

## 宿主接入顺序

宿主先验证外部协议或加载敏感材料，再调用对应 SDK 验证器/状态机；随后在同一事务中保存新快照和审计事件，并执行 Session 撤销、账号创建、Provider 切换等效果。外部效果失败时应保持幂等重试信息，不能把尚未执行的效果标记为完成。
