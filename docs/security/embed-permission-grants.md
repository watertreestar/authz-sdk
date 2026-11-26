# 嵌入与分享：短凭据的权限怎样申请和授予

短凭据的权限必须先有可信的父授权。原有受限嵌入使用 B 批准的**外部应用资格**；免登录分享使用 B 批准的**发布策略**。客户端填写 capabilities 是请求，不是授予。

这里 B 是使用 SDK 的本系统，A 是嵌入 B 的外部系统。SDK 实现范围检查、签发、兑换和逐请求撤销校验；资源归属、授权审批规则、申请页面和生产存储由 B 的宿主业务实现。已有协议中的入口分别是 [应用资格及资源范围](embedded-protocol.md#2-应用资格及资源范围) 和 [签发一次性启动码](embedded-protocol.md#4-签发一次性启动码)，下面补充完整的业务案例。

## 1. 原有受限嵌入：先批准外部应用，再申请启动码

例如：tenant-7 的报表 report-42 属于 B，合作应用 partner-a 希望嵌入它，并申请“查看 + 导出”。

### 第一步：在 B 批准应用能做什么

B 的管理员或资源所有者在受保护的业务入口处理申请，检查应用安装状态、租户、资源归属和自己是否有权对外授权。假设业务决定**只批准查看**：

```text
外部应用：partner-a
租户：tenant-7
目标应用：reports（B）
批准能力：report.read + report-42
未批准：report.export、其他报表、写操作
嵌入来源：https://partner.example
批准期限：2026-12-31T00:00:00Z
```

宿主将这些事实保存为应用安装、AppGrant 或自己的资源授权记录。SDK 不会凭 client_id 自动给权限，也不会从浏览器提交的请求创建 AppGrant。

`embedded.Store.Load` 基于当前事实投影 `embedded.Application`：

| 字段 | 本例值或要求 |
| --- | --- |
| `Scope` | B 的 Issuer + tenant-7 + reports + partner-a |
| `Client` | 启用的 confidential client；AllowedScopes 覆盖 report.read，AllowedAudiences 包含 B 的 Audience |
| `Enabled` | 当前 client、安装、业务批准等全部有效 |
| `ExpiresAt` | 各项资格中最早的截止时间 |
| `Allowed` | 仅 `(report.read, tenant-7/reports/report/report-42)` |
| `Origin` / `ParentOrigins` | B 的 `https://reports.example` / A 的 `https://partner.example` |
| `CodeTTL` / `GrantTTL` | 例如 60 秒 / 5 分钟 |

Client 的 AllowedScopes 只是权限名称上限，不能代替 Allowed 中的精确资源授权。资源移交、安装停用、批准撤销要同步更新权威投影及版本；不能等待异步事件通知后才生效。

### 第二步：A 的后端请求本次会话需要的能力

A 后端凭应用秘密、private_key_jwt 或 mTLS，调用 B 的 `POST /embed/v1/launches`。完整握手字段见原协议；业务请求中的能力为：

```json
{
  "capabilities": [{
    "permission": "report.read",
    "resource": {
      "tenant_id": "tenant-7",
      "app_id": "reports",
      "kind": "report",
      "id": "report-42"
    }
  }],
  "grant_ttl_seconds": 300
}
```

宿主将其映射为 `embedded.IssueRequest`。SDK 会认证 A，并保证请求的**每一项**都属于当前 `Application.Allowed`，TTL 也不能超过 GrantTTL。请求同时包含 report.read 和未获批的 report.export 时，整次拒绝，不会悄悄删掉 export 后签发；A 应明确改成只请求 read，或走 B 的业务流程另行申请 export。

A 自己也要决定哪些访问者可以让 A 代为申请这些资源。A 如果向所有访客无条件返回启动码，那么这些访客都会取得 A 已获批的嵌入能力。

### 第三步：一次性启动码兑换短授权

B iframe 用启动码、握手 verifier 和本次 frame_id 等字段调用 `Service.Exchange`。**这个兑换请求没有 capabilities 字段**：生成 grant 的能力与启动码完全相同，兑换时无法追加资源、操作或延长期限。

```text
B 批准给 partner-a 的 Allowed
    包含本次 IssueRequest.Capabilities
        = 启动码 Capabilities
        = 兑换所得 grant Capabilities
```

启动码只能消费一次，grant 可在短时间内多次使用。每次访问 `security.Embedded("reports", "report.read").Resource(resolveReport)`，SDK 重查当前应用、父启动码、grant、期限及实际资源。访问 report-43、使用 export 路由或改租户都会拒绝。

原协议没有 refresh。5 分钟到期后，需要 A 后端重新通过应用资格检查并开始新的启动码握手；不能把一个短 grant 无限续期。如果不希望 A 的后端参与，使用下一节的分享模式。

## 2. 免登录分享：先批准发布，再持长期密钥兑换

同一个仪表盘希望让 A 只放 iframe。B 的发布者在管理端选择公开视图 view-42、只读、长期有效及允许的父页面来源：

```go
sharing.Specification{
    Mode: sharing.Link,
    Access: sharing.ReadOnly,
    Capabilities: []sharing.Capability{{
        Permission: "view.read",
        Resource: resource.Resource{
            TenantID: "tenant-7", AppID: "reports",
            Kind: "published-view", ID: "view-42",
        },
        Operation: sharing.Read,
    }},
    ParentOrigins: []string{"https://partner.example"},
    GrantTTL: 5 * time.Minute,
}
```

`sharing.Authorizer` 必须确认**发布者可分享**这些数据，而不只是“发布者自己能读”。它对本次完整 Command 检查范围和业务批准，持久化一个绑定 Command.Digest 的内部 Approval。Store 在原子提交中复核当前资格、消费 Approval，成功后才返回长期分享密钥。

人工审批是可选的宿主业务流程：可以先批准“某人能发布 view-42 的只读视图”，签发时再由 Authorizer 校验这个当前有效事实并建立本次事务 Approval。Approval 不是给浏览器使用的访问凭据，也不能从 HTTP 正文反序列化后直接信任。

访问者拿到分享链接后，B 页面直接向 B 的 `/sharing/v1/exchanges` 提交长期密钥和所需的能力子集，不需要 A 后端申请。关系为：

```text
B 批准的 Publication.Specification.Capabilities
    包含 ExchangeRequest.Capabilities
        = 本次短凭据 Capabilities
```

请求省略/空能力集合时继承发布的全部能力；明确提交子集时只授予该子集。超范围整次拒绝。短凭据期限不超过发布的 GrantTTL 和 ExpiresAt；不能拿短凭据再申请新短凭据。

重新兑换所需的授权就是**仍有效的长期密钥 + 当前发布策略**，无需每隔几分钟让人重新审批。撤销、暂停或轮换发布后，下一次检查和重新兑换都会失败。修改发布会让已有短凭据失效；仍有效的长期密钥采用修改后经批准的范围。

如果 `Mode: sharing.Anonymous`，则不产生长期密钥，也无需兑换。路由仍逐次检查该发布的资源、操作、状态和期限，任何访问者均可在这份公开范围内访问。

## 3. 一眼区分三个入口

| 入口 | 谁调用 | 凭什么获权 | 权限从哪来 |
| --- | --- | --- | --- |
| 发布管理 `Publish/Revise` | B 已认证、已授权的发布者 | 完整安全上下文 + 宿主 Authorizer 的当前批准 | B 的资源所有权和可分享策略 |
| 应用启动码 `embedded.Issue` | A 后端 | confidential client 认证 | 当前 Application.Allowed 的请求子集 |
| 分享兑换 `sharing.Exchange` | B 浏览器页面 | 长期分享密钥 | 当前 Publication 的请求子集 |

短凭据是范围受限的访问能力，不是用户账号、角色或 SSO 登录结果。需要“只给某个具体人看”时，应接正常用户认证与业务权限；分享密钥持有者可以转发链接。

完整实现、期限和 HTTP 示例见 [公开发布与分享](public-sharing.md)、[受限嵌入协议](embedded-protocol.md)、[无外部后端的示例](../../example/sharing/README.md)。
