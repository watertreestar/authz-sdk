# 免登录仪表盘与分享 iframe

这个示例接入本系统 B：A 只需提供 iframe URL，没有 A 后端、应用密钥、用户登录 Cookie 或 SSO。支持完全匿名公开视图、长期分享密钥直接访问，以及长期密钥换短凭据。只读为默认策略。

`handlers.go` 是可编译的宿主 HTTP 适配器，`viewer.js` 是运行在 B 页面里的 ES module；不启动服务器、不包含生产 Store 或管理界面。测试中的内存存储仅用于验证。领域协议和存储要求见 [公开发布与分享](../../docs/security/匿名访问公开发布与长期分享凭据.md)，权限如何批准见 [权限授予案例](../../docs/security/嵌入与分享权限申请和授予.md)。

## B 后端接入

先按协议实现 `sharing.Store`、`sharing.Authorizer` 并调用 `sharing.New`。通过受保护的管理入口用真实发布者 SecurityContext 调用 `service.Publish`，选择 `sharing.Anonymous` 或 `sharing.Link`。注册示例 handler：

```go
// sharingexample "github.com/watertreestar/authz-sdk/example/sharing"
handler, err := sharingexample.NewHandler(sharingexample.Config{
    Service: service,
    Bootstrap: publicPageShell,
    Resolve: resolvePublishedView,
    Read: readPublishedView,
})
if err != nil { return err }
// 将 handler 挂到 B 自己的 HTTP Server/路由中。
```

`Bootstrap` 只输出公开页面外壳，不查询私有数据；它收到当前发布的 CSP frame-ancestors。宿主可按 `/public/` 和 `/share/` 选择页面脚本。脚本静态文件由宿主另行提供。`Resolve` 用路径 ID 查询 B 的真实发布视图记录；`Read` 按已授权资源执行预先限定的查询，不能信任浏览器自报租户、SQL 或数据过滤边界。

示例提供：

| 路径 | 用途 |
| --- | --- |
| GET `/public/{publication}` | 完全匿名页面外壳 |
| GET `/share/{publication}` | 分享页面外壳 |
| GET `/api/public/{publication}/views/{id}` | 逐次验证匿名发布的 view.read |
| GET `/api/shared/views/{id}` | 校验 `Authorization: Share ...`，允许长期或短凭据 |
| POST `/sharing/v1/exchanges` | 长期密钥换取有限期、可缩小范围的短凭据 |

外壳自身无私有数据；访问数据必须经过对应 API 策略。默认不允许嵌入，发布时要设置精确 ParentOrigins；接受任何 HTTPS 父页面时显式设置 AllowAnyParent。避免外层强制登录中间件拦截这些访客路由。

## 完全匿名页面

A 只需要：

```html
<iframe src="https://reports.example/public/PUBLICATION_ID"
        title="公开仪表盘" referrerpolicy="no-referrer"></iframe>
```

B 的页面根据已选择的发布视图调用：

```js
const response = await fetch(`/api/public/${encodeURIComponent(publicationID)}/views/view-42`, {
  credentials: "omit", cache: "no-store", redirect: "error",
});
if (!response.ok) throw new Error("当前仪表盘不可访问");
const data = await response.json();
```

没有凭据，也没有登录期限。被暂停、撤销或到期后，数据请求失败。

## 分享链接与自动重新兑换

B 向获准接收者交付包含密钥的分享 URL，A 将该 URL 配置为 iframe src：

```html
<iframe src="https://reports.example/share/PUBLICATION_ID#key=SHARE_KEY"
        title="分享仪表盘" referrerpolicy="no-referrer"></iframe>
```

`SHARE_KEY` 替换成 Publish 或 Rotate 成功后返回的 `published.Link.Value`。密钥放 URL 片段，不放查询串。B 页面里：

```js
import { createSharedAccess } from "/static/sharing/viewer.js";

const fragment = new URLSearchParams(window.location.hash.slice(1));
const access = createSharedAccess({
  shareKey: fragment.get("key"),
  useShortCredentials: true, // false：直接用长期密钥访问分享 API
  capabilities: [{
    permission: "view.read", operation: "read",
    resource: {tenant_id: "tenant-7", app_id: "reports", kind: "published-view", id: "view-42"},
  }],
});
fragment.delete("key");
history.replaceState(null, "", location.pathname + location.search);

const response = await access.request("/api/shared/views/view-42");
if (!response.ok) {
  // 页面负责清除已展示数据，并显示暂不可用；不自动改用用户登录态。
  throw new Error("分享访问不可用");
}
const data = await response.json();
// 组件卸载/关闭时调用 access.close()，清掉内存凭据并中断请求。
```

资源列表是本页面期望的范围，后端仍逐项校验，改 JS 无法增权。模块只向 B 同源 `/api/shared/` 发送 GET/HEAD，请求不携带 Cookie，不跟随重定向。需要 HTTPS，以及 structuredClone、AbortSignal.any 等现代浏览器 API。

启用短凭据后，并发读取共用一次兑换；到期前或页面闲置后再次读取时会重新兑换。长期密钥仍存在内存里，所以它泄漏仍会影响该发布；换短凭据不将这个流程变成外部应用认证。401 清除短凭据，下一次读取重新兑换；撤销或暂停后不能续用。403 不自动扩大请求范围。

清除 URL 片段后，B 页面刷新会丢失内存密钥，可重新打开原分享链接或重新加载原 iframe src。A 能看到自己配置的分享 URL，用户也可以复制转发。ParentOrigins 约束浏览器嵌入来源，不证明调用者身份。

## 验证

```powershell
go test ./sharing ./security/... ./example/sharing
node --test --test-isolation=none example/sharing/viewer.test.mjs
```

Go 测试覆盖实际 handler 的 JSON/Origin 边界、只读匿名访问、长期密钥缩权兑换、短凭据不能自行续期及撤销后的下一次请求。JS 测试覆盖同源只读、并发兑换合并、到期重新兑换与禁止降级。均不代替部署后的真实浏览器 iframe、CSP、反向代理和业务数据范围验证。
