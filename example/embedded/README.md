# 受限 iframe 握手示例

[parent.js](parent.js) 运行在外部系统 A；[frame.js](frame.js) 运行在使用本 SDK 的 B 公开 bootstrap。两个无依赖 ES module 对应 [受限嵌入协议 v1](../../docs/security/embedded-protocol.md)，需要 HTTPS、Web Crypto 和支持 AbortSignal.any 的现代浏览器。

A 页面接入：

```js
import { attachEmbeddedFrame } from "./parent.js";
const detach = attachEmbeddedFrame({
  iframe: document.querySelector("iframe"),
  iframeOrigin: "https://reports.example",
  frameURL: "https://reports.example/embed/frame",
  requestLaunch: async (handshake) => {
    // A 的后端限制访问者/资源、保存 launch_id，使用应用凭证调用 B。
    const response = await fetch("/integrations/report-launch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
      body: JSON.stringify(handshake),
    });
    if (!response.ok) throw new Error("Launch rejected");
    return response.json();
  },
});
// 卸载时 detach()；A 后端另行撤销已保存的 launch_id。
```

B 的公开页面接入：

```js
import { startEmbeddedFrame } from "./frame.js";
const frame = await startEmbeddedFrame({
  parentOrigin: "https://partner.example", // 来自 B 已批准配置
  onAuthorized: async ({ request }) => {
    const response = await request("/api/embed/reports/report-42");
    if (response.ok) renderReport(await response.json());
  },
  onClosed: () => clearReport(),
});
```

示例不启动服务、不内置应用秘密，也不提供真实凭证验证器或数据库。宿主按协议提供签发/兑换/撤销端点、静态资源及 CSP；报告资源应由 B 配置，不信任任意父页面传入的 ID。不要在 async UI 回调中遗漏自身错误处理。

JS 测试使用模拟窗口和真实 Web Crypto，覆盖来源/窗口/frame_id 检查、旧页面响应丢弃、一次性兑换、令牌不泄露给父窗口和丢失响应处理：

```sh
node --test --test-isolation=none example/embedded/handshake.test.mjs
```

Go 端完整流程和三框架路由测试：`go test ./embedded ./security/...`。这些不是跨域真实浏览器 E2E；部署时还应验证实际 CSP、TLS、iframe sandbox 和页面数据清理。
