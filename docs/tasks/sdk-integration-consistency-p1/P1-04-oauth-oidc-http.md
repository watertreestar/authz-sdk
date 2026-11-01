# P1-04 OAuth/OIDC HTTP Decoder/Writer

状态：已完成（2026-11-01）

目标：提供严格、限长的 `net/http` 协议解码和安全响应写入辅助，由宿主自行注册路由和组织 Endpoint。

- [x] Authorization/Token/Logout 请求 Decoder。
- [x] 重复/未知参数、错误 Method/Content-Type、畸形编码和超限 Body 失败关闭。
- [x] OAuth JSON 成功/错误 Writer，Token 响应使用 no-store/no-cache/nosniff。
- [x] OIDC Discovery 校验和 JSON Writer。
- [x] 不启动 Server、不注册路由、不绑定固定 URL。
- [x] 测试及全量验证。
