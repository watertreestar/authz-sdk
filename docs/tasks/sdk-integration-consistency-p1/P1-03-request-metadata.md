# P1-03 RequestMetadata/TrustedProxy

状态：已完成（2026-11-01）

目标：安全规范化 Scheme、Host、Origin、Client IP 和 Request ID。默认只信任直连信息；只有宿主显式信任直接上游时才解析转发头。

- [x] RequestMetadataResolver/TrustedProxy/PrefixTrustedProxies。
- [x] 直连解析器默认忽略全部转发头。
- [x] 仅在直接上游可信时解析 X-Forwarded 代理链。
- [x] 可直接作为 CSRF `ExternalOriginResolver`。
- [x] `Forwarded` 与 X-Forwarded 不混用，畸形和多值失败关闭。
- [x] 测试及全量验证。
