> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# P0-02 Cookie 与 CSRF

- [x] 提供安全 Cookie Policy、创建和清除辅助。
- [x] 校验 Secure、HttpOnly、SameSite 和 `__Host-` 不变量。
- [x] net/http 与 Gin 提供 Session-aware CSRF 中间件。
- [x] Origin、Fetch Metadata、重复 Cookie/Header 和 Session-bound Token 失败关闭。
- [x] 增加稳定错误、审计和宿主接入说明。
