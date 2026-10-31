> 历史记录说明：本文记录对应阶段的计划/验收，不是当前 API 契约。旧接口、兼容行为和覆盖率已被后续清理替代；当前以 [统一模型契约](/docs/security/canonical-api.md) 和 [兼容层删除验收](/docs/review/兼容层删除与统一模型验收.md) 为准。

# T06：集成审查

- [x] 更新 README 和宿主接入示例；
- [x] 验证现有认证和 Token 服务兼容性；
- [x] 执行格式化、单测、Race、Vet、Fuzz Seed 和覆盖率检查；
- [x] 审查依赖和敏感数据面；
- [x] 发布 `docs/security/implementation-review.md` 作为证据。

验收标准：全部检查通过；审查将每个设计不变量映射到代码或测试；剩余风险有明确记录。
