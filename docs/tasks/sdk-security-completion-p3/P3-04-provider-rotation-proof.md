# P3-04 Provider 能力声明与轮换 Proof

状态：已完成

- 新增版本化 `keyring.ProviderCapabilities` 与 `CapabilityProvider`。
- 能力声明覆盖 Provider ID/版本、算法、生命周期操作和硬件保护标记。
- Rotation Effect 增加 SchemaVersion、稳定 EffectID、PlanVersion 和 StateVersion。
- 新增 `rotation.EffectProof`、构造器和严格 Validator，绑定 Effect、计划、状态版本、执行 ID 与 Provider 版本。
- 不连接 KMS/HSM/Vault，不执行密钥生成、激活、退休或删除。
