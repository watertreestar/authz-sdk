# P0-02 统一原子 Replay 接口

状态：已完成（2026-11-01）

## 目标

定义由宿主实现的统一 `ReplayProtector.Reserve` 原子占用契约，并让 `private_key_jwt` 与 HMAC Nonce 可使用同一契约。

## SDK 交付

- 命名空间、键、绝对过期时间组成的原子 Reserve 接口。
- `reserved=false` 明确表示已占用；错误表示状态未知并失败关闭。
- private_key_jwt 和 HMAC 的适配入口。
- 兼容旧专用 Replay 接口的迁移路径。

## SDK 不交付

- Redis、数据库或进程内生产实现。
- `Exists` + `Put` 两阶段接口。

## 验收

- [x] `replay.Protector`、`ProtectorFunc`、命名空间和安全组合键完成。
- [x] `private_key_jwt` 通过 `Config.ReplayProtector` 接入；旧 `Replay` 保留兼容且禁止同时配置。
- [x] HMAC 通过 `NewHMACAuthenticatorWithReplayProtector` 接入；旧构造器保留兼容。
- [x] 重复返回 `reserved=false`，存储错误映射为不可用并失败关闭。
- [x] 单元测试和全量验证通过。
