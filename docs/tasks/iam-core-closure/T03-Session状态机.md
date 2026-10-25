# T03 Session 状态机

## 验收标准

- 支持创建、轮换、触碰、单个撤销、按主体撤销和应用 SessionEffect。
- 轮换建立父子链并撤销旧 Session。
- 状态不包含 Cookie 或 Token 明文，ID 由宿主生成。

## 实现

`authn/session.Machine` 返回新状态与统一审计事件；`SnapshotStore` 适配现有 SessionAuthenticator。
