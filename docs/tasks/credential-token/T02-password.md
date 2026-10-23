# T02：密码

- [x] 实现有资源上限的 Argon2id 编码和验证；
- [x] 增加宿主 Pepper Provider 和 Pepper 轮换；
- [x] 根据参数和当前 Pepper 实现 `NeedsRehash`；
- [x] 测试畸形/不可信编码和错误密码。

验收标准：盐来自 `crypto/rand`；摘要比较使用恒定时间；解码的工作参数在分配资源前受到限制。
