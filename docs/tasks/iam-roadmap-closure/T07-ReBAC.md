# T07：关系授权

- [x] 强类型租户关系元组、对象、主体和主体集合。
- [x] Relation Schema、允许的 Subject Type/Subject Set 和 Tuple 增删状态机。
- [x] Snapshot 直接关系、嵌套主体集合、Union、Intersection、Exclusion、Computed Userset 和 Tuple-to-Userset 求值。
- [x] Caveat 使用宿主 Context 纯求值；未知条件、租户越界、最大深度和循环失败关闭。
- [x] 返回证明路径，提供 Checker/BatchChecker 外部引擎契约。

实现包：`relationship`；外部引擎的网络客户端和数据存储不进入 SDK。
