# DAG 共识路径

## 本文目标

本文解释 `consensus/src/dag/` 中的 DAG 共识路径：它如何构造 node、可靠广播、维护 DAG store、选择 anchor、排序提交、补齐缺失父节点，并与 storage、pipeline、state sync 接口对接。DAG 模式不是 RoundManager 的简单替代函数，而是一组独立组件，通过 adapter 与已有执行和提交基础设施复用。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/dag/mod.rs` | module exports | DAG 子模块边界。 |
| `consensus/src/dag/bootstrap.rs` | `DagBootstrapper` | 从 storage 和 epoch state 启动 DAG 组件。 |
| `consensus/src/dag/adapter.rs` | `StorageAdapter`、`ProofNotifier` | DAG 与 block storage、pipeline、commit proof 的接口。 |
| `consensus/src/dag/dag_driver.rs` | `DagDriver` | DAG 主驱动，处理 certified nodes 并触发 ordering。 |
| `consensus/src/dag/dag_handler.rs` | handler | 连接网络、driver、fetcher、RB handler。 |
| `consensus/src/dag/dag_store.rs` | `DagStore` | 保存 DAG nodes、round bitmask、incomplete rounds。 |
| `consensus/src/dag/dag_fetcher.rs` | `DagFetcherService`、`TDagFetcher` | 拉取缺失 parents。 |
| `consensus/src/dag/dag_network.rs` | `TDAGNetworkSender`、RPC fallback | DAG 网络发送和 RPC。 |
| `consensus/src/dag/rb_handler.rs` | reliable broadcast handler | node 广播接收、签名和存储。 |
| `consensus/src/dag/order_rule.rs` | order rule | anchor 选择和 DAG ordering。 |
| `consensus/src/dag/anchor_election/` | round robin、leader reputation adapter | anchor proposer 选择。 |
| `consensus/src/dag/dag_state_sync.rs` | state sync bridge | DAG 落后时和 state sync 交互。 |
| `consensus/src/dag/types.rs` | `Node`、`CertifiedNode`、`DAGMessage` | DAG 协议类型。 |

## 模块图

```mermaid
flowchart TD
    Bootstrap["DagBootstrapper"] --> Store["DagStore"]
    Bootstrap --> Network["DAG Network"]
    Bootstrap --> Driver["DagDriver"]
    Bootstrap --> Fetcher["DagFetcher"]
    Bootstrap --> RB["Reliable Broadcast Handler"]
    Driver --> Order["OrderRule"]
    Driver --> Anchor["Anchor Election"]
    Driver --> Adapter["StorageAdapter"]
    Fetcher --> Store
    RB --> Store
    Network --> Fetcher
    Network --> RB
    Adapter --> Pipeline["Execution Pipeline"]
    Adapter --> Proof["ProofNotifier"]
    Driver --> StateSync["DAG State Sync"]
```

## DAG Node 与 CertifiedNode

DAG 的基本单位是 `Node`。一个 node 绑定 epoch、round、author、payload、parents metadata 和签名。`CertifiedNode` 表示 node 已获得足够投票或认证，可被 DAG store 和 ordering 逻辑用于构造强链接。

与 round-based block tree 的父指针不同，DAG node 通常引用上一轮多个 parents。这样 leader bottleneck 被移除：多个 validator 可以并行广播自己的 node，DAG ordering 后再从图中选定提交顺序。

## Reliable Broadcast

Reliable broadcast handler 负责接收远端 node，验证并传播投票或认证结果。它的边界是：

1. 网络输入都先验证 epoch、author、签名和父节点元数据。
2. 对缺失父节点不直接接受完整 ordering，而是触发 fetch。
3. 本地存储成功后才通知 driver 或 waiter。
4. 重复 node 和过旧 round 应被忽略或作为已知数据处理。

测试 `rb_handler_tests.rs` 覆盖成功、失败和 storage 路径。

## DagStore 与 Fetcher

`DagStore` 保存已知 nodes、certified nodes、round bitmask 和 incomplete round。`DagFetcherService` 根据待插入 node 的 parent metadata 判断缺失 parents，生成 `RemoteFetchRequest`，并通过 `RpcWithFallback` 向多个 responders 拉取。

```mermaid
sequenceDiagram
    participant H as DAG Handler
    participant S as DagStore
    participant F as DagFetcher
    participant N as DAG Network
    participant R as Remote Validators

    H->>S: try add node
    S-->>H: missing parents
    H->>F: local fetch request
    F->>S: compute missing metadata and bitmask
    F->>N: remote fetch request
    N->>R: RPC with fallback
    R-->>N: certified nodes
    N-->>F: fetch response
    F->>S: add fetched certified nodes
    S-->>H: parent dependencies satisfied
```

Fetcher 使用 `(target_round, bitmask)` 去重 inflight requests，避免多个本地 node 触发相同缺失父节点拉取。

## Anchor Election 与 Ordering

DAG ordering 通过 anchor election 和 order rule 把图转换为线性提交顺序。anchor election 可以是 round-robin，也可以适配 leader reputation。Order rule 的核心任务是：

- 根据 round 和 author 选择 candidate anchor。
- 检查 anchor 是否有足够强链接。
- 从 anchor 反向遍历可提交 ancestors。
- 输出确定性 ordered nodes，交给 adapter/pipeline。

确定性是关键：所有 honest validators 在同一 DAG 视图下必须输出相同顺序。源码中相关测试集中在 `order_rule_tests.rs`。

## Adapter 与 Pipeline

DAG 不是单独执行交易的系统。`StorageAdapter` 和 `ProofNotifier` 把 DAG ordering 输出接入已有 execution/pipeline 语义：

| DAG 输出 | 适配动作 |
|---|---|
| ordered nodes | 转换为执行输入或 block-like payload。 |
| commit proof | 通知 pipeline 或 storage 更新。 |
| state sync target | 与 DAG state sync bridge 交互。 |

这样 DAG 路径复用 execution、state sync、commit proof、observer 的下游能力，同时保持 ordering 逻辑独立。

## State Sync 与 Bootstrap

DAG bootstrap 需要从 storage 恢复 base state，包括已提交 round、epoch state、DAG storage snapshot。若本地 DAG 缺口超过 fetch 能力，或者远端无法提供足够 certified nodes，系统应通过 DAG state sync 追到可继续参与的状态。

Bootstrap 的设计要点：

- 先建立 epoch 内 validator/verifier 视图。
- 恢复 committed base 和 DAG store。
- 启动 network、fetcher、RB handler、driver。
- 确保 driver 看到的初始 state 与 storage/pipeline root 一致。

## 关键状态

| 状态 | 位置 | 作用 |
|---|---|---|
| node metadata | `types.rs` | fetch、verification、bitmask 的最小单位。 |
| round bitmask | `DagStore` | 表示某 round 哪些 authors 的 nodes 已存在。 |
| lowest incomplete round | `DagStore` | fetch 和 GC 边界。 |
| anchor candidates | `order_rule.rs` / `anchor_election` | 决定可排序 DAG 区域。 |
| inflight fetch requests | `DagFetcherService` | 合并重复 fetch。 |
| storage base state | `bootstrap.rs` | 启动 DAG 的 committed boundary。 |

## 异常路径

- **缺失 parents**：fetcher 拉取 certified parents；拉取失败时 driver 不能对该 node 排序。
- **RPC fallback 失败**：尝试多个 responders，全部失败后返回 `DagFetchError::Failed`。
- **过旧 round**：fetch request 如果低于 lowest incomplete round，说明本地已同步越过该 round，应拒绝或忽略。
- **签名验证失败**：node、certified node、fetch response 都必须使用 epoch verifier 验证。
- **state sync gap**：无法通过 DAG fetch 补齐时，进入 DAG state sync。
- **anchor 不满足强链接**：order rule 不输出提交，等待更多 certified nodes。

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/dag/tests/types_test.rs` | node verify、certified node verify、fetch request、snapshot bitmask、network message。 |
| `consensus/src/dag/tests/fetcher_test.rs` | fetcher receiver。 |
| `consensus/src/dag/tests/rb_handler_tests.rs` | reliable broadcast 接收成功、失败、storage。 |
| `consensus/src/dag/tests/order_rule_tests.rs` | order rule safety 和 basic ordering。 |
| `consensus/src/dag/tests/dag_driver_tests.rs` | certified node handler、driver drop。 |
| `consensus/src/dag/tests/dag_network_test.rs` | RPC fallback。 |
| `consensus/src/dag/tests/dag_state_sync_tests.rs` | DAG state sync。 |
| `consensus/src/dag/tests/integration_tests.rs` | DAG 集成路径。 |

## 源码阅读建议

1. 从 `types.rs` 读 `Node`、`CertifiedNode`、`DAGMessage`。
2. 读 `dag_store.rs`，理解 bitmask 和 incomplete round。
3. 读 `rb_handler.rs` 和 `dag_fetcher.rs`，理解数据进入 DAG 的两个入口。
4. 读 `order_rule.rs` 和 `anchor_election/`，理解确定性排序。
5. 读 `adapter.rs`、`bootstrap.rs`、`dag_state_sync.rs`，理解 DAG 与共识执行系统的连接。

