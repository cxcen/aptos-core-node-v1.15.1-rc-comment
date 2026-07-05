# Aptos Consensus 总体架构

## 本文目标

本文解释 Aptos consensus 在节点内的装配方式、epoch 生命周期、Actor/Channel 模型和关键模块边界。读完后应能回答：节点启动后 consensus 如何连接网络、mempool、execution、state sync、Quorum Store、randomness、DAG 和 observer；一个 epoch 内哪些组件持有状态，哪些组件只通过消息驱动。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/lib.rs` | crate module declarations | 定义 consensus crate 模块边界，禁止 unsafe。 |
| `consensus/src/consensus_provider.rs` | `start_consensus` | 节点侧装配入口，创建 execution proxy、epoch manager、network task、QS DB、randomness storage。 |
| `consensus/src/epoch_manager.rs` | `EpochManager`、`start_round_manager`、`start` | 维护跨 epoch 状态，处理 epoch proof、reconfiguration、state sync 和 per-epoch 子任务。 |
| `consensus/src/round_manager.rs` | `RoundManager` | 单 epoch 的核心事件处理器，负责 proposal、vote、order vote、timeout、sync info。 |
| `consensus/src/network.rs` | `NetworkSender`、`NetworkTask` | 把 consensus message 映射到 AptosNet RPC/direct-send。 |
| `consensus/src/block_storage/block_store.rs` | `BlockStore` | 保存 block tree、QC、ordered/commit root、pipeline future。 |
| `consensus/src/pipeline/pipeline_builder.rs` | `PipelineBuilder` | 为每个 block 构造异步执行、签名、预提交、最终提交阶段。 |
| `consensus/src/quorum_store/quorum_store_builder.rs` | quorum store spawn path | 组装 batch/proof/payload 组件。 |
| `consensus/src/dag/adapter.rs`、`consensus/src/dag/bootstrap.rs` | `StorageAdapter`、`DagBootstrapper` | DAG 模式与 storage、pipeline、network 的适配入口。 |
| `consensus/src/consensus_observer/observer/consensus_observer.rs` | `ConsensusObserver` | fullnode/VFN 从 validator publisher 订阅 ordered data 的非投票路径。 |

## 总体架构

```mermaid
flowchart TD
    Node["Aptos Node Runtime"] --> Provider["ConsensusProvider"]
    Provider --> Epoch["EpochManager"]
    Epoch --> Network["NetworkTask and NetworkSender"]
    Epoch --> Round["RoundManager"]
    Epoch --> QS["Quorum Store"]
    Epoch --> Rand["Randomness and Secret Sharing"]
    Epoch --> Dag["DAG Bootstrapper"]
    Round --> Store["BlockStore"]
    Round --> Safety["MetricsSafetyRules"]
    Round --> Live["RoundState and proposer election"]
    Round --> Payload["PayloadManager"]
    Store --> Tree["BlockTree"]
    Store --> Pipe["PipelineBuilder"]
    Pipe --> Exec["ExecutionProxy"]
    Pipe --> StateSync["State Sync Notifier"]
    Pipe --> Publisher["ConsensusPublisher"]
    Publisher --> Observer["ConsensusObserver"]
```

这张图体现三个层级：

| 层级 | 组件 | 状态特点 |
|---|---|---|
| 节点级 | `ConsensusProvider`、network runtime、DB handles | 负责把 consensus 插入节点运行时，生命周期跨越多个 epoch。 |
| epoch 级 | `EpochManager`、`RoundManager`、`BlockStore`、`QuorumStore`、`rand`、`dag` | validator set 和 on-chain config 固定；epoch 结束时整体重建或停止。 |
| block 级 | `PipelinedBlock`、`PipelineFutures`、QS batch/proof、observer pending block | 跟随 block 或 batch 生命周期，commit、GC、reset 后释放。 |

## Epoch 启动与重配置

```mermaid
sequenceDiagram
    participant Provider as ConsensusProvider
    participant Epoch as EpochManager
    participant Net as NetworkTask
    participant Safety as SafetyRules
    participant Round as RoundManager
    participant Pipe as Pipeline
    participant Sync as StateSync

    Provider->>Epoch: create with storage, network, execution
    Provider->>Net: spawn consensus network task
    Epoch->>Safety: initialize with epoch change proof
    Epoch->>Pipe: build execution pipeline resources
    Epoch->>Round: start round manager for current epoch
    Round->>Net: send and receive consensus messages
    Round->>Pipe: finalize ordered blocks
    Sync-->>Epoch: reconfiguration notification
    Epoch->>Round: stop old epoch tasks
    Epoch->>Safety: initialize next epoch
    Epoch->>Round: start new epoch round manager
```

`EpochManager` 是边界最清楚的生命周期组件。它需要同时理解两类输入：网络上来自其他 validator 的 epoch proof、proposal、vote 等消息；本地 execution/state sync 产生的 reconfiguration 事件。当发现消息 epoch 高于本地 epoch 时，它不会盲目接收未来 epoch 的共识动作，而是先验证 `EpochChangeProof`，必要时通过 state sync 追到新 epoch，然后重建 per-epoch 组件。

## Actor 与共享状态

Consensus 大部分组件按 actor/message-passing 组织：`NetworkTask` 收消息，`EpochManager` 做跨 epoch 路由，`RoundManager` 做单 epoch 事件处理，Quorum Store、DAG、randomness、observer 各有自己的 async loop 或 channel。例外是 `BlockStore`：它被 RoundManager、sync manager、pipeline callback、execution path 共同访问，因此内部使用 `Arc<RwLock<BlockTree>>` 和一组受控的持久化顺序。

关键原则：

- 网络输入先做 epoch/message 类型路由，不能直接进入 safety signing。
- RoundManager 不直接持有私钥；签名通过 `MetricsSafetyRules` 包装的 `TSafetyRules` 接口完成。
- BlockStore 在插入 block/QC/TC 时先写 `PersistentLivenessStorage`，再更新内存树。
- Pipeline future 绑定在 `PipelinedBlock` 上，由 block 插入、QC/order proof/commit proof 的 oneshot 信号驱动。
- Quorum Store 不决定 consensus 顺序，只提供 payload references 或 inline payload。
- Consensus Observer 不投票，只验证 publisher 推送的 proof 和 payload 后执行或 fallback 到 state sync。

## 核心数据流

| 数据流 | 起点 | 终点 | 说明 |
|---|---|---|---|
| 提案流 | `ProposalGenerator` | `NetworkSender::broadcast_proposal` | 当前 round proposer 从 BlockStore 和 PayloadManager 生成 block，SafetyRules 签 proposal。 |
| 投票流 | `RoundManager::process_verified_proposal` | `NetworkSender::broadcast_vote` 或 `send_vote` | 验证 proposal 后创建 vote；广播或发给下一轮 proposer。 |
| 证书流 | `PendingVotes` | `BlockStore::add_certs` 和 `RoundState::process_certificates` | vote 聚合成 QC 或 TC 后推进本地最高证书和 round。 |
| 排序流 | `broadcast_order_vote` | `PendingOrderVotes` 和 `BlockStore::send_for_execution` | order votes 聚合成 `WrappedLedgerInfo` 后 block 进入 ordered/execution pipeline。 |
| 载荷流 | mempool / QS | `PayloadManager` / `BlockPreparer` | Direct mempool 或 QS batch/proof 被 materialize 为交易列表。 |
| 执行流 | `PipelineBuilder` | execution/storage/state sync | ordered block 执行、生成 ledger update、commit vote、pre-commit 和 final commit。 |
| observer 流 | `ConsensusPublisher` | `ConsensusObserver` | validator pipeline 发布 ordered blocks、payload、commit decision 给 observer。 |

## 关键状态

| 状态 | 所在组件 | 作用 |
|---|---|---|
| 当前 epoch 和 verifier | `EpochManager`、`EpochState` | 决定 validator set、签名验证和 proposer election 视图。 |
| 当前 round、timeout、pending votes | `RoundState` | 控制本地是否进入新 round、是否触发 timeout、是否已投票。 |
| `last_voted_round`、`one_chain_round`、`highest_timeout_round`、`last_vote` | `SafetyRules` persistent storage | 防止重启后双签或违反 2-chain/order-vote 安全规则。 |
| block tree、QC、TC、ordered cert、commit cert | `BlockStore` / `BlockTree` | 保存本地已知链、证书和 root。 |
| pipeline futures 和 input tx | `PipelinedBlock` | 把 QC、randomness、order proof、commit proof 信号传给对应 block 的异步阶段。 |
| batch store 和 proof queue | `Quorum Store` | 维护交易可用性证明、去重和提案拉取队列。 |
| observer pending blocks/payloads | `ConsensusObserver` | 缓存已排序但 payload 未齐的 block，订阅切换或 fallback 时清理。 |

## 异常路径

- **收到未来 epoch 消息**：`EpochManager` 先验证 epoch proof 或请求 epoch retrieval，再决定是否 state sync。
- **proposal 缺少依赖 block/QC**：RoundManager 通过 `BlockRetriever` 和 BlockStore 的 sync path 拉取缺失父块或证书。
- **round timeout**：`RoundState` 触发 local timeout，SafetyRules 签 timeout，2f+1 timeout 聚合成 TC 后推进 round。
- **pipeline 堆积**：ProposalGenerator 根据 pipeline latency/execution time 降低 block size 或延迟提案；BufferManager 也限制 ordered backlog。
- **pre-commit 与 state sync 冲突**：pipeline 使用 `PreCommitStatus` 和 reset 流程暂停或清理 speculative state。
- **observer 进度异常**：Observer 终止订阅、清空 pending block state，并进入 state sync fallback。

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/round_manager_tests/consensus_test.rs` | proposal、vote、QC、timeout、sync 等 RoundManager 行为。 |
| `consensus/src/round_manager_tests/opt_proposal_test.rs` | optimistic proposal 与普通 proposal 的互斥和 fallback。 |
| `consensus/src/block_storage/block_store_test.rs` | BlockStore 插入、QC、prune、path、缺块同步判断。 |
| `consensus/src/network_tests.rs` | consensus network API、RPC、bad message、split round。 |
| `consensus/src/pipeline/tests/buffer_manager_tests.rs` | pipeline buffer 状态、commit proof 和 reset 相关行为。 |
| `consensus/src/quorum_store/tests/proof_manager_test.rs` | proposal payload 拉取、过期、优先级、公平性。 |
| `consensus/src/dag/tests/integration_tests.rs` | DAG 路径集成行为。 |

## 源码阅读建议

1. 从 `consensus/src/lib.rs` 看模块边界。
2. 读 `consensus/src/consensus_provider.rs`，确认节点启动时注入哪些依赖。
3. 读 `consensus/src/epoch_manager.rs` 的启动、epoch proof 和 `start_round_manager` 相关路径。
4. 读 `consensus/src/round_manager.rs` 的消息处理函数。
5. 按兴趣分流到 `safety-rules`、`block_storage`、`pipeline`、`quorum_store`、`dag`、`rand`、`consensus_observer`。

