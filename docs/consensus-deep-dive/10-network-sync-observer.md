# 网络、状态同步与 Consensus Observer

## 本文目标

本文解释 consensus 的网络边界、消息路由、block retrieval、state sync 和 observer 路径。核心观点：validator consensus 网络是投票和证书传播路径；state sync 是落后节点追赶 committed ledger 的权威路径；consensus observer 是 fullnode/VFN 订阅 validator 输出的非投票快路径，必须独立验证 proof 和 payload，并在进度异常时 fallback。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/network_interface.rs` | `ConsensusMsg` | consensus 网络消息枚举。 |
| `consensus/src/network.rs` | `NetworkSender`、`NetworkTask` | RPC/direct-send 发送和接收。 |
| `consensus/consensus-types/src/block_retrieval.rs` | block retrieval types | 缺块拉取请求和响应。 |
| `consensus/consensus-types/src/epoch_retrieval.rs` | epoch retrieval types | epoch proof 请求和响应。 |
| `consensus/src/block_storage/sync_manager.rs` | `SyncManager` | missing block/QC/state sync 判断。 |
| `consensus/src/recovery_manager.rs` | `RecoveryManager` | 启动恢复和 ledger root 处理。 |
| `consensus/src/state_computer.rs` | `StateComputer` trait | consensus 到 execution/state sync 的抽象接口。 |
| `consensus/src/consensus_observer/network/observer_message.rs` | `ConsensusObserverMessage` | observer request/response/direct-send 类型。 |
| `consensus/src/consensus_observer/publisher/consensus_publisher.rs` | `ConsensusPublisher` | validator publisher。 |
| `consensus/src/consensus_observer/observer/consensus_observer.rs` | `ConsensusObserver` | observer 主逻辑。 |
| `consensus/src/consensus_observer/observer/state_sync_manager.rs` | observer state sync manager | observer fallback 同步。 |
| `consensus/src/consensus_observer/observer/subscription_manager.rs` | subscription manager | 管理 publisher 订阅。 |

## Consensus 网络消息

`ConsensusMsg` 覆盖 proposal、optimistic proposal、vote、order vote、timeout、sync info、epoch retrieval、block retrieval、QS 消息、pipeline commit 消息、DAG 消息和 observer 相关消息。`NetworkSender` 把高层动作封装为 broadcast、send 或 RPC：

| 方法 | 消息 | 语义 |
|---|---|---|
| `broadcast_proposal` | `ProposalMsg` | leader 广播普通提案。 |
| `broadcast_opt_proposal` | `OptProposalMsg` | leader 广播 optimistic proposal。 |
| `broadcast_vote` | `VoteMsg` | validator 广播 vote。 |
| `send_vote` | `VoteMsg` | validator 把 vote 发给指定 proposer。 |
| `broadcast_timeout_vote` | `VoteMsg` | timeout vote 广播。 |
| `broadcast_order_vote` | `OrderVoteMsg` | order vote 广播。 |
| `broadcast_commit_vote` | `CommitVote` | pipeline commit vote 广播。 |

## 网络与同步时序

```mermaid
sequenceDiagram
    participant Peer as Remote Peer
    participant Net as NetworkTask
    participant Epoch as EpochManager
    participant Round as RoundManager
    participant Store as BlockStore
    participant Ret as BlockRetriever
    participant Sync as StateSync

    Peer->>Net: ConsensusMsg
    Net->>Epoch: unverified event
    Epoch->>Epoch: check epoch
    Epoch->>Round: verified event for current epoch
    Round->>Store: compare local SyncInfo
    Store-->>Round: missing certificates or blocks
    Round->>Ret: fetch missing blocks
    Ret->>Peer: block retrieval RPC
    Peer-->>Ret: block response
    Ret->>Store: insert verified blocks
    Store-->>Round: updated SyncInfo
    Round->>Sync: request state sync if gap too large
```

## SyncInfo 与 Block Retrieval

当 remote `SyncInfo` 比本地更新时，RoundManager 不直接信任消息中引用的 block。它先验证证书签名，再调用 BlockStore 的 cert insertion path。若 QC、ordered cert 或 commit cert 引用本地未知 block，BlockStore 通过 `BlockRetriever` 发送 block retrieval RPC。

Block retrieval 的安全边界：

- 返回 block 必须属于当前 epoch。
- block author 和签名必须有效。
- parent/QC 关系必须可验证。
- response 不能让本地跳过 committed ledger 的 state sync 边界。

如果差距过大、commit proof 已超过本地可安全重放范围，系统应让 state sync 接管。

## Epoch Retrieval 与 Reconfiguration

不同 epoch 消息由 `EpochManager` 处理。若收到未来 epoch 消息：

1. 先判断本地是否有对应 epoch proof。
2. 没有时通过 epoch retrieval 向对端请求。
3. 验证 `EpochChangeProof`。
4. 如果需要，调用 state sync 追到 epoch-changing ledger info。
5. 停止旧 epoch 的 RoundManager/DAG/QS/randomness/pipeline 任务。
6. 初始化 SafetyRules 和新 epoch state。
7. 启动新 epoch consensus。

这个路径保证 validator set 切换只由已提交 reconfiguration 驱动，而不是由未来 epoch 网络消息直接驱动。

## Consensus Observer 路径

```mermaid
sequenceDiagram
    participant Pipe as Validator Pipeline
    participant Pub as ConsensusPublisher
    participant Net as Observer Network
    participant Obs as ConsensusObserver
    participant Exec as Observer Execution
    participant SS as State Sync

    Pipe->>Pub: ordered block and payload ready
    Pub->>Net: direct send ordered block
    Pub->>Net: direct send block payload
    Pub->>Net: direct send commit decision
    Net->>Obs: observer message
    Obs->>Obs: verify proof, digest, signatures
    Obs->>Exec: finalize ordered block
    Obs->>Exec: forward commit decision
    Obs->>Obs: check progress and subscriptions
    Obs->>SS: fallback sync on stalled progress
```

Observer 不参与 validator 投票。`ConsensusObserverMessage` 包含：

| 类型 | 说明 |
|---|---|
| `Subscribe` / `Unsubscribe` | observer 向 publisher 订阅或退订。 |
| `OrderedBlock` / `OrderedBlockV2` | publisher 推送已排序 block 和 ordered proof。 |
| `BlockPayload` | publisher 推送 block payload。 |
| `CommitDecision` | publisher 推送 commit proof。 |
| `OrderedBlockWithWindow` | 携带执行窗口的 ordered block 变体。 |

Observer 对所有网络输入都按未信任数据处理：ordered proof、commit proof、payload digest、payload proof signatures 都必须重新验证。payload 缺失时，ordered block 会进入 pending；payload 到达并验证后再送 execution。

## Observer Fallback

`ConsensusObserver::check_progress` 定期检查：

- 是否已经处于 fallback sync。
- 是否正在 sync 到 commit decision。
- 是否按预期推进 ordered/committed progress。
- active subscriptions 是否健康。

若进度异常，observer 会终止订阅、清空 pending block state、重置 execution pipeline，并调用 state sync fallback。订阅切换同样会清空 pending state，避免旧 publisher 窗口中的数据污染新订阅。

## 关键状态

| 状态 | 位置 | 作用 |
|---|---|---|
| network peer id / author | `network.rs`、`network_interface.rs` | 消息来源和 validator author 映射。 |
| `SyncInfo` | consensus messages | 携带最高 QC/TC/ordered/commit progress。 |
| pending block retrieval | `PendingBlocks` / `BlockRetriever` | 缺失 block 的本地等待和远端请求。 |
| observer block data | `ObserverBlockData` | observer root、payload store、pending ordered blocks。 |
| subscriptions | `SubscriptionManager` | publisher 集合和健康状态。 |
| fallback state | `ObserverFallbackManager`、observer state sync manager | 判断是否切到 state sync。 |

## 异常路径

- **bad network message**：NetworkTask 或 EpochManager 记录 invalid message 并丢弃。
- **同 epoch 但 stale round**：RoundManager 丢弃过期 proposal/vote/order vote。
- **future epoch**：EpochManager 请求或验证 epoch proof，不直接处理 future proposal。
- **block retrieval 失败**：根据缺口和 state sync 策略重试或升级 state sync。
- **observer payload digest 不匹配**：拒绝 payload 并记录 invalid message metric。
- **observer subscriptions 失效**：终止订阅并清空 pending block state。
- **observer progress stalled**：进入 fallback state sync。

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/network_tests.rs` | `test_split_network_round`、`test_network_api`、`test_rpc`、`test_bad_message`。 |
| `consensus/src/block_storage/block_store_test.rs` | `test_need_fetch_for_qc`、`test_need_sync_for_ledger_info`。 |
| `consensus/src/dag/tests/dag_network_test.rs` | DAG RPC fallback。 |
| `consensus/src/quorum_store/tests/network_listener_test.rs` | QS network listener 不被满队列阻塞。 |
| `consensus/src/consensus_observer/observer/` | observer 代码目录，需结合模块内测试或集成测试补充验证。 |
| `consensus/src/twins/basic_twins_test.rs` | Byzantine/network partition 场景模拟。 |

## 源码阅读建议

1. 读 `network_interface.rs::ConsensusMsg`，建立消息全集。
2. 读 `network.rs::NetworkSender` 和 `NetworkTask`，理解发送和接收。
3. 读 `round_manager.rs::sync_up` 和 `ensure_round_and_sync_up`。
4. 读 `consensus/src/block_storage/sync_manager.rs` 和 `consensus/consensus-types/src/block_retrieval.rs`。
5. 读 `consensus/src/consensus_observer/network/observer_message.rs`、`consensus/src/consensus_observer/publisher/consensus_publisher.rs`、`consensus/src/consensus_observer/observer/consensus_observer.rs`。
