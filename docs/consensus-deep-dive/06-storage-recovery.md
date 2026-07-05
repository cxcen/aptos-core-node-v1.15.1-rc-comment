# BlockStore、持久化与恢复

## 本文目标

本文解释 consensus 在内存和持久化之间如何维护 liveness 数据：BlockStore 如何插入 block/QC/TC，BlockTree 如何维护 root 和分支，PendingVotes/PendingOrderVotes 如何转化为证书，PersistentLivenessStorage 如何在重启后恢复未提交进度，以及 RecoveryManager 和 state sync 如何处理落后节点。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/block_storage/block_store.rs` | `BlockStore`、`insert_block`、`insert_single_quorum_cert`、`send_for_execution`、`rebuild` | block tree 门面、持久化顺序、pipeline 集成。 |
| `consensus/src/block_storage/block_tree.rs` | `BlockTree` | in-memory block/QC/ordered cert/commit cert 索引。 |
| `consensus/src/block_storage/sync_manager.rs` | `SyncManager` | 缺块、缺 QC、state sync 判断与拉取。 |
| `consensus/src/block_storage/pending_blocks.rs` | `PendingBlocks` | block retrieval 中等待依赖的 pending block 管理。 |
| `consensus/src/persistent_liveness_storage.rs` | `PersistentLivenessStorage`、`LedgerRecoveryData`、`RootInfo` | 持久化接口和 root 恢复算法。 |
| `consensus/src/recovery_manager.rs` | `RecoveryManager` | 启动时从 ledger 与 consensus DB 组合恢复。 |
| `consensus/src/pending_votes.rs` | `PendingVotes` | vote/timeout vote 聚合。 |
| `consensus/src/pending_order_votes.rs` | `PendingOrderVotes` | order vote 聚合。 |
| `consensus/src/consensusdb/mod.rs` | `ConsensusDB` | consensus liveness DB 访问层。 |

## BlockStore 状态流

```mermaid
flowchart TD
    Recover["RecoveryData from ledger and consensus DB"] --> Build["BlockStore build"]
    Build --> Root["commit root and ordered root"]
    Proposal["verified proposal block"] --> Prefetch["prefetch payload"]
    Prefetch --> Pipeline["attach pipeline futures"]
    Pipeline --> PersistBlock["save block to liveness DB"]
    PersistBlock --> InsertTree["insert block into BlockTree"]
    VoteQC["new QC"] --> VerifyQC["match local ordered-only block info"]
    VerifyQC --> PersistQC["save QC to liveness DB"]
    PersistQC --> TreeQC["insert QC into BlockTree"]
    OrderProof["WrappedLedgerInfo"] --> Ordered["update ordered root"]
    Ordered --> Execute["finalize order in execution client"]
    Commit["commit callback"] --> Prune["advance commit root and prune"]
```

## 持久化顺序

`BlockStore::insert_block_inner` 的顺序体现了 liveness 安全策略：

1. 如果 block payload 存在，先通知 payload manager 预取。
2. 如果启用了 pipeline，先根据 parent pipeline futures 为当前 block 构造 pipeline futures。
3. 等待本地时间达到 block timestamp，避免接受未来 block。
4. 调用 `PersistentLivenessStorage::save_tree` 持久化 block。
5. 更新内存 `BlockTree`。

QC 和 TC 的路径也遵循“先持久化，再更新内存”的规则。这样节点在写入后崩溃，重启时仍能从 DB 恢复证书；节点在写入前崩溃，则内存更新也没有发生。

## Root 与恢复

`PersistentLivenessStorage::recover_from_ledger` 提供 ledger root，`start` 组合 consensus DB 中未提交的 blocks/QCs/votes/TC，构造 `LivenessStorageData`。`LedgerRecoveryData` 再根据是否启用 order vote 和 execution pool window 选择 root：

| 恢复场景 | 处理 |
|---|---|
| ledger info ends epoch | 生成新 epoch genesis block 和 genesis QC。 |
| order vote enabled | ordered root 和 commit root 都从 storage 最新 ledger info 生成 `WrappedLedgerInfo`。 |
| order vote disabled | 从 QC 中找到 commit info 对应 root，再合并 executed state。 |
| execution pool window enabled | 向父链回溯到 window start round，保留执行窗口。 |
| no execution pool window | 只保留 commit root 作为树根。 |

BlockStore build 后会调用 `try_send_for_execution`，按 commit info round 排序，把恢复出的可提交证书重新送给 execution/pipeline。这样重启节点不会丢失崩溃前已经形成且仍在等待执行回调的提交进度。

## PendingVotes 与 PendingOrderVotes

`PendingVotes` 维护当前 round 或相关 block 的 vote/timeout vote 聚合。它需要处理：

- 重复 vote。
- 同 author 冲突 vote。
- 投票权累加。
- QC 形成。
- TC 形成。
- f+1 timeout 加速本地 timeout。

`PendingOrderVotes` 维护 order vote 聚合，按 ledger info digest 去重。第一次收到某个 digest 的 order vote 时，RoundManager 会验证消息携带的 QC；之后同 digest 的 order vote 可以复用已保存 QC。聚合到 2f+1 后形成 `WrappedLedgerInfo`，BlockStore 以它推进 ordered root。

## 缺块同步

当 remote `SyncInfo` 包含本地未知证书时，BlockStore 需要确保证书引用的 blocks 在本地存在。`SyncManager` 和 `BlockRetriever` 负责：

1. 判断 QC/LI 是否需要 fetch。
2. 构造 block retrieval request。
3. 从消息 author 或 validator 集合中拉取缺失 block。
4. 验证返回 block 的 epoch、round、parent 和签名。
5. 插入 block 后再插入 QC/ordered cert。

缺块同步是 RoundManager 的前置动作：只有本地证书依赖完整，RoundState 才能安全推进到新 round。

## Ordered、Committed 与 Pipeline

BlockStore 中有两个关键 root：

| root | 含义 |
|---|---|
| ordered root | 已获得 ordering finality，可进入 execution pipeline 的最高 block。 |
| commit root | execution commit proof 完成并可对外可见的最高 block。 |

`send_for_execution` 接收 `WrappedLedgerInfo` 后：

1. 找到 finality proof 指向的 block。
2. 计算从 ordered root 到目标 block 的路径。
3. 推进 ordered root 并保存 ordered cert。
4. 调用 execution client 的 `finalize_order`。
5. 后续 commit root 由 pipeline commit callback 推进。

这个分离允许 ordering 和 execution 解耦，同时保留清晰的恢复边界。

## 异常路径

- **重复 block**：`insert_block` 如果发现 block 已存在，直接返回已有实例。
- **旧 round block**：低于 ordered root round 的 block 被拒绝。
- **缺 parent**：构建 pipeline 或插入 tree 时找不到 parent 会返回错误，调用方需走 retrieval/state sync。
- **QC 与本地 block info 不匹配**：拒绝插入，避免持久化与内存执行状态冲突。
- **state sync reset**：`abort_pipeline_for_state_sync` 中止所有 block pipeline，等待任务退出。
- **epoch end**：root 恢复以 epoch-ending ledger info 生成新 genesis，旧 epoch block tree 不跨 epoch 复用。

## 测试锚点

| 测试文件 | 关键测试 |
|---|---|
| `consensus/src/block_storage/block_store_test.rs` | `test_highest_block_and_quorum_cert`、`test_qc_ancestry`、`test_block_store_prune`、`test_need_fetch_for_qc`、`test_need_sync_for_ledger_info`。 |
| `consensus/src/consensusdb/consensusdb_test.rs` | consensus DB 存取行为。 |
| `consensus/src/consensusdb/schema/block/test.rs` | block schema。 |
| `consensus/src/consensusdb/schema/quorum_certificate/test.rs` | QC schema。 |
| `consensus/src/pending_votes_test.rs` | timeout vote 聚合。 |
| `consensus/src/pipeline/tests/buffer_manager_tests.rs` | reset、commit、pipeline buffer 交互。 |

## 源码阅读建议

1. 读 `persistent_liveness_storage.rs` 的 trait 和 `LedgerRecoveryData`。
2. 读 `recovery_manager.rs`，确认启动恢复数据来源。
3. 读 `block_store.rs::build`、`insert_block_inner`、`insert_single_quorum_cert`。
4. 读 `block_tree.rs`，看索引和 root 如何更新。
5. 读 `sync_manager.rs`，理解缺块同步何时升级为 state sync。
