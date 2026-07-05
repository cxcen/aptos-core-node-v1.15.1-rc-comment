# Pipeline 与 Quorum Store 深入分析

## 本文目标

本文解释 Aptos 如何把交易数据传播和区块执行从共识排序中解耦。Quorum Store 负责并行传播交易 batch 并为数据可用性产生 Proof of Store；Pipeline 在 block ordered 后并行执行、签 commit vote、pre-commit、最终 commit。两者共同服务于低延迟和高吞吐，但安全边界不同：QS 不决定顺序，Pipeline 不改变共识投票规则。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/pipeline/README.md` | pipeline design notes | 描述 Zaptos pipeline、optimistic execution、early certification、pre-commit。 |
| `consensus/src/pipeline/pipeline_builder.rs` | `PipelineBuilder::build_for_consensus`、`build_internal` | 为每个 block 构造阶段 future 和 input channel。 |
| `consensus/src/pipeline/buffer_manager.rs` | `BufferManager` | 接收 ordered blocks、聚合 commit votes、处理 reset。 |
| `consensus/src/pipeline/buffer_item.rs` | `BufferItem` | Ordered、Executed、Signed、Aggregated 状态。 |
| `consensus/src/pipeline/commit_reliable_broadcast.rs` | reliable broadcast | commit vote/decision 广播可靠性。 |
| `consensus/src/quorum_store/README.md` | QS design notes | 描述 Narwhal 风格 batch dissemination 和 Optimistic QS。 |
| `consensus/src/quorum_store/batch_generator.rs` | `BatchGenerator` | 从 mempool 拉交易并生成 batch。 |
| `consensus/src/quorum_store/batch_coordinator.rs` | `BatchCoordinator` | 接收、验证、持久化 batch 并回签 digest。 |
| `consensus/src/quorum_store/proof_coordinator.rs` | `ProofCoordinator` | 聚合 signed batch info 成 PoS。 |
| `consensus/src/quorum_store/proof_manager.rs` | `ProofManager::handle_proposal_request` | 管理 proof queue，为 proposal 返回 payload。 |
| `consensus/src/quorum_store/batch_proof_queue.rs` | `BatchProofQueue` | 公平排序、去重、过期、pull session。 |
| `consensus/src/quorum_store/batch_store.rs` | `BatchStore` | 内存和 DB batch 存储、quota、subscriber。 |
| `consensus/src/quorum_store/batch_requester.rs` | `BatchRequester` | 执行阶段缺 batch 时按 PoS signer 拉取。 |

## Pipeline 阶段依赖

```mermaid
flowchart TD
    QC["QC signal"] --> Materialize["materialize payload"]
    Materialize --> Decrypt["decrypt encrypted txns"]
    Decrypt --> Prepare["prepare and verify signatures"]
    Prepare --> RandCheck["check randomness usage"]
    ParentExec["parent execute done"] --> RandCheck
    RandCheck --> WaitRand["wait for randomness if needed"]
    WaitRand --> Execute["execute block"]
    Prepare --> Execute
    ParentExec --> Execute
    Execute --> Ledger["ledger update"]
    ParentLedger["parent ledger update"] --> Ledger
    Ledger --> CommitVote["sign and broadcast commit vote"]
    OrderVote["order vote or order proof"] --> CommitVote
    CommitProof["commit proof"] --> CommitVote
    Ledger --> PreCommit["pre commit"]
    ParentPre["parent pre commit"] --> PreCommit
    OrderProof["order proof"] --> PreCommit
    PreCommit --> CommitLedger["commit ledger"]
    CommitProof --> CommitLedger
    ParentCommit["parent commit"] --> CommitLedger
    CommitLedger --> Notify["notify state sync"]
    CommitLedger --> Post["post commit callback"]
```

`PipelineBuilder` 的 `channel` 为每个 block 创建 input signals：QC、randomness、order vote、order proof、commit proof、observer ordered blocks、secret shared key。`build_internal` 再把这些信号和父 block futures 串成阶段依赖。父子依赖保证状态转换顺序，跨 block 重叠保证资源利用率。

## Pipeline 阶段分析

| 阶段 | 关键依赖 | 作用 |
|---|---|---|
| materialize | QC signal | 等待 block 可认证后解析 payload，QS payload 会拉取 batch。 |
| decrypt | materialize、secret shared key | 对 encrypted transactions 解密，observer 模式也复用该路径。 |
| prepare | decrypt | 交易签名验证、block gas limit 和执行输入整理。 |
| rand txns check | prepare、parent execute | 读取父状态视图中的 module metadata，判断是否需要 randomness。 |
| wait for rand | rand txns check、rand signal | block 若包含 randomness 交易，必须等随机数。 |
| execute | prepare、wait rand、parent execute | 调用 Block-STM 执行。 |
| ledger update | execute、parent ledger update | 生成 `StateComputeResult`。 |
| commit vote | ledger update、order vote/order proof/commit proof | 对执行结果签名并广播 commit vote。 |
| pre-commit | ledger update、parent pre-commit、order proof | 在最终 commit proof 前写入预提交状态。 |
| commit ledger | pre-commit、commit proof、parent commit | 使提交对外可见。 |
| observer publish | parent publish、decrypt、order proof | validator 向 observer 发布 ordered block。 |
| post commit | commit ledger、parent post commit | 更新 BlockStore、payload GC、metrics。 |

## BufferManager 与状态机

`BufferManager` 接收 ordered blocks 并管理 commit vote 聚合。`BufferItem` 状态可抽象为：

```mermaid
stateDiagram-v2
    [*] --> Ordered
    Ordered --> Executed: ledger update ready
    Executed --> Signed: own commit vote sent
    Signed --> Aggregated: 2f plus 1 commit votes
    Aggregated --> [*]: commit proof delivered
```

commit votes 可以早于本地 execution 到达，因此 BufferManager 必须缓存 pending votes，待 block 进入对应状态后再处理。完整 `CommitDecision` 可以使 block 直接快进到 Aggregated。

## Quorum Store Batch 生命周期

```mermaid
sequenceDiagram
    participant M as Mempool
    participant G as BatchGenerator
    participant N as Network
    participant C as BatchCoordinator
    participant S as BatchStore
    participant PC as ProofCoordinator
    participant PM as ProofManager
    participant PG as ProposalGenerator
    participant BR as BatchRequester

    M->>G: pull transactions
    G->>S: persist local batch
    G->>N: broadcast BatchMsg
    N->>C: receive remote batch
    C->>C: validate limits and filter
    C->>S: persist batch
    C->>N: send SignedBatchInfo to author
    N->>PC: signed batch info
    PC->>PC: aggregate signatures
    PC->>N: broadcast ProofOfStore
    N->>PM: receive proof
    PG->>PM: GetPayloadCommand
    PM-->>PG: proof batches, opt batches, inline batches
    BR->>S: fetch missing batch if execution lacks payload
```

## Optimistic QS 三层载荷

`ProofManager::handle_proposal_request` 为 proposal 构造 `OptQuorumStorePayload`。它按一次 `PullSession` 维护去重状态，依次拉取：

| 层级 | 来源 | 可用性语义 |
|---|---|---|
| proof batches | `ProofOfStore` queue | 已有 2f+1 签名，数据应可从 signers 获取。 |
| optimistic batches | batch summary queue | leader 不等待 PoS，执行阶段缺失时再 fetch。 |
| inline batches | full transactions | proof queue fully utilized 且配置允许时作为补充。 |

V2 路径保留 `BatchInfoExt`，可表达 normal/encrypted batch kind；V1 路径降级到 `BatchInfo` 并过滤 V2-only batch。

## Backpressure

| 层级 | 信号 | 动作 |
|---|---|---|
| ProofManager | remaining txn/proof 超过阈值 | 发送 QS backpressure 给 BatchGenerator。 |
| BatchGenerator | QS backpressure | 乘法降低拉取速率，解除后加法恢复。 |
| ProposalGenerator | pipeline pending latency | 降低 block txn/bytes/gas limit，增加提案延迟。 |
| ProposalGenerator | recent execution time | 生成更小 block，给 execution pipeline 排水。 |
| BufferManager | ordered round 与 committed round gap | 暂停从 ordered block channel 取新 block。 |

Backpressure 的共同目标不是改变安全规则，而是降低进入系统的新工作量，避免 speculative execution、pre-commit 和 QS queue 无界增长。

## Reset 与 State Sync

Pipeline reset 有两类请求：

| 请求 | 来源 | 作用 |
|---|---|---|
| `TargetRound` | state sync | 节点落后时停止当前 speculative pipeline，追到目标 ledger info。 |
| `Stop` | epoch end | 终止 epoch 内 pipeline 任务，等待必要 commit 完成。 |

Reset 顺序强调“先让无依赖的 pending commits 完成，再 abort 其他 buffered blocks，再清空 buffer 和 module cache”。这避免 epoch 边界或 state sync 中断时留下引用旧 state view 的 future。

## 关键状态

| 状态 | 位置 | 作用 |
|---|---|---|
| `PipelineFutures` | `PipelinedBlock` | 每个 block 的阶段 future 集合。 |
| `PipelineInputTx` | `PipelinedBlock` | 给阶段 future 注入 QC、randomness、order proof、commit proof。 |
| `PreCommitStatus` | `PipelineBuilder` / BlockStore | 控制 pre-commit 是否可推进。 |
| `BatchProofQueue` | ProofManager | proof/opt batch 排序、去重、过期。 |
| `BatchStore` | Quorum Store | batch memory/DB 存储和 subscriber 通知。 |
| `BackPressure` | ProofManager to BatchGenerator | 调节 QS 交易拉取速率。 |

## 异常路径

- **QS batch 缺失**：执行 materialize payload 时通过 BatchRequester 从 PoS signers 或作者拉取。
- **batch 过期**：ProofManager 和 BatchProofQueue 按 block timestamp GC 过期 batch。
- **commit vote 早到**：BufferManager 缓存 pending commit votes，block executed 后再应用。
- **commit decision 早到**：可直接快进 BufferItem 到 Aggregated。
- **randomness block**：包含 randomness 交易时 execute 等待 randomness，optimistic execution 优势下降。
- **encrypted transaction**：decryption 阶段等待 secret shared key，V2 observer message 也携带相关解密输入。

## 测试锚点

| 测试文件 | 关键测试 |
|---|---|
| `consensus/src/pipeline/tests/buffer_manager_tests.rs` | BufferManager 状态、reset、commit 交互。 |
| `consensus/src/pipeline/tests/signing_phase_tests.rs` | commit vote signing。 |
| `consensus/src/pipeline/tests/ordering_state_computer_tests.rs` | ordering state computer。 |
| `consensus/src/quorum_store/tests/batch_generator_test.rs` | batch creation、gas bucket、batch v2、encrypted transaction。 |
| `consensus/src/quorum_store/tests/batch_proof_queue_test.rs` | sorting、duplicates、soft limit、full utilization。 |
| `consensus/src/quorum_store/tests/proof_manager_test.rs` | payload request、expiration、priority、fairness。 |
| `consensus/src/quorum_store/tests/batch_store_test.rs` | insert/expire、quota、bootstrap GC。 |
| `consensus/src/quorum_store/tests/batch_requester_test.rs` | missing batch fetch。 |

## 源码阅读建议

1. 先读 `consensus/src/pipeline/README.md` 和 `quorum_store/README.md`。
2. 读 `pipeline_builder.rs::build_internal`，画出每个 future 的依赖。
3. 读 `buffer_manager.rs` 和 `buffer_item.rs`，理解 ordered block 到 commit proof。
4. 读 `proof_manager.rs::handle_proposal_request` 和 `batch_proof_queue.rs`，理解 proposal payload 如何被选出。
5. 读 `batch_store.rs` 和 `batch_requester.rs`，理解数据可用性和缺失恢复。

