# AptosBFT 核心协议流程

## 本文目标

本文从 `RoundManager` 的事件入口出发，解释 AptosBFT 在单个 epoch 内如何完成 round 推进、提案、投票、QC 聚合、排序投票、提交和 timeout/view-change。重点不是抽象 BFT 论文，而是源码中的状态转换和消息处理边界。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/round_manager.rs` | `process_proposal_msg`、`process_opt_proposal_msg`、`process_vote_msg`、`process_order_vote_msg`、`process_round_timeout_msg` | 共识消息主处理路径。 |
| `consensus/src/liveness/round_state.rs` | `RoundState::process_certificates`、`process_local_timeout`、`insert_vote` | round 推进、pending vote 聚合、timeout。 |
| `consensus/src/liveness/proposal_generator.rs` | `generate_proposal`、`generate_opt_proposal` | 生成普通提案或 optimistic proposal。 |
| `consensus/src/liveness/proposer_election.rs` | `ProposerElection` | round 到 proposer 的映射接口。 |
| `consensus/src/pending_votes.rs` | `PendingVotes` | vote/timeout 聚合成 QC 或 TC。 |
| `consensus/src/pending_order_votes.rs` | `PendingOrderVotes` | order vote 聚合成 ordered proof。 |
| `consensus/consensus-types/src/proposal_msg.rs` | `ProposalMsg` | 普通提案消息。 |
| `consensus/consensus-types/src/opt_proposal_msg.rs` | `OptProposalMsg` | optimistic proposal 消息。 |
| `consensus/consensus-types/src/sync_info.rs` | `SyncInfo` | 携带 highest QC、TC、ordered cert、commit cert 的同步摘要。 |

## Happy Path 时序

```mermaid
sequenceDiagram
    participant L as Leader r
    participant V as Validators
    participant PV as PendingVotes
    participant OV as PendingOrderVotes
    participant BS as BlockStore
    participant P as Pipeline

    L->>V: ProposalMsg or OptProposalMsg
    V->>V: verify proposal and sync info
    V->>BS: insert block and parent certificates
    V->>V: SafetyRules creates Vote
    V->>PV: receive votes
    PV-->>V: 2f plus 1 votes form QC
    V->>BS: insert QC
    V->>V: SafetyRules creates order vote
    V->>OV: broadcast and collect order votes
    OV-->>BS: 2f plus 1 order votes form WrappedLedgerInfo
    BS->>P: finalize ordered blocks
    P-->>BS: commit callback after commit decision
```

Happy path 有两个证书层级：vote 聚合形成 `QuorumCert`，order vote 聚合形成 `WrappedLedgerInfo`。当 order vote 开启时，排序可以在 QC 后通过额外一跳完成；没有 order vote 时，系统回退到 2-chain commit 规则，由连续 QC 推进提交。

## Round 推进

`RoundState::process_certificates` 从 `BlockStore::sync_info()` 读取最高证书：

1. 如果 `highest_ordered_round` 更高，更新本地最高 ordered round。
2. 计算 `new_round = sync_info.highest_round() + 1`。
3. 当 `new_round > current_round` 时，清空上一轮 pending votes、vote_sent、timeout_sent。
4. 根据 `highest_certified_round + 1 == new_round` 判断新 round 来源是 QC 还是 TC。
5. 返回 `NewRoundEvent` 给 `RoundManager::process_new_round_event`。

`RoundManager::process_new_round_event` 再决定当前节点是否为新 round proposer。如果是 proposer 且 `ProposalGenerator::can_propose_in_round` 允许，就异步调用 `generate_and_send_proposal`。如果此前缓存了同 round 的 optimistic proposal，则先把它送入 loopback channel，避免同一 round 同时处理 optimistic proposal 和普通 proposal。

## 普通提案路径

普通 proposal 的入口是 `RoundManager::process_proposal_msg`：

1. 记录 proposal 到达阶段。
2. 调用 `ensure_round_and_sync_up`。如果消息 round 低于本地 current round，直接丢弃；如果 remote `SyncInfo` 更新，先验证并通过 BlockStore 拉取证书和依赖。
3. round 对齐后调用 `process_proposal`。
4. `process_proposal` 检查 proposer、payload、block timestamp、父块、QC 和本地 backpressure。
5. 提案变为 verified proposal 后进入 `process_verified_proposal`。
6. `create_vote` 调用 SafetyRules 构造并签名 vote。
7. vote 被记录到 `RoundState`，再通过 `NetworkSender` 广播或发送给下一轮 proposer。
8. 如果条件允许，`start_next_opt_round` 尝试启动下一轮 optimistic proposal。

## Optimistic Proposal 路径

```mermaid
flowchart TD
    Recv["Receive OptProposalMsg"] --> Enabled{"optimistic rx enabled"}
    Enabled -->|no| Reject["reject message"]
    Enabled -->|yes| Sync["sync up using SyncInfo"]
    Sync --> SameRound{"local current round equals proposal round"}
    SameRound -->|yes| Loop["send block data to loopback"]
    SameRound -->|no| Proposer["verify proposer for target round"]
    Proposer --> Cache["cache in pending opt proposals"]
    Loop --> Convert["convert opt block data to proposal"]
    Cache --> NewRound["process new round event later"]
    NewRound --> Loop
    Convert --> Verify["normal proposal validation and SafetyRules"]
```

Optimistic proposal 的关键差异是它没有 parent QC，而是携带 grandparent QC。源码中的处理策略是先同步和校验 proposer；如果本地还没进入对应 round，就缓存到 `pending_opt_proposals`。等 parent QC 推进本地 round 后，`process_new_round_event` 把缓存 proposal 送回 loopback，再按普通 proposal 的安全规则处理。

这种设计把低延迟路径和安全路径解耦：网络上可以提前传播 optimistic proposal，但真正投票仍要求本地拥有足够证书上下文。

## Vote、QC 与 Order Vote

`RoundManager::process_vote_msg` 的第一步仍是 `ensure_round_and_sync_up`。如果 vote 对应 proposal round 已过期，不处理；如果 `SyncInfo` 更高，先同步证书。进入 `process_vote` 后，`RoundState` 内部的 `PendingVotes` 聚合 vote：

| 聚合结果 | 后续动作 |
|---|---|
| 票数不足 | 保留 pending vote，等待更多 vote。 |
| 形成 QC | 将 QC 插入 `BlockStore`，调用 `process_certificates` 推进 round。 |
| 形成 TC | 将 TC 插入 `BlockStore`，调用 `process_certificates` 推进 round。 |
| 形成 commit proof | 交给 BlockStore 或 pipeline 的提交路径。 |

当 order vote 开启时，形成 QC 后会触发 `broadcast_order_vote`：

1. 从 BlockStore 找到被 vote 的 proposed block。
2. 调用 SafetyRules 创建 `OrderVote`，其 ledger info 指向 proposed block。
3. 广播 `OrderVoteMsg`，消息中携带 order vote 和对应 QC。
4. 如果 block 有 pipeline futures，则通过 `order_vote_tx` 通知 commit vote 阶段。

`process_order_vote_msg` 对 order vote 做范围检查：order vote round 必须高于本地 highest ordered round，并且不能距离最高 ordered round 超过源码中限制窗口。第一次见到某个 ledger info digest 时会验证消息携带的 QC，然后把 order vote 插入 `PendingOrderVotes`。聚合成功后形成 `WrappedLedgerInfo`，再由 BlockStore 将 ordered blocks 送入 execution pipeline。

## Timeout 与 View Change

```mermaid
stateDiagram-v2
    [*] --> NewRound
    NewRound --> WaitingProposal: setup timeout
    WaitingProposal --> Voting: valid proposal
    Voting --> QCReady: enough votes
    QCReady --> NewRound: highest round plus one
    WaitingProposal --> LocalTimeout: local deadline expires
    LocalTimeout --> TimeoutVote: SafetyRules signs timeout
    TimeoutVote --> TimeoutObserved: f plus one timeout accelerates local timeout
    TimeoutVote --> TCReady: 2f plus 1 timeout signatures
    TimeoutObserved --> TCReady
    TCReady --> NewRound: highest TC plus one
```

Timeout 不是简单地“本地等不到 proposal 就换 leader”。源码中 timeout 需要 SafetyRules 签名，并携带最高 QC。收到 f+1 timeout 可以加速本地 timeout，收到 2f+1 timeout 形成 `TwoChainTimeoutCertificate`，TC 允许下一轮 leader 在缺少上一轮 QC 的情况下继续提案。SafetyRules 还会更新 `highest_timeout_round`，用于限制同轮或更旧 round 的 order vote。

## SyncInfo 的作用

`SyncInfo` 是每类共识消息携带的同步摘要。RoundManager 对 proposal、vote、timeout 等消息都会先比较 remote sync info 与本地 BlockStore 的 sync info。如果 remote 有更新证书，流程是：

1. 使用当前 epoch verifier 验证 remote `SyncInfo`。
2. 通过 `BlockStore::add_certs` 插入新证书。
3. 如缺少依赖 block，使用 `BlockRetriever` 从对端或其他 validator 拉取。
4. 调用 `process_certificates` 让 `RoundState` 按最高 QC/TC/ordered cert 推进。

这个设计让单条消息既承载协议动作，也承载“我知道的最高进展”，减少专门同步消息的依赖。

## 关键状态

| 状态 | 位置 | 作用 |
|---|---|---|
| `current_round` | `RoundState` | 本地接受 proposal/vote/timeout 的 round 边界。 |
| `pending_votes` | `RoundState` | 聚合当前 round 的 votes 和 timeout votes。 |
| `pending_order_votes` | `RoundManager` | 保存高于 highest ordered round 的 order votes。 |
| `pending_opt_proposals` | `RoundManager` | 缓存本地尚未进入目标 round 的 optimistic proposal。 |
| `highest_quorum_cert`、`highest_2chain_timeout_cert`、`highest_ordered_cert` | `BlockStore` / `SyncInfo` | 决定 round 推进、同步和提交边界。 |
| `last_vote` | SafetyRules persistent storage | 支持同 round 重试返回旧 vote，避免双签。 |

## 异常路径

- **stale proposal/vote**：消息 round 小于 current round 时，`ensure_round_and_sync_up` 返回 false。
- **future proposal 但 sync 后仍不匹配**：如果消息 round 不等于 sync 后 current round，返回错误，防止跳过协议进度。
- **invalid proposer**：proposal 或 optimistic proposal 的 author 必须匹配 proposer election 结果。
- **payload unavailable**：BlockStore/PayloadManager 可以返回缺失 author bitset，timeout reason 中记录 missing authors。
- **order vote 超出窗口**：`process_order_vote_msg` 限制 order vote round 范围，避免缓存无界增长。
- **timeout 后 order vote**：SafetyRules 的 `safe_for_order_vote` 通过 `highest_timeout_round` 拒绝不安全签名。

## 测试锚点

| 测试文件 | 关键测试 |
|---|---|
| `consensus/src/round_manager_tests/consensus_test.rs` | 覆盖 RoundManager 主协议分支。 |
| `consensus/src/round_manager_tests/opt_proposal_test.rs` | `test_opt_proposal_proposed_no_failures`、`test_normal_proposal_after_opt_proposal_timeout`、`test_process_either_optimistic_or_normal_proposal`。 |
| `consensus/src/pending_votes_test.rs` | `test_two_chain_timeout_votes_aggregation`、`test_two_chain_timeout_aggregate_missing_authors`。 |
| `consensus/src/liveness/round_state_test.rs` | `test_basic_timeout`、`test_round_event_generation`。 |
| `consensus/src/network_tests.rs` | `test_network_api`、`test_rpc`、`test_bad_message`。 |

## 源码阅读建议

1. 先读 `RoundManager::process_new_round_event`，理解 round 入口。
2. 读 `process_proposal_msg`、`process_opt_proposal_msg`、`process_verified_proposal`，串起 proposal 到 vote。
3. 读 `process_vote_msg` 和 `broadcast_order_vote`，串起 vote 到 QC/order vote。
4. 读 `process_order_vote_msg` 和 `PendingOrderVotes`，理解 ordered proof。
5. 读 `RoundState::process_certificates` 和 `process_local_timeout`，理解 QC/TC 如何推进 round。

