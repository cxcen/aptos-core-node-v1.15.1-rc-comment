# AptosBFT 共识技术原理深入分析

本文聚焦 Aptos 链式 BFT 共识路径，解释 proposal、vote、QC、order vote、TC、SafetyRules 和 RoundManager 如何共同实现安全排序。DAG 路径见 [DAG 共识技术原理深入分析](12-dag-consensus-principles.md)，相关文章横向分析见 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。

## 源码坐标

| 源码 | 关注点 |
|---|---|
| `consensus/README.md` | AptosBFT 协议说明，覆盖 2-chain commit、order votes、optimistic proposals、timeouts。 |
| `consensus/src/round_manager.rs` | 单 epoch 内的事件处理核心，处理 proposal、vote、order vote、timeout、sync info。 |
| `consensus/src/liveness/round_state.rs` | 当前 round、timeout、pending votes、new round event。 |
| `consensus/src/liveness/proposal_generator.rs` | 生成 block proposal，选择 payload，填充 failed authors。 |
| `consensus/src/liveness/proposer_election.rs` | leader/proposer 选择与合法性检查。 |
| `consensus/src/pending_votes.rs` | 聚合普通 votes 和 timeout votes，形成 QC 或 2-chain TC。 |
| `consensus/src/pending_order_votes.rs` | 聚合 order votes，形成 ordered ledger info。 |
| `consensus/src/block_storage/block_store.rs` | 保存 block tree、QC、TC、ordered/committed root、payload availability。 |
| `consensus/src/block_storage/block_tree.rs` | block tree 内部状态和证书更新。 |
| `consensus/safety-rules/src/safety_rules.rs` | SafetyRules 公共入口、epoch 初始化、proposal 签名、preferred state 更新。 |
| `consensus/safety-rules/src/safety_rules_2chain.rs` | 2-chain vote、timeout、order vote 的核心安全规则。 |
| `consensus/consensus-types/src/proposal_msg.rs` | proposal 消息校验，包含 optimistic proposal 结构约束。 |
| `consensus/consensus-types/src/vote_msg.rs` | vote 消息和 sync info 校验。 |
| `consensus/consensus-types/src/order_vote.rs` | order vote 数据结构。 |
| `consensus/consensus-types/src/order_vote_msg.rs` | order vote 携带 QC 的网络消息。 |
| `consensus/consensus-types/src/timeout_2chain.rs` | 2-chain timeout 与 timeout certificate。 |
| `consensus/consensus-types/src/sync_info.rs` | highest QC、highest TC、highest ordered certificate 的同步摘要。 |

## 协议目标与故障模型

AptosBFT 是 Byzantine Fault Tolerant State Machine Replication 协议。在 n=3f+1 的 validator set 中，它容忍最多 f 个 Byzantine validators：

- 安全性：即使网络异步或 Byzantine validators 任意作恶，也不会让两个诚实节点提交冲突 ledger 前缀。
- 活性：在部分同步模型下，当网络进入同步期并且足够诚实 validators 在线，协议能持续产生新区块。
- 性能：通过 2-chain commit、order votes、optimistic proposals 和 decoupled execution 减少提交延迟与执行阻塞。

从研究谱系看，AptosBFT 位于 HotStuff/Jolteon 风格的链式 BFT 路径上：它仍然以每轮单 proposer 和 QC/TC 证据推进 round，但吸收了两类工程优化：

- Narwhal 风格的数据传播解耦：通过 Quorum Store 把大交易 batch 从 leader proposal 关键路径中移走。
- Block-STM/pipeline 风格的执行解耦：排序先发生，执行和 commit vote 在 pipeline 中并行推进。

## 形式化模型与 quorum 交集

设当前 epoch 的 validator 集合为 \(V\)，投票权函数为 \(w(i)\)，总投票权为：

$$
W = \sum_{i \in V} w(i)
$$

`ValidatorVerifier` 使用两个核心阈值：

$$
Q = \text{quorum\_voting\_power}
$$

$$
B = W - Q + 1
$$

等权 \(n=3f+1\) 时，\(Q=2f+1\)，\(B=f+1\)。两个 quorum \(S_1,S_2\) 的交集满足：

$$
\text{weight}(S_1 \cap S_2) \ge \text{weight}(S_1) + \text{weight}(S_2) - W
$$

当两个集合都达到 \(Q\) 时：

$$
\text{weight}(S_1 \cap S_2) \ge 2Q-W
$$

由于 Byzantine 投票权小于 \(W/3\)，两个 quorum 的交集中必然包含诚实投票权。诚实 validator 的 SafetyRules 不会为冲突分支签出破坏规则的 vote、timeout 或 order vote，因此 quorum 交集把本地签名约束放大成全局安全性。

```mermaid
flowchart TD
    Q1["Quorum S1"] --> I["Intersection contains honest weight"]
    Q2["Quorum S2"] --> I
    I --> SR["Honest SafetyRules"]
    SR --> NoDouble["no conflicting vote or order vote"]
    NoDouble --> Safety["global safety"]
```

## 证书与签名对象公式

一个 block \(B_r\) 在 round \(r\) 被 QC 认证，等价于 quorum validators 对它的 vote ledger info 签名：

$$
QC(B_r) \Longleftrightarrow
\text{weight}(\{i \mid \sigma_i(VoteData(B_r))\}) \ge Q
$$

一个 round \(r\) 形成 TC，等价于 quorum validators 签了对应 timeout：

$$
TC(r) \Longleftrightarrow
\text{weight}(\{i \mid \sigma_i(Timeout(r,hqc_i))\}) \ge Q
$$

收到 blocking 阈值的 timeout 时可触发本地 echo：

$$
EchoTimeout(r) \Longleftrightarrow
\text{weight}(\{i \mid \sigma_i(Timeout(r,*))\}) \ge B
$$

order certificate 则要求先有 QC，再聚合 quorum order votes：

$$
OrderCert(B_r) \Longleftrightarrow QC(B_r) \land
\text{weight}(\{i \mid \sigma_i(OrderLI(B_r))\}) \ge Q
$$

```mermaid
flowchart LR
    Proposal["Block B"] --> VoteSet["Vote signatures"]
    VoteSet --> QC{"weight >= Q"}
    QC -->|是| QCBlock["QC(B)"]
    QCBlock --> OrderSet["OrderVote signatures"]
    OrderSet --> OQ{"weight >= Q"}
    OQ -->|是| Ordered["OrderCert(B)"]
    Timeout["Timeout signatures"] --> Echo{"weight >= B"}
    Echo --> Local["local timeout echo"]
    Timeout --> TCQ{"weight >= Q"}
    TCQ --> TC["TC(round)"]
```

## 核心对象

| 对象 | 作用 |
|---|---|
| `Block` | leader 在某个 round 提出的区块，携带 payload、parent id、QC、timestamp、failed authors。 |
| `ProposalMsg` | 网络上的 proposal，包含 block 和 `SyncInfo`。 |
| `Vote` | validator 对 proposed block 的签名投票，签名对象是包含 ledger info 的 vote data。 |
| `VoteMsg` | vote 加上发送方的 `SyncInfo`，供接收方同步本地视图。 |
| `QuorumCert` | 2f+1 votes 聚合后形成的证书，证明某 block 被 quorum 认证。 |
| `OrderVote` | validator 对已形成 QC 的 block 发出的排序投票。 |
| `WrappedLedgerInfo` | order votes 聚合后的 ordered certificate，驱动 ordered block 进入 pipeline。 |
| `TwoChainTimeout` | validator 对某 round 超时的签名输入，携带 highest QC。 |
| `TwoChainTimeoutCertificate` | 2f+1 timeout signatures 聚合后的 TC，允许跳过未达成证书的 round。 |
| `SyncInfo` | 当前最高 QC、最高 TC、最高 ordered certificate 的摘要，用于消息校验和状态同步。 |

## 一句话模型

每个 round 有一个 proposer 生成 block。validators 验证 block 后通过 SafetyRules 签 vote，2f+1 votes 聚合为 QC。QC 形成后 validators 广播 order vote，2f+1 order votes 形成 ordered ledger info，使 block 被排序并送入 pipeline。若 round 超时，timeout votes 聚合成 TC，下一 round proposer 可基于 TC 安全跳过空档继续提案。order vote 路径提供更短的排序确认，2-chain commit 规则保留兼容的 fallback。

```mermaid
sequenceDiagram
    participant L as Leader r
    participant V as Validators
    participant SR as SafetyRules
    participant PV as PendingVotes
    participant OV as PendingOrderVotes
    participant P as Pipeline

    L->>V: ProposalMsg with Block and SyncInfo
    V->>V: 验证 proposer payload parent QC
    V->>SR: construct_and_sign_vote_two_chain
    SR-->>V: Vote
    V->>PV: 发送或广播 Vote
    PV-->>V: 2f+1 votes form QC
    V->>SR: construct_and_sign_order_vote
    SR-->>V: OrderVote
    V->>OV: 广播并聚合 OrderVote
    OV-->>V: 2f+1 order votes form ordered LI
    V->>P: new_ordered_cert
    P-->>V: 执行并提交 ledger
```

## RoundManager：事件分发与状态推进中心

`RoundManager` 是单 epoch 内最核心的状态机。它同时面对网络、block store、SafetyRules、pipeline、proposal generator 和 round state。

主路径分为五类事件：

| 事件 | 入口 | 结果 |
|---|---|---|
| 新 round | `process_new_round_event` | 当前节点是 proposer 时生成 proposal，清理旧 order votes，处理 pending optimistic proposal。 |
| proposal | `process_proposal_msg`、`process_proposal` | 校验 proposal，插入 block store，等待 payload，调用 SafetyRules 签 vote。 |
| vote | `process_vote_msg`、`process_vote` | 聚合 vote，形成 QC 或 TC，触发 round 推进或 order vote。 |
| order vote | `process_order_vote_msg` | 验证随消息携带的 QC，聚合 ordered ledger info，触发 `new_ordered_cert`。 |
| timeout | `process_round_timeout_msg`、`process_round_timeout` | 聚合 timeout，形成 TC 或触发本地 timeout echo。 |

```mermaid
flowchart TD
    Event["VerifiedEvent"] --> Kind{"事件类型"}
    Kind --> Proposal["ProposalMsg"]
    Kind --> Vote["VoteMsg"]
    Kind --> Order["OrderVoteMsg"]
    Kind --> Timeout["RoundTimeoutMsg"]
    Kind --> NewRound["NewRoundEvent"]
    Proposal --> ProcessProposal["process_proposal"]
    Vote --> ProcessVote["process_vote"]
    Order --> ProcessOrder["process_order_vote_msg"]
    Timeout --> ProcessTimeout["process_round_timeout"]
    NewRound --> Propose["process_new_round_event"]
    ProcessProposal --> Safety["SafetyRules 签 vote"]
    ProcessVote --> Cert{"QC 或 TC"}
    ProcessOrder --> Ordered["ordered certificate"]
    ProcessTimeout --> Cert
    Cert --> RoundState["RoundState process_certificates"]
    Ordered --> Pipeline["pipeline new_ordered_cert"]
    Propose --> Network["broadcast proposal"]
```

## Proposal 校验：先证明“这个 block 属于当前安全视图”

proposal 进入 vote 之前，需要同时通过消息层、liveness 层和 storage 层约束：

- `ProposalMsg::verify_well_formed` 校验 epoch、parent id、QC、TC/previous round、author 和 proposer 合法性。
- `RoundManager::process_proposal` 校验 validator transactions、payload 数量/大小、proposer election、failed authors、timestamp deadline。
- `BlockStore::insert_block` 把 verified block 放进 block tree，后续 payload 等待和 backpressure 重试都复用同一 block。
- `BlockStore::check_payload` 失败时不会投票，而是等待 payload availability。
- 背压打开时，proposal 会被重新投递给本地 verified queue，直到投票窗口结束或背压解除。

这个顺序保证了一个 validator 不会因为 payload 缺失、执行拥塞或过期 proposal 而签出不可恢复的 vote。

## Vote 与 QC：排序前先认证 block

`process_verified_proposal` 调用 `vote_block`，`vote_block` 再调用 `SafetyRules::construct_and_sign_vote_two_chain`。签名成功后，vote 会被保存到 liveness storage，并根据配置发送给下一 round leader 或广播给全体 validators。

`PendingVotes` 负责聚合：

- 同一 author 重复 vote 被当作 duplicate。
- 同一 author 同 round 不同 ledger info 被识别为 equivocation。
- ledger info digest 作为聚合 key。
- 达到 quorum voting power 后生成 `QuorumCert`。
- timeout votes 达到 quorum 后生成 `TwoChainTimeoutCertificate`。
- 达到 f+1 timeout voting power 时返回 `EchoTimeout`，触发本地 timeout echo。

```mermaid
flowchart TD
    VoteMsg["VoteMsg"] --> Receiver{"本节点是否应处理该 round"}
    Receiver -->|否| Ignore["忽略"]
    Receiver -->|是| Pending["PendingVotes insert_vote"]
    Pending --> Dup{"重复或双投"}
    Dup -->|重复| Done["返回"]
    Dup -->|双投| Error["记录 equivocation"]
    Dup -->|有效| Power["累加 voting power"]
    Power --> Quorum{"达到 2f+1"}
    Quorum -->|否| Added["VoteAdded"]
    Quorum -->|是| QC["NewQuorumCertificate"]
    QC --> Store["BlockStore 更新 QC"]
    Store --> OrderVote["广播 order vote"]
    Store --> NewRound["RoundState 推进 round"]
```

## 2-chain SafetyRules：本地私钥的安全边界

SafetyRules 的职责是保护 validator consensus 私钥。RoundManager 可以验证消息、等待 payload、调度网络，但最终是否签 vote、timeout、order vote 必须由 SafetyRules 决定。

2-chain 主路径在 `safety_rules_2chain.rs` 中实现：

### 投票规则

`safe_to_vote` 允许两类 vote：

1. block round 等于 block QC round 加一。
2. block round 等于 TC round 加一，并且 block QC round 不低于 TC 中 highest HQC round。

这允许协议在正常链式推进和超时跳轮两种情况下都能继续前进，同时要求 proposal 的 QC 不能落后于 TC 所承认的最高 QC。

公式化表示为：

$$
SafeVote(B, TC) \Longleftrightarrow
round(B)=round(QC_B)+1
\lor
(round(B)=round(TC)+1 \land round(QC_B) \ge hqc\_round(TC))
$$

### 超时规则

`safe_to_timeout` 要求：

1. timeout round 等于 timeout 携带 QC round 加一，或等于已有 TC round 加一。
2. timeout 携带 QC round 不低于本地 `one_chain_round`。

通过后，SafetyRules 会更新 `highest_timeout_round`，并按需更新 `last_voted_round`。

公式化表示为：

$$
SafeTimeout(r, hqc, TC) \Longleftrightarrow
(r=round(hqc)+1 \lor r=round(TC)+1)
\land round(hqc) \ge one\_chain\_round
$$

### Order Vote 规则

`safe_for_order_vote` 要求 block round 大于本地 `highest_timeout_round`。这条规则避免 validator 已经对某 round 表达 timeout 后，又对同一或更旧 round 的 block 进行 order vote。

公式化表示为：

$$
SafeOrderVote(B) \Longleftrightarrow round(B) > highest\_timeout\_round
$$

这三个规则共同限制本地私钥：

```mermaid
flowchart TD
    Input["Proposal or timeout evidence"] --> VoteRule["SafeVote"]
    Input --> TimeoutRule["SafeTimeout"]
    Input --> OrderRule["SafeOrderVote"]
    VoteRule --> Persist1["persist last vote"]
    TimeoutRule --> Persist2["persist highest timeout round"]
    OrderRule --> Persist3["persist observed QC state"]
    Persist1 --> Global["quorum intersection lifts local rule"]
    Persist2 --> Global
    Persist3 --> Global
    Global --> NoConflict["no conflicting ordered certificates"]
```

```mermaid
flowchart TD
    Request["签名请求"] --> Type{"请求类型"}
    Type --> Vote["Vote"]
    Type --> Timeout["Timeout"]
    Type --> Order["OrderVote"]
    Vote --> Last["检查 last_voted_round"]
    Last --> SafeVote["safe_to_vote"]
    SafeVote --> Observe["observe_qc 更新 one_chain 状态"]
    Observe --> SignVote["签 LedgerInfo"]
    SignVote --> PersistVote["持久化 last_vote 和 SafetyData"]
    Timeout --> SafeTimeout["safe_to_timeout"]
    SafeTimeout --> UpdateTimeout["更新 highest_timeout_round"]
    UpdateTimeout --> PersistTimeout["持久化 SafetyData"]
    Order --> VerifyOrder["verify_order_vote_proposal"]
    VerifyOrder --> ObserveOrder["observe_qc"]
    ObserveOrder --> SafeOrder["safe_for_order_vote"]
    SafeOrder --> SignOrder["签 ordered-only LedgerInfo"]
```

## 2-chain commit 与 order vote 的关系

AptosBFT 当前同时具备两条排序/提交路径：

### 2-chain commit fallback

`construct_ledger_info_2chain` 的规则很直接：当 proposed block 的 round 与其 QC certified block 的 round 连续时，vote 中的 `LedgerInfo` commit 被 QC 认证的父 block。换成链式图：

$$
Commit(B_0) \Longleftrightarrow
\exists B_1:\ parent(B_1)=B_0 \land QC(B_0) \in B_1 \land round(B_1)=round(B_0)+1
$$

```mermaid
flowchart LR
    B0["B0 round r"] --> B1["B1 round r+1"]
    B1 --> Vote["validators vote B1"]
    Vote --> QC1["QC for B1"]
    QC1 --> Commit["vote ledger info commits B0"]
```

这条路径不要求额外 order votes。它利用连续两轮 QC 证明 B0 已经处在安全前缀中。

### Order vote 快路径

order vote 是 AIP-89 引入的排序确认路径。QC 形成后，validators 为 QC 对应 block 签 ordered-only `LedgerInfo`。2f+1 order votes 聚合后形成 ordered certificate，RoundManager 调用 `new_ordered_cert` 把该 block 送入 pipeline。

order vote 快路径的排序公式是：

$$
Ordered(B_r) \Longleftrightarrow QC(B_r) \land OrderCert(B_r)
$$

```mermaid
flowchart LR
    Proposal["Block B"] --> Votes["2f+1 Vote"]
    Votes --> QC["QC for B"]
    QC --> OrderVotes["2f+1 OrderVote"]
    OrderVotes --> Ordered["Ordered LedgerInfo"]
    Ordered --> Pipeline["Pipeline 执行提交"]
```

两者的区别：

| 维度 | 2-chain commit | Order vote |
|---|---|---|
| 触发条件 | B 与其 QC certified parent round 连续 | 某 block 形成 QC 后收集 order votes |
| 签名对象 | vote 中的 ledger info | ordered-only ledger info |
| 主要用途 | fallback commit 证明 | 更快产生 ordered certificate |
| 安全关键 | 连续 2-chain 和 SafetyRules vote 规则 | `safe_for_order_vote` 和 QC 验证 |

## Optimistic Proposal：减少等待 parent QC 的网络跳数

普通 proposal 需要 leader 在看到 parent QC 后再提出下一 round block。Optimistic proposal 让下一 round leader 在已经为 parent block 投票后，提前发送扩展 parent 的 proposal，并携带 grandparent QC。接收方会把 optimistic proposal 放入 pending 队列，等 parent QC 到达后再处理。

```mermaid
sequenceDiagram
    participant Lr as Leader r
    participant Vr as Validator
    participant Lnext as Leader r plus 1
    participant RM as RoundManager

    Lr->>Vr: round r proposal with grandparent QC
    Vr->>Vr: 验证并投 vote
    Vr->>Lnext: vote for round r
    Lnext->>Lnext: 满足下一 round proposer 条件
    Lnext->>RM: start_next_opt_round
    RM->>Vr: optimistic proposal for round r plus 1
    Vr->>Vr: 暂存 pending optimistic proposal
    Vr->>Vr: parent QC 到达
    Vr->>RM: 处理 pending optimistic proposal
```

源码约束来自 `RoundManager::start_next_opt_round`：

- optimistic proposal 配置必须启用。
- proposal generator 没有处在背压状态。
- 本节点必须是下一 round 合法 proposer。
- 本节点已经为 parent block 投票。
- parent block 携带的 QC 必须是 grandparent round。
- 本节点尚未在下一 round 生成普通 proposal。

该路径缩短正常网络下的等待时间，但不绕过 SafetyRules。最终 vote 仍需满足 `safe_to_vote`。

## Timeout 与 TC：从失败 round 安全跳出

当 round 超时，本地会构造 `TwoChainTimeout`，其中包含 timeout round 和 highest QC。SafetyRules 校验后签 timeout。`PendingVotes` 聚合 timeout signatures：

- 达到 f+1 timeout voting power，返回 `EchoTimeout`，本地尚未 timeout 时跟随发送 timeout。
- 达到 2f+1 timeout voting power，生成 `TwoChainTimeoutCertificate`。
- TC 会写入 block store 的 highest 2-chain timeout cert，并进入 `SyncInfo`。
- 下一 round proposal 可基于 TC 进入 `safe_to_vote` 的第二条路径。

```mermaid
stateDiagram-v2
    [*] --> RoundRunning
    RoundRunning --> VotePath: 收到有效 proposal
    VotePath --> QCReady: 2f+1 votes
    QCReady --> NextRound: highest round advances
    RoundRunning --> LocalTimeout: 本地计时器到期
    LocalTimeout --> EchoTimeout: f+1 timeout
    EchoTimeout --> TCReady: 2f+1 timeout
    TCReady --> NextRound: TC advances round
    NextRound --> RoundRunning
```

TC 的核心作用不是提交某个 block，而是证明某 round 已经被 quorum 放弃，从而让后续 proposer 能在不破坏安全性的前提下跳过它。

TC 和 vote 的组合可以理解为“跳轮后仍要继承最高安全证据”：

```mermaid
flowchart TD
    R["round r timeout"] --> TC["TC(r)"]
    TC --> Next["proposal at round r+1"]
    Next --> Check{"proposal QC round >= TC highest HQC round"}
    Check -->|是| Vote["SafetyRules may vote"]
    Check -->|否| Reject["reject unsafe proposal"]
    Vote --> QC["new QC"]
    QC --> Progress["round advances"]
```

## SyncInfo：每条消息都携带视图摘要

`SyncInfo` 让接收方快速判断远端是否比本地更新：

- highest QC 帮助验证 proposal 和 vote 的 certified round。
- highest TC 帮助 round 跳转和 timeout 恢复。
- highest ordered certificate 帮助落后节点同步 ordered 前缀。

RoundManager 在处理 proposal、vote、timeout、order vote 前都会走 `ensure_round_and_sync_up` 或消息自身 verify 逻辑。接收方如果发现远端证据更新，会先补齐本地 block store 或触发 state sync，再决定是否处理当前消息。

## RoundState：把证书转成 new round

`RoundState::process_certificates` 使用 `BlockStore::sync_info()` 计算新 round。它会比较最高 certified round、highest timeout round 和 highest ordered round，然后在新 round 大于当前 round 时：

- 清理旧 pending votes。
- 重置本地 vote/timeout 状态。
- 重新设置 timeout deadline。
- 生成 `NewRoundEvent`，reason 是 `QCReady` 或 `Timeout`。

这使 RoundManager 不需要在每个事件处理处手写 round 切换逻辑。QC 和 TC 都汇入同一个 round state 更新入口。

## BlockStore 与 pipeline：排序和执行解耦

AptosBFT vote 主要对排序事实签名，不等待完整执行结果后再形成 QC。排序完成后，ordered block 进入 pipeline：

1. materialize payload。
2. 解密或处理 validator transactions。
3. prepare block。
4. execute。
5. sign commit vote。
6. 聚合 commit decision。
7. pre-commit 和 commit ledger。

这种设计让共识网络不被执行延迟直接阻塞，但也要求 block store 保留足够窗口供 pipeline、state sync 和 recovery 使用。

### Narwhal 与 Quorum Store 对 AptosBFT 的意义

Narwhal 论文指出，leader-based BFT 的实际瓶颈常常是大块交易数据传播，而不是 vote/QC 这类小元数据。AptosBFT 仍然是链式 BFT，但通过 Quorum Store 把数据传播变成单独层：

```mermaid
flowchart TD
    Mempool["Mempool transactions"] --> QS["Quorum Store batches"]
    QS --> PoS["Proof of Store"]
    PoS --> Proposal["AptosBFT proposal payload references"]
    Proposal --> Vote["Vote and QC"]
    Vote --> Order["Order vote or 2-chain order"]
    Order --> Fetch["Pipeline materializes payload"]
    Fetch --> Execute["Block-STM execution"]
```

这个分层带来的工程边界是：

| 层 | 做什么 | 不做什么 |
|---|---|---|
| Quorum Store | 传播、验证、存储 batch，聚合 Proof of Store | 不决定 block 顺序 |
| AptosBFT | 排序 proposal、聚合 QC/TC/order vote | 不在 vote 前等待完整执行 |
| Pipeline | materialize payload、执行、commit vote、ledger commit | 不改变共识给出的顺序 |

### Block-STM 对 pipeline 的意义

Block-STM 的前提是所有节点已经拥有同一个预设交易顺序。AptosBFT 的 order certificate 或 2-chain commit 给出这个顺序，pipeline 才能把 block 交给执行层做乐观并行执行。换句话说，Block-STM 解决的是“已排序后如何高吞吐执行”，不是“如何排序”。

### Prefix Consensus 对 AptosBFT 的对比价值

Prefix Consensus 研究的是 multi-proposer、leaderless、censorship-resistant BFT：参与方输入向量，协议输出安全可提交和可扩展的 prefix。当前 AptosBFT 不是 Prefix Consensus 实现；它仍然是每 round 单 proposer。因此这篇论文对本文的价值主要是对比：

| 问题 | AptosBFT 当前路径 | Prefix Consensus 研究方向 |
|---|---|---|
| 数据入口 | 当前 round proposer 组装 proposal | 每 slot 多 proposer 输入向量 |
| 抗审查来源 | Quorum Store、公平队列、failed authors、leader reputation 等工程机制 | prefix/ranking/demotion 的协议级包含性 |
| 活性依赖 | 部分同步下 honest proposer、QC/TC 推进 | leaderless 终止目标 |
| 仓库实现 | `RoundManager`、`SafetyRules`、`BlockStore` 已实现 | 当前仓库没有等价协议实现 |

这也解释了 DAG 路径的重要性：DAG 让每个 validator 都能贡献 node，从结构上减少单 proposer 数据入口的压力；但它和 Prefix Consensus 仍是不同协议族。

## 安全性推导

安全性的关键交叉点如下：

| 条件 | 防止的问题 |
|---|---|
| quorum 交集 | 两个 2f+1 集合至少交于一个诚实 validator。 |
| `last_voted_round` | 同一 validator 不会为非递增 round 签新 vote 或 timeout。 |
| `safe_to_vote` | 跳过超时 round 时，proposal 的 QC 不落后于 TC 所承认的最高 QC。 |
| `safe_to_timeout` | validator 不会对低于本地 one-chain 进展的 QC 签 timeout。 |
| `safe_for_order_vote` | 已 timeout 的 round 不再签同 round 或更旧 round 的 order vote。 |
| proposal parent/QC 校验 | block 必须扩展 SyncInfo 中认可的 certified parent。 |
| pending vote equivocation 检测 | 同一 author 同 round 不同 vote 不会被当作正常聚合输入。 |

因此，一个 Byzantine leader 可以发无效 proposal、双提案、缺 payload proposal 或过期 proposal，但诚实 validator 的签名路径会阻止这些消息形成冲突的 QC 或 ordered certificate。

## 活性推导

活性依赖以下工程条件：

- proposer election 在同步期内持续选择在线 honest leaders。
- proposal payload 能在 round deadline 内可用。
- validators 能收集到 quorum votes 或 quorum timeouts。
- TC 能通过 `SyncInfo` 传播到下一 round proposer。
- optimistic proposal 不会因背压长期压住普通 proposal。
- state sync 和 block retrieval 能补齐落后节点缺失的 certified blocks。

RoundManager 的设计把这些条件分别落在不同机制上：payload availability、backpressure resend、timeout echo、TC aggregation、sync info、pending optimistic proposals 和 block store recovery。

## 与 DAG 共识的关键差异

| 维度 | AptosBFT | DAG 共识 |
|---|---|---|
| 每轮数据入口 | 单 proposer block | 每个 validator 的 node |
| 排序核心 | QC、order vote、TC 在链式 round 中推进 | anchor rule 在线性化 certified DAG |
| 证书对象 | block vote data 和 ledger info | node metadata |
| 超时机制 | timeout votes 聚合为 TC | round 由 strong links 和 responsive 策略推进 |
| 数据缺失处理 | payload fetch、block retrieval、state sync | parent fetch、DAG bitmask、DAG state sync |
| 提交路径 | order certificate 或 2-chain commit | ordered nodes 进入 pipeline 后提交 |

## 调试阅读路线

| 现象 | 首查位置 |
|---|---|
| proposal 收到但不投票 | `ProposalMsg::verify_well_formed`、`RoundManager::process_proposal`、payload availability、backpressure。 |
| SafetyRules 拒签 vote | `safe_to_vote`、`last_voted_round`、TC/HQC round 关系。 |
| QC 聚合失败 | `PendingVotes::insert_vote`、ledger info digest、author voting power、duplicate/equivocation。 |
| order vote 没有形成 | `broadcast_order_vote`、`PendingOrderVotes::insert_order_vote`、QC 验签、`safe_for_order_vote`。 |
| 节点频繁 timeout | payload 拉取、proposal 未到达、round deadline、timeout reason 聚合。 |
| 新 round 不推进 | `RoundState::process_certificates`、`BlockStore::sync_info`、highest QC/TC。 |
| optimistic proposal 被搁置 | `pending_opt_proposals`、parent QC 到达路径、`start_next_opt_round` 条件。 |
| ordered 后执行停住 | `pipeline/`、block store execution window、commit vote 聚合。 |

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/round_manager_tests/consensus_test.rs` | proposal、vote、timeout、QC、round 推进的基础路径。 |
| `consensus/src/round_manager_tests/opt_proposal_test.rs` | optimistic proposal 的发送、暂存和处理。 |
| `consensus/src/liveness/round_state_test.rs` | round state、timeout、certificate 推进。 |
| `consensus/src/pending_order_votes.rs` | order vote 聚合单元测试。 |
| `consensus/safety-rules/src/tests/suite.rs` | SafetyRules 签名规则和持久化状态。 |
| `consensus/src/block_storage/` | block store、block tree、QC/TC/root 行为。 |

## 外部研究背景

Aptos Labs research 页面收录了 BFT、DAG-BFT 与执行相关研究。对 AptosBFT 本实现而言，这些资料适合作为协议设计背景；具体签名规则、消息校验和提交路径仍以 `consensus/README.md` 与当前源码为准。更完整的横向分析见 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。

| 资料 | 与本文的关系 |
|---|---|
| [Aptos Labs Research](https://aptoslabs.com/research) | 研究入口，列出 Aptos Labs 相关共识与执行论文。 |
| [Prefix Consensus For Censorship Resistant BFT](https://www.datocms-assets.com/131589/1776259487-2602-02892v1.pdf) | BFT 抗审查和 leaderless/multi-proposer 方向的研究背景。 |
| [Narwhal and Tusk](https://www.datocms-assets.com/131589/1713985691-2105-11827.pdf) | 数据传播与排序解耦背景，有助于比较链式 BFT 与 DAG-BFT。 |
| [Bullshark: DAG BFT Protocols Made Practical](https://www.datocms-assets.com/131589/1713985880-2201-05677.pdf) | 用于理解 AptosBFT 与 DAG-BFT 在排序结构上的差异。 |
| [Block-STM](https://www.datocms-assets.com/131589/1713985660-2203-06871.pdf) | 对应 Aptos 排序后并行执行背景，和本文 pipeline 解耦相关。 |

## 结论

AptosBFT 的核心是“少数清晰证据驱动的链式状态机”：proposal 用 QC 或 TC 证明自己处在安全视图内，vote 聚合为 QC，order vote 聚合为 ordered certificate，timeout 聚合为 TC。RoundManager 负责把网络事件变成证书，SafetyRules 负责保证本地私钥不签出破坏安全性的消息，BlockStore 与 pipeline 负责把排序结果转化为执行和 ledger commit。修改 BFT 路径时，优先保护 `safe_to_vote`、`safe_to_timeout`、`safe_for_order_vote`、pending vote 聚合和 `SyncInfo` 校验这几条边界。
