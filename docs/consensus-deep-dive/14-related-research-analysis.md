# Aptos 共识相关文章深入分析

本文分析 [Aptos Labs Research](https://aptoslabs.com/research) 中和当前共识文档最相关的论文，并把论文概念映射到本仓库的 AptosBFT、DAG、Quorum Store 与 pipeline 实现。本文不是形式化证明，也不把论文伪代码等同为当前生产代码；协议实现细节仍以 `consensus/README.md` 和 `consensus/src/` 为准。

## 研究脉络总览

```mermaid
flowchart LR
    DagRider["All You Need is DAG<br/>DAG-Rider"] --> Narwhal["Narwhal and Tusk<br/>数据可用性 DAG"]
    Narwhal --> Bullshark["Bullshark<br/>DAG 本地排序"]
    Bullshark --> Shoal["Shoal<br/>reputation and pipeline"]
    Shoal --> AptosDag["Aptos DAG path<br/>dag_store order_rule pipeline"]
    HotStuff["HotStuff and Jolteon lineage"] --> AptosBft["AptosBFT<br/>2-chain order votes optimistic proposals"]
    Narwhal --> QS["Aptos Quorum Store<br/>batch dissemination"]
    QS --> AptosBft
    BlockSTM["Block-STM<br/>preset order parallel execution"] --> Pipeline["Aptos Pipeline"]
    AptosBft --> Pipeline
    AptosDag --> Pipeline
    Prefix["Prefix Consensus<br/>censorship-resistant BFT"] --> Future["多 proposer 抗审查研究方向"]
```

可以把这些论文按职责拆成四层：

| 层次 | 论文 | 核心问题 | 仓库中的对应位置 |
|---|---|---|---|
| DAG 抽象层 | All You Need is DAG | reliable broadcast 形成 DAG，本地观察 DAG 即可排序 | `consensus/src/dag/types.rs`、`consensus/src/dag/rb_handler.rs`、`consensus/src/dag/order_rule.rs` |
| 数据可用性层 | Narwhal and Tusk | 把大交易数据传播从共识排序中剥离，只排序小证书或元数据 | `consensus/src/quorum_store/`、`consensus/src/dag/dag_store.rs`、`consensus/src/dag/dag_fetcher.rs` |
| DAG 排序层 | Bullshark | 用 anchors 和 causal history 在 DAG 上零额外通信排序 | `consensus/src/dag/order_rule.rs`、`consensus/src/dag/anchor_election/` |
| 延迟工程层 | Shoal | leader reputation、pipeline、少依赖 timeout 的 DAG-BFT 延迟优化 | `consensus/src/dag/anchor_election/leader_reputation_adapter.rs`、`consensus/src/dag/round_state.rs`、`consensus/src/dag/adapter.rs` |
| 链式 BFT 层 | Jolteon/HotStuff lineage、AptosBFT README | 2-chain commit、order votes、optimistic proposals、TC | `consensus/src/round_manager.rs`、`consensus/safety-rules/src/safety_rules_2chain.rs` |
| 执行层 | Block-STM | 已排序交易按预设顺序并行执行且结果确定 | `consensus/src/pipeline/`、execution crates |
| 抗审查研究层 | Prefix Consensus | leaderless/multi-proposer BFT 的包含性与排序问题 | 当前仓库没有等价实现，可作为 DAG 与多 proposer 设计背景 |

## 统一符号与公式

为了把论文抽象和源码阈值统一起来，本文使用以下符号：

| 符号 | 含义 |
|---|---|
| \(V\) | 当前 epoch validator 集合。 |
| \(w_i\) | validator \(i\) 的 voting power。 |
| \(W=\sum_{i\in V}w_i\) | 总 voting power。 |
| \(Q\) | quorum voting power，等权 \(n=3f+1\) 时为 \(2f+1\)。 |
| \(B=W-Q+1\) | blocking voting power，等权 \(n=3f+1\) 时为 \(f+1\)。 |
| \(N_{a,r}\) | author \(a\) 在 DAG round \(r\) 的 node。 |
| \(QC(B_r)\) | block \(B_r\) 的 quorum certificate。 |
| \(TC(r)\) | round \(r\) 的 timeout certificate。 |
| \(Reach(A)\) | 从 anchor \(A\) 沿 DAG parent edges 可达的 causal history。 |

核心交集公式：

$$
\text{weight}(S_1 \cap S_2) \ge \text{weight}(S_1)+\text{weight}(S_2)-W
$$

当 \(\text{weight}(S_1),\text{weight}(S_2)\ge Q\) 时：

$$
\text{weight}(S_1 \cap S_2) \ge 2Q-W
$$

这条公式同时解释 AptosBFT 的 QC/order vote 安全性，以及 DAG 中 `NodeCertificate`、strong links、anchor votes 的安全基础。

```mermaid
flowchart TD
    Formula["quorum intersection formula"] --> BFT["AptosBFT<br/>QC TC OrderCert"]
    Formula --> DAG["DAG<br/>NodeCertificate strong links"]
    Formula --> QS["Quorum Store<br/>Proof of Store"]
    BFT --> SafetyRules["SafetyRules prevents honest double signing"]
    DAG --> Determinism["deterministic anchor ordering"]
    QS --> Availability["certified data availability"]
```

## 论文抽象的公式化对照

### DAG-Rider 抽象

DAG-Rider 把原子广播拆成 reliable broadcast 和本地 ordering。可以抽象为：

$$
RBC(a,r,value) \Rightarrow Vertex_{a,r}
$$

$$
Order_i = DeterministicOrder(DAG_i)
$$

只要 reliable broadcast 保证同一 \((a,r)\) 不会在诚实节点视图中对应两个不同 vertex，且所有诚实 proposal 最终进入 DAG，本地确定性排序就能把偏序转为一致全序。Aptos DAG 的 `NodeCertificate` 和 round-author 去重就是这个抽象的工程化落点。

### Narwhal 可用性抽象

Narwhal 的 availability certificate 可以写成：

$$
AvailCert(d) \Longleftrightarrow
\text{weight}(\{i \mid \sigma_i(d)\}) \ge Q
$$

其中 \(d=H(block)\)。一旦 \(AvailCert(d)\) 成立，后续共识只需要排序 \(d\) 或包含 \(d\) 的证书，完整 block 通过存储层读取：

$$
read(d) \rightarrow block
$$

因果历史可以写成：

$$
read\_causal(d) = \{b' \mid b' \leadsto block(d)\}
$$

对应到 Aptos：

- Quorum Store 的 Proof of Store 证明 batch 可用。
- DAG 的 `NodeCertificate` 证明 node metadata 可用且被 quorum 见证。
- `DagFetcher` 和 `BatchRequester` 是 availability 证明之后的数据补齐路径。

### Bullshark anchor 抽象

Bullshark 把排序拆成“选择 anchors”和“输出 causal history”：

$$
CommittedAnchors = \{A_r \mid Votes(A_r) \ge Threshold\}
$$

$$
Output(A_r)=Reach(A_r)\setminus OrderedPrefix
$$

当新 anchor \(A_j\) 可达旧 anchor \(A_i\) 时，旧 anchor 先于新 anchor 输出：

$$
A_j \leadsto A_i \Rightarrow A_i \prec A_j
$$

当未来 anchor 对旧 anchor 不存在可达路径，并且协议规则证明旧 anchor 未被提交时，该旧 anchor 可跳过。Aptos `find_first_anchor_to_order` 和 `finalize_order` 就是在源码层执行这个回溯。

### Prefix Consensus 抽象

Prefix Consensus 不要求所有 honest parties 一开始输出同一个值，而要求输出前缀彼此可安全扩展。用 \(\preceq\) 表示“是前缀”：

$$
\forall i,j \in Honest:\ low_i \preceq high_j
$$

Strong Prefix Consensus 再要求 high output 一致：

$$
\forall i,j \in Honest:\ high_i = high_j
$$

这个抽象服务于 multi-proposer inclusion：每个 slot 的输入是 proposer vector，而不是单 leader block。当前 AptosBFT 没有实现这个协议，但它解释了为什么多 proposer、公平 ranking、failed author 和 demotion 类机制是抗审查设计的核心。

### Block-STM 执行等价式

Block-STM 的正确性目标可以写成：

$$
Execute_{parallel}(tx_1,\ldots,tx_n, order)
=
Execute_{serial}(tx_1,\ldots,tx_n, order)
$$

共识层负责确定 \(order\)，执行层负责在不改变该顺序语义的前提下并行运行。AptosBFT 和 DAG 路径都必须先产出 ordered blocks，Block-STM 才能安全发挥并行度。

## All You Need is DAG：两层结构的理论起点

论文提出 DAG-Rider。它的关键拆分是：

1. 通信层：各参与方可靠广播 proposal，形成 round-based DAG。
2. 排序层：各参与方只观察本地 DAG，不再发送额外共识消息，就能给 proposals 生成全序。

这个思想在 Aptos DAG 路径里的直接映射是：

| 论文概念 | Aptos 源码对应 |
|---|---|
| reliable broadcast proposal | `NodeBroadcastHandler` 接收 `Node` 并回签 `Vote`，`DagDriver::broadcast_node` 聚合 `NodeCertificate`。 |
| structured DAG | `DagStore` 以 round 和 author 槽位保存 `CertifiedNode`。 |
| one message per process per round | `DagStore::validate_new_node` 拒绝同一 author 同一 round 的重复节点。 |
| references to previous rounds | `Node::verify` 与 `DagStore::validate_new_node` 检查 parents round 和父节点存在性。 |
| local ordering with no extra communication | `OrderRule::process_new_node`、`check_ordering_between`、`finalize_order` 只读取本地 DAG 状态。 |

需要注意的差异：

- DAG-Rider 是异步 Byzantine Atomic Broadcast 论文，Aptos DAG 代码是工程化的部分同步/生产系统组件，使用 BLS 聚合签名、窗口裁剪、fetch、state sync 和 pipeline。
- DAG-Rider 讨论的随机化 ordering 与 Aptos 当前 `OrderRule` 的 anchor election 并非同一份伪代码。
- 本仓库里 DAG ordered output 仍要进入 Aptos pipeline，最终 ledger commit 依赖执行结果和 commit vote。

## Narwhal and Tusk：数据传播与排序解耦

Narwhal 的核心结论是：高吞吐链上系统的瓶颈往往不是投票元数据，而是大块交易数据传播。论文把 mempool 重新定义为可靠、持久、具备因果历史的 DAG storage，让共识层只排序小证书或摘要。

```mermaid
flowchart TD
    Txn["用户交易"] --> Batch["mempool or batch layer"]
    Batch --> Cert["可用性证书"]
    Cert --> Consensus["共识只排序证书或元数据"]
    Consensus --> Causal["按 causal history 展开完整数据"]
    Causal --> Execute["执行已排序交易"]
```

论文中的几个性质可以映射为工程检查点：

| Narwhal 性质 | 工程含义 | Aptos 对应 |
|---|---|---|
| Integrity | 同一 digest 不能读出不同内容 | `Node` digest 绑定完整内容；Quorum Store batch digest 绑定 batch。 |
| Block Availability | 已认证 digest 后续可拉到内容 | `NodeCertificate`、Quorum Store Proof of Store、`batch_requester`、`dag_fetcher`。 |
| Causality | 一个证书引用它的因果历史 | DAG parents、reachable traversal、Quorum Store proof queue。 |
| Containment | causal read 不会产生互相矛盾的历史 | `DagStore::reachable` 和 deterministic ordering。 |
| Chain Quality | 新 round 需要上一轮 quorum certificates，限制少数节点刷屏和审查 | DAG strong links、Quorum Store fairness/queue 策略。 |

Aptos 有两条相关实现：

- AptosBFT 路径里，Quorum Store 负责 batch dissemination 和 Proof of Store，leader proposal 可以引用已传播数据，避免 leader 在 proposal 关键路径上传播大块交易。
- DAG 路径里，每个 `Node` 自身带 payload 与 parent certificates，`DagStore` 和 `DagFetcher` 保证 certified DAG 的父历史在窗口内可用。

## Bullshark：从 DAG 到确定性全序

Bullshark 的核心贡献是解释如何在 round-based DAG 上用 anchor 和 causal history 排序，且排序逻辑本身不产生额外网络通信。论文把 DAG 需要满足的性质拆成：

| 性质 | 含义 | Aptos 实现边界 |
|---|---|---|
| Validity | 本地看到一个 vertex 时，也能看到它的 causal history | `DagStore` 插入前要求父节点存在；缺父时走 `DagFetcher`。 |
| Reliability | 一个 honest party 看到某 vertex 后，其他 honest parties 也会学习它 | certified node 广播、fetch、state sync。 |
| Non-equivocation | 同一 round 同一 source 的 vertex 在诚实视图中唯一 | `NodeCertificate` 和 round-author 去重。 |
| Completeness | 相同 vertex 的 causal history 在诚实视图中一致 | digest、parents certificates、reachable traversal。 |

Bullshark anchor ordering 的思想可概括为：

```mermaid
flowchart TD
    Anchor["当前 anchor"] --> Votes{"后续 round 对 anchor 有足够 votes"}
    Votes -->|否| Wait["等待更多 DAG 节点"]
    Votes -->|是| Backtrack["向前回溯未排序 anchors"]
    Backtrack --> Path{"当前 anchor 能到达旧 anchor"}
    Path -->|是| OrderOld["旧 anchor 先排序"]
    Path -->|否| SkipOld["旧 anchor 可跳过"]
    OrderOld --> History["按确定性规则输出 causal history"]
    SkipOld --> History
    History --> Mark["标记 reachable unordered nodes 为 Ordered"]
```

Aptos 的 `OrderRule` 与这个模型的对应关系：

| Bullshark 概念 | Aptos 函数 |
|---|---|
| anchor election | `AnchorElection::get_anchor`、`RoundRobinAnchorElection::get_anchor`、`LeaderReputationAdapter::get_anchor` |
| enough votes for anchor | `find_first_anchor_with_enough_votes` 调用 `DagStore::check_votes_for_node` |
| backtrack earlier anchors | `find_first_anchor_to_order` |
| causal history ordering | `finalize_order` 中的 `reachable_mut`、mark ordered、reverse |
| skipped anchors | `failed_authors_and_rounds`、`CommitEvent` |
| reputation update | `anchor_election.update_reputation(commit_event)` |

## Bullshark Practical 与 Shoal：生产延迟优化

Bullshark Practical 强调同步期 fast path：DAG 建好之后，边解释逻辑足以让 validator 本地排序，不需要传统 view-change 和 view-synchronization 机制。Shoal 则进一步指出 DAG-BFT 的生产延迟主要受两个因素影响：

- bad leaders 或 missing anchors 会让未排序节点等待未来 anchor。
- sparse anchors 会让远离 anchor 的节点多等若干 round。

Shoal 给出的方向是 leader reputation 和 pipelining。当前仓库可以看到对应工程痕迹：

| Shoal 方向 | 仓库对应 |
|---|---|
| leader reputation | `leader_reputation_adapter.rs` 把 `CommitEvent` 转换成 `NewBlockEvent`，复用现有 `LeaderReputation`。 |
| committed history | `CommitHistory`、`MetadataBackendAdapter` 的滑动窗口。 |
| pipelining | `OrderedNotifierAdapter` 把 ordered nodes 合成 `PipelinedBlock`，发送到 execution pipeline。 |
| less timeout dependence | `RoundState::AdaptiveResponsive` 用健康状态和等待策略推进 DAG round，而不是每个缺口都靠超时。 |
| latency observability | `pipeline_pending_latency`、DAG observability counters。 |

这解释了为什么 Aptos DAG 文档不能只看 `order_rule.rs`。生产路径中的性能和恢复还依赖 `bootstrap.rs`、`round_state.rs`、`adapter.rs`、`dag_fetcher.rs` 和 health/backoff 模块。

## Prefix Consensus：抗审查 BFT 的研究背景

Prefix Consensus 关注的是 BFT 中“包含性”而不只是“所有人同意一个值”。论文提出 parties 输入向量，输出互相一致并可安全扩展的 prefix；Strong Prefix Consensus 再要求 high output 一致，用于构建 leaderless、multi-proposer、censorship-resistant SMR。

它对当前文档的价值是提供对比框架：

| 问题 | AptosBFT 当前路径 | DAG 路径 | Prefix Consensus 研究方向 |
|---|---|---|---|
| 谁能提出数据 | 每 round 单 proposer | 每 validator 每 round 一个 node | 每 slot 多 proposer vector |
| 包含性来源 | proposer、公平队列、Quorum Store、链上配置 | 多 author DAG、strong links、anchor history | prefix/ranking/demotion 机制 |
| leader 依赖 | proposer 对延迟影响大 | anchor 影响排序等待，不独占数据传播 | leaderless 终止目标 |
| 当前实现状态 | 仓库已有实现 | 仓库已有 DAG 路径 | 研究背景，不是当前实现 |

不要把 Prefix Consensus 直接解读成当前 AptosBFT 的机制。它更适合用来理解为什么 multi-proposer、ranking、failed author、leader reputation 和 DAG inclusion 是共识研究的重要方向。

## Block-STM：排序后执行为什么能并行

Block-STM 的核心前提是：共识已经给出预设交易顺序，执行引擎可以在不改变最终串行语义的前提下做乐观并行执行。论文强调所有节点必须得到等价于按预设顺序串行执行的确定结果。

这和共识文档的连接点是：

- AptosBFT 的 order votes 或 2-chain commit 负责给出 block 顺序。
- DAG 的 `OrderRule` 负责把 certified DAG 节点线性化成 ordered nodes，并由 `OrderedNotifierAdapter` 合成 `Block::new_for_dag`。
- pipeline 在 ordered 后执行，不能反向改变共识顺序。
- Block-STM 提升的是执行吞吐，不替代 QC、TC、NodeCertificate 或 order vote。

```mermaid
flowchart LR
    BftOrder["AptosBFT ordered block"] --> Ordered["预设顺序"]
    DagOrder["DAG ordered nodes"] --> Ordered
    Ordered --> BlockSTM["Block-STM parallel execution"]
    BlockSTM --> Deterministic["确定性 state compute result"]
    Deterministic --> CommitVote["commit vote"]
    CommitVote --> Ledger["ledger commit"]
```

## 论文到源码的阅读顺序

| 目标 | 阅读顺序 |
|---|---|
| 理解 DAG 为什么可本地排序 | All You Need is DAG -> Bullshark partially synchronous -> `consensus/src/dag/order_rule.rs` |
| 理解数据传播解耦 | Narwhal and Tusk -> `docs/consensus-deep-dive/07-pipeline-quorum-store.md` -> `consensus/src/quorum_store/` |
| 理解 Aptos DAG 生产路径 | Bullshark Practical -> Shoal -> `consensus/src/dag/bootstrap.rs` -> `dag_driver.rs` -> `adapter.rs` |
| 理解 AptosBFT 低延迟路径 | `consensus/README.md` -> `round_manager.rs` -> `safety_rules_2chain.rs` -> `pending_order_votes.rs` |
| 理解排序后执行 | Block-STM -> `docs/consensus-deep-dive/07-pipeline-quorum-store.md` -> `consensus/src/pipeline/` |
| 理解抗审查研究背景 | Prefix Consensus -> Narwhal chain quality -> DAG strong links / leader reputation |

## 不应混淆的边界

| 边界 | 说明 |
|---|---|
| Narwhal 与 Aptos Quorum Store | Quorum Store 借鉴 Narwhal 风格的数据可用性分层，但源码类型、队列、公平策略和 Proof of Store 是 Aptos 自己的工程实现。 |
| Bullshark 论文与 `OrderRule` | `OrderRule` 是 Bullshark 风格 anchor 排序，但当前代码有窗口、failed authors、reputation、pipeline 适配等生产逻辑。 |
| DAG-BFT 与 AptosBFT | DAG 路径是 multi-proposer DAG ordering；AptosBFT 是单 proposer chain-based round protocol。两者共享 pipeline、validator set、网络和存储基础设施。 |
| Prefix Consensus 与当前协议 | Prefix Consensus 是研究方向，不是当前 `RoundManager` 的 proposal/vote/QC/TC 状态机。 |
| Block-STM 与共识安全 | Block-STM 依赖共识给定顺序；它提升执行并行度，不负责决定区块顺序。 |

## 对文档集的影响

- [DAG 共识技术原理深入分析](12-dag-consensus-principles.md) 应重点引用 DAG-Rider、Narwhal、Bullshark、Shoal，并把论文概念映射到 `dag_store`、`order_rule`、`round_state`、`leader_reputation_adapter`。
- [AptosBFT 共识技术原理深入分析](13-bft-consensus-principles.md) 应重点引用 Narwhal/Quorum Store、Shoal 对 Jolteon/leader reputation 的生产背景、Block-STM 对 pipeline 的执行背景、Prefix Consensus 对抗审查设计的对比价值。
- [Pipeline 与 Quorum Store](07-pipeline-quorum-store.md) 是 Narwhal 和 Block-STM 两条论文线在代码中的交汇点。
