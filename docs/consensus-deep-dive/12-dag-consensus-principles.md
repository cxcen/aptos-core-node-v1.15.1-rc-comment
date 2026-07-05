# DAG 共识技术原理深入分析

本文面向已经读过 [DAG 共识](08-dag.md) 的读者，进一步解释 Aptos DAG 共识路径的协议原理、源码边界和安全/活性约束。这里的重点不是枚举模块，而是回答三个问题：

- DAG 为什么能把“数据传播”和“排序决策”拆开。
- 每个 validator 如何从同一批 certified nodes 中得到相同顺序。
- 缺父节点、重启、裁剪和 pipeline 交互如何不破坏协议不变量。

相关论文背景的完整对照见 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。本文只抽取和当前 DAG 实现直接相关的结论。

## 源码坐标

| 源码 | 关注点 |
|---|---|
| `consensus/src/dag/types.rs` | `Node`、`NodeMetadata`、`Vote`、`NodeCertificate`、`CertifiedNode` 的验签与哈希绑定。 |
| `consensus/src/dag/dag_driver.rs` | 本地创建 DAG node、收集父节点、拉 payload、可靠广播 certified node、接收远端节点。 |
| `consensus/src/dag/rb_handler.rs` | 处理远端 `Node` 广播，验证 payload 与父证书，持久化本地 vote。 |
| `consensus/src/dag/dag_store.rs` | 内存 DAG、去重、父节点存在性、投票权累加、可达性遍历、窗口裁剪。 |
| `consensus/src/dag/order_rule.rs` | Bullshark 风格 anchor 排序，产生 ordered nodes 和 failed authors。 |
| `consensus/src/dag/round_state.rs` | DAG round 推进策略，支持 optimistic responsive 与 adaptive responsive。 |
| `consensus/src/dag/dag_fetcher.rs` | 缺失父节点的远端拉取、bitmask 去重、响应校验。 |
| `consensus/src/dag/storage.rs` | pending node、certified node、vote、commit event 的持久化接口。 |
| `consensus/src/dag/bootstrap.rs` | epoch 启动时组装 DAG driver、fetcher、order rule、pipeline。 |
| `consensus/src/dag/anchor_election/mod.rs` | anchor election 抽象和 commit history。 |
| `consensus/src/dag/anchor_election/round_robin.rs` | round-robin anchor 选择。 |
| `consensus/src/dag/anchor_election/leader_reputation_adapter.rs` | 基于提交历史的 anchor 选择适配。 |
| `consensus/src/dag/dag_state_sync.rs` | DAG 路径下的状态同步与恢复入口。 |
| `consensus/src/dag/commit_signer.rs` | DAG ordered output 进入 pipeline 后的 commit vote 签名适配器。 |

## 一句话模型

DAG 共识把每一轮的单 leader 链式提案，改成“每个 validator 都能发布一个带父链接的 certified node”。节点先通过可靠广播获得 2f+1 投票形成 `NodeCertificate`，随后所有 validator 在本地 DAG 上用相同 anchor rule 做确定性排序。共识安全性来自证书化节点、父链接投票权、确定性可达集排序和 pipeline 提交证明，而不是来自单条 block chain 上连续 leader 的 QC 链。

```mermaid
flowchart TD
    Build["每个 validator 构造本轮 Node"] --> Broadcast["ReliableBroadcast 广播 Node"]
    Broadcast --> Vote["其他 validators 验证并签 Vote"]
    Vote --> Cert["聚合 2f+1 Vote 得到 NodeCertificate"]
    Cert --> Certified["广播 CertifiedNodeMessage"]
    Certified --> Store["DagStore 插入 certified node"]
    Store --> Anchor["OrderRule 检查 anchor"]
    Anchor --> Ordered["输出确定性 ordered nodes"]
    Ordered --> Pipeline["进入 execution pipeline"]
    Pipeline --> Commit["形成 ledger commit"]
```

## 论文概念到 Aptos DAG 的映射

DAG 路径主要继承了四条研究线：DAG-Rider 的两层结构、Narwhal 的数据可用性 DAG、Bullshark 的 anchor ordering、Shoal 的 leader reputation 与 pipeline 延迟优化。当前代码不是这些论文伪代码的逐字实现，而是把共同思想落到 Aptos 的 epoch、validator verifier、BLS aggregate signature、state sync 和 execution pipeline 中。

```mermaid
flowchart TD
    Rider["DAG-Rider<br/>可靠广播形成 DAG<br/>本地零额外通信排序"] --> AptosDag["Aptos DAG 共识"]
    Narwhal["Narwhal<br/>可用性证书和 causal history"] --> AptosDag
    Bullshark["Bullshark<br/>anchors and causal ordering"] --> AptosDag
    Shoal["Shoal<br/>leader reputation and pipelining"] --> AptosDag
    AptosDag --> Types["types.rs<br/>Node and certificate"]
    AptosDag --> Store["dag_store.rs<br/>round author slots"]
    AptosDag --> Order["order_rule.rs<br/>anchor ordering"]
    AptosDag --> Fetch["dag_fetcher.rs<br/>causal history repair"]
    AptosDag --> Adapter["adapter.rs<br/>ordered nodes to pipeline"]
```

| 论文概念 | 在当前代码中的落点 | 关键差异 |
|---|---|---|
| reliable broadcast proposal | `DagDriver::broadcast_node`、`NodeBroadcastHandler`、`ReliableBroadcast` | Aptos 用 `NodeCertificate` 聚合签名认证 metadata。 |
| 每个参与方每轮一个 vertex | `DagStore` 的 round-author 槽位和 duplicate 检查 | 生产代码还要处理窗口裁剪、storage replay、state sync。 |
| vertex 引用上一轮 quorum | `Node::parents`、`DagStore::get_strong_links_for_round` | voting power 由 Aptos `ValidatorVerifier` 计算，不假设等权节点。 |
| causal history 可恢复 | `DagFetcher`、`DagSnapshotBitmask`、`DagStateSynchronizer` | 缺父节点不会进入排序，先 fetch 或 sync。 |
| anchors 决定排序点 | `AnchorElection`、`find_first_anchor_with_enough_votes` | anchor 可以由 round-robin 或 leader reputation 选择。 |
| 排序 causal history | `finalize_order`、`reachable_mut`、reverse ordered nodes | 输出会合成 `PipelinedBlock` 进入 Aptos pipeline。 |
| reputation 降低坏 anchor 延迟 | `LeaderReputationAdapter`、`CommitHistory` | reputation 输入来自已提交 `CommitEvent`，不从未提交 DAG 猜测。 |

## 形式化模型与阈值公式

设当前 epoch 的 validator 集合为 `V`，validator `i` 的投票权为 `w_i`，总投票权为：

$$
W = \sum_{i \in V} w_i
$$

Aptos 使用 `ValidatorVerifier` 计算两个阈值：

$$
Q = \text{quorum\_voting\_power}
$$

$$
B = W - Q + 1
$$

其中 `Q` 是 super-majority quorum，等权 `n=3f+1` 时对应 `2f+1`；`B` 是能阻止另一个 super-majority 的最小投票权，等权时对应 `f+1`。任意两个 quorum `A`、`B_q` 都满足：

$$
\text{weight}(A \cap B_q) \ge \text{weight}(A) + \text{weight}(B_q) - W
$$

当 `A` 和 `B_q` 的权重都达到 `Q` 时：

$$
\text{weight}(A \cap B_q) \ge 2Q - W
$$

在满足下列阈值条件的模型下，两个 quorum 的交集包含诚实投票权。这是 `NodeCertificate`、strong links、anchor votes 可以支撑一致排序的根本原因。

$$
Q > \frac{2W}{3}
$$

$$
ByzantineWeight < \frac{W}{3}
$$

一个 DAG node 可以抽象为：

$$
N_{a,r} = (epoch,\ r,\ author=a,\ timestamp,\ validator\_txns,\ payload,\ parents,\ extensions)
$$

其 digest 是完整内容的哈希：

$$
digest(N_{a,r}) = H(N_{a,r})
$$

`NodeCertificate` 是对 `NodeMetadata` 的 quorum 签名：

$$
Cert(N_{a,r}) \Longleftrightarrow
\text{weight}(\{i \mid \sigma_i(NodeMetadata(N_{a,r}))\}) \ge Q
$$

父链接有效性可以写成：

$$
\forall P \in parents(N_{a,r}),\ round(P)=r-1
$$

$$
\text{weight}(\{author(P) \mid P \in parents(N_{a,r})\}) \ge Q
$$

这组公式对应 `Node::verify`、`NodeCertificate::verify`、`CertifiedNode::verify` 和 `DagStore::validate_new_node` 的联合效果。

```mermaid
flowchart TD
    Content["Node full content"] --> Digest["digest = H(content)"]
    Digest --> Metadata["NodeMetadata"]
    Metadata --> Signatures["validator signatures"]
    Signatures --> Quorum{"weight >= Q"}
    Quorum -->|是| Cert["NodeCertificate"]
    Quorum -->|否| Reject["cannot enter certified DAG"]
    Cert --> Certified["CertifiedNode"]
    Certified --> ParentCheck{"parents exist and valid"}
    ParentCheck -->|是| Dag["DagStore"]
    ParentCheck -->|否| Fetch["fetch missing parents"]
```

### 从 Narwhal 到 Aptos DAG 的数据可用性理解

Narwhal 的核心是把“数据可用性证明”和“排序”分开：一旦共识层同意一个小证书，就能按 causal history 拉出完整数据。Aptos DAG 路径也使用这个分离思路，但粒度是 `CertifiedNode`：

- `Node` 的 digest 绑定 payload 和 parents。
- `NodeCertificate` 证明 quorum validators 见证了 metadata。
- `CertifiedNode` 插入前要求 parents 已存在；缺父时用 `DagFetcher` 补齐。
- `OrderRule` 排序时只处理 certified DAG，不处理裸 node。

因此，DAG 排序看到的是“已认证且父历史已补齐的图”，而不是临时网络消息集合。

### 从 Bullshark 到 Aptos OrderRule 的排序理解

Bullshark 的关键不是“选择一个 leader 提案”，而是“选择一个 anchor 作为全序检查点”。Aptos 的 `OrderRule` 保留了这个结构：

1. 找到当前 round 区间里有足够 votes 的 anchor。
2. 从该 anchor 回溯同 parity 的旧 anchors。
3. 如果当前 anchor 可达旧 anchor，就把旧 anchor 排在当前 anchor 前。
4. 如果不可达，则该旧 anchor 可跳过，并记录 failed author/round。
5. 对最终 anchor 的 reachable unordered nodes 做确定性输出。

这解释了为什么 `finalize_order` 输出的是一组 nodes，而不是单个 anchor block。anchor 是排序证据，真正进入 pipeline 的是 anchor causal history 中尚未 ordered 的所有节点。

可以把 anchor 投票写成下列加权公式。对 anchor `A_r`，令 strong/weak 后继集合为：

$$
Voters(A_r) = \{author(X) \mid X \text{ contributes a strong or weak vote to } A_r\}
$$

源码中 weak vote 使用 quorum 阈值，strong vote 使用 blocking 阈值。这一点直接对应 `DagStore::check_votes_for_node`：`aggregated_weak_voting_power` 调用 quorum 检查，`aggregated_strong_voting_power` 调用 blocking 检查。

$$
WeakVote(A_r) \Longleftrightarrow \text{weight}(Voters_{weak}(A_r)) \ge Q
$$

$$
StrongVote(A_r) \Longleftrightarrow \text{weight}(Voters_{strong}(A_r)) \ge B
$$

`DagStore::check_votes_for_node` 对应的判定是：

$$
CanOrderAnchor(A_r) \Longleftrightarrow StrongVote(A_r) \lor WeakVote(A_r)
$$

其中 `B = W - Q + 1` 的作用是：如果一个 anchor 已经被 blocking 权重的 strong 后继引用，它就和其他 quorum 决策存在不可忽略的交集，排序规则需要把它纳入回溯判断，而不是简单丢弃。

```mermaid
flowchart LR
    Anchor["Anchor A at round r"] --> S1["Strong successors"]
    Anchor --> W1["Weak successors"]
    S1 --> SQ{"weight >= B"}
    W1 --> WQ{"weight >= Q"}
    SQ -->|是| Orderable["anchor enters ordering check"]
    WQ -->|是| Orderable
    SQ -->|否| Wait["wait or skip by future anchor"]
    WQ -->|否| Wait
```

### 可达性与全序输出公式

令 `Reach(A)` 表示从 anchor `A` 沿 parents 反向可达的 certified nodes 集合：

$$
Reach(A) = \{X \mid A \leadsto X \text{ through parent edges}\}
$$

令 `OrderedPrefix` 是已经输出过的节点集合，则一次 finalize 的候选输出为：

$$
Output(A) = Reach(A) \setminus OrderedPrefix
$$

`finalize_order` 先按 round 从高到低遍历 reachable nodes，再 reverse 输出，因此最终顺序满足父节点先于子节点：

$$
X \in parents(Y) \land X,Y \in Output(A) \Rightarrow X \prec Y
$$

这个性质是 DAG ordered nodes 能被合成单个 `PipelinedBlock` 的前提：pipeline 看到的是已经拓扑线性化的 payload、validator transactions 和 node digests。

```mermaid
flowchart TD
    A["Committed anchor"] --> R1["Reachable node high round"]
    R1 --> R2["Reachable parent"]
    R2 --> R3["Reachable grandparent"]
    R3 --> Filter["remove already ordered nodes"]
    Filter --> Reverse["reverse traversal order"]
    Reverse --> Output["topological ordered output"]
    Output --> Block["Block::new_for_dag"]
```

### 从 Shoal 到当前 leader reputation 和 pipeline

Shoal 指出 DAG-BFT 延迟会受 bad leaders、sparse anchors 和缺乏 pipeline 影响。当前代码中可以看到三个工程化回应：

| 延迟问题 | Aptos DAG 机制 |
|---|---|
| anchor author 长期慢或缺席 | `LeaderReputationAdapter` 通过 commit history 调整 anchor 选择。 |
| DAG round 推进太激进导致无效等待或过载 | `AdaptiveResponsive` 结合 chain health 和 backoff 决定何时进入新 round。 |
| ordered 后执行成为串行瓶颈 | `OrderedNotifierAdapter` 直接把 ordered nodes 合成 `PipelinedBlock`，交给 pipeline 重叠执行。 |

这也是调试 DAG 延迟时要同时看 `order_rule.rs`、`round_state.rs`、`leader_reputation_adapter.rs` 和 `adapter.rs` 的原因。

## 数据层：Node 是 DAG 的原子事实

`Node` 由以下内容共同决定 digest：

- epoch、round、author、timestamp。
- validator transactions。
- payload。
- parents，也就是上一轮或特定边界下的 `NodeCertificate` 集合。
- extensions。

`NodeMetadata` 保存 node id、timestamp 和 digest。`NodeCertificate` 聚合 validators 对 `NodeMetadata` 的签名，因此证书签的是“该 digest、该 author、该 round 的节点事实”。一旦 digest 绑定了 payload 和 parents，任何节点内容被替换都会导致 `CertifiedNode::verify` 失败。

关键不变量：

| 不变量 | 作用 |
|---|---|
| sender 必须等于 node author | 防止节点由非 author 代发后诱导签名。 |
| digest 必须重新计算一致 | 绑定 payload、父链接和扩展字段。 |
| round 必须大于 0 | genesis 边界由 DAG 启动逻辑处理，不进入普通节点路径。 |
| round 1 无 parents | 第一轮没有上一轮 DAG 可引用。 |
| parents 来自前一轮 | 保证 DAG 按 round 分层，排序和 fetch 都能按窗口推导。 |
| parent authors 满足 voting power 检查 | 防止少数节点伪造一组父链接推进 round。 |
| 同一 author 同一 round 只接收一个节点 | `DagStore` 以 round 和 author 槽位去重。 |

## 广播层：先认证节点，再让所有人学习节点

DAG 使用两段传播：

1. 广播裸 `Node`：接收方验证作者、digest、payload 限制、validator transactions、父证书和本地父节点可得性，通过后返回签名 vote。
2. 广播 `CertifiedNodeMessage`：发起方聚合 2f+1 vote 后得到 `NodeCertificate`，再把 certified node 连同最新 ledger info 广播给全网。

这让 DAG 的数据传播具备两个性质：

- 未认证节点不会进入排序路径。
- certified node 可以由任意诚实节点转发学习，排序不依赖原始 author 继续在线。

```mermaid
sequenceDiagram
    participant A as Author
    participant R as ReliableBroadcast
    participant V as Validator
    participant S as DAGStorage
    participant D as DagStore
    participant O as OrderRule

    A->>R: 广播 Node
    R->>V: 发送 Node
    V->>V: 校验 author digest payload parents
    V->>S: 保存本地 Vote
    V-->>R: 返回 Vote
    R-->>A: 收集 2f+1 Vote
    A->>A: 生成 CertifiedNode
    A->>R: 广播 CertifiedNodeMessage
    R->>V: 发送 certified node
    V->>D: 插入 DagStore
    D->>O: 通知新节点
    O-->>V: 输出 ordered nodes
```

## Round 推进：strong links 是进入下一轮的门槛

`DagDriver::enter_new_round` 会读取上一轮 strong links，并以这些 certificates 作为新 node 的 parents。`DagStore::get_strong_links_for_round` 检查指定 round 内已存在的节点 author voting power 是否达到阈值，通过后返回该 round 的 certificates。

DAG round 推进不由单个 leader 决定，而由本地观察到的 strong links 驱动：

- `highest_strong_links_round` 表示本地已经看到足够上一轮节点，可以安全进入后一轮。
- `RoundState::check_for_new_round` 根据当前 round 与最高 strong-link round 的关系发出新 round 事件。
- `OptimisticResponsive` 看到条件满足就推进。
- `AdaptiveResponsive` 在健康状态欠佳时加入最小等待和 backoff，减少无效 payload 拉取和节点风暴。

```mermaid
flowchart TD
    Observe["DagStore 观察到新 certified node"] --> Strong["计算 highest strong links round"]
    Strong --> Compare{"本地 round 与 strong links 对齐"}
    Compare -->|落后| Jump["立即进入 highest+1"]
    Compare -->|相等| Responsive["执行 responsive 策略"]
    Compare -->|领先| Wait["等待更多节点"]
    Responsive --> Opt["OptimisticResponsive 立即推进"]
    Responsive --> Adaptive["AdaptiveResponsive 按健康状态等待"]
    Jump --> NewRound["enter_new_round"]
    Opt --> NewRound
    Adaptive --> NewRound
    NewRound --> Parents["读取上一轮 strong links"]
    Parents --> Payload["按 reachable set 构造 payload filters"]
    Payload --> Node["创建并持久化 pending node"]
    Node --> Broadcast["可靠广播本轮 node"]
```

## Payload 去重：DAG 不是盲目重复打包

进入新 round 时，`DagDriver` 会从 strong links 反向遍历窗口内可达节点，并构造 payload filters。这样本地拉取 payload 时能够过滤已进入 DAG 的用户交易和 validator transactions，减少不同 validators 重复携带同一数据。

这个设计把“高并发提案”带来的重复数据问题推到 payload manager 处理：

- 共识层只要求 node digest 绑定 payload。
- payload manager 负责按过滤器拉取新数据。
- health backoff 根据链路健康度限制本轮 payload 数量和大小。

## 存储层：DagStore 保证本地 DAG 可判定

`DagStore` 的核心索引是 `BTreeMap<Round, Vec<Option<NodeStatus>>>`，每个 round 内按 validator 顺序保存一个槽位。`NodeStatus` 有两种状态：

- `Unordered`：保存 certified node，并记录 weak 和 strong voting power。
- `Ordered`：该节点已经被某次 anchor finalize 纳入 ordered output。

`DagStore::validate_new_node` 在插入前检查：

- epoch 一致。
- author 属于当前 validator set。
- round 不低于窗口下界，不超过本地最高 round 加一。
- 非窗口下界的节点，其 parents 必须已经存在。
- 同一 author round 不重复。

插入后 `update_votes` 会把该节点 author 的 voting power 累加到其 parents 上。`OrderRule` 后续判断某个 anchor 是否有足够 votes，实际调用 `DagStore::check_votes_for_node`，该函数同时查看 weak voting power 与 strong voting power。

## 缺父节点：fetcher 把 DAG 修补成连续窗口

DAG 网络接收 certified node 时，经常先看到子节点，再看到父节点。Aptos 的处理方式是拒绝把缺父节点的 node 放入本地 DAG，同时触发 fetch：

```mermaid
flowchart TD
    Incoming["收到 Node 或 CertifiedNode"] --> Verify["基础验签和 payload 检查"]
    Verify --> Parents{"父节点都在本地 DAG"}
    Parents -->|是| Insert["插入 DagStore"]
    Parents -->|否| ParentCert["验证缺失父证书"]
    ParentCert --> Fetch["DagFetcher 生成 RemoteFetchRequest"]
    Fetch --> Bitmap["携带本地 DAG bitmask"]
    Bitmap --> Remote["远端返回缺失 certified nodes"]
    Remote --> Check["校验 FetchResponse"]
    Check --> InsertFetched["批量插入 fetched nodes"]
    InsertFetched --> Retry["重新处理原节点"]
```

`dag_fetcher.rs` 的去重 key 是目标 round 和本地 bitmask，因此同一缺口不会无限并发请求。`bitmask` 从窗口内最低不完整 round 开始表达本地已有节点，远端据此返回缺失 certified nodes。

## 排序层：anchor 是从 DAG 中抽取全序的标尺

DAG 中的节点天然是偏序：父链接表达因果关系，同一轮不同 author 的节点之间没有先后关系。`order_rule.rs` 使用 Bullshark 风格 anchor 规则把偏序转成确定性全序。

核心概念：

- anchor round 按奇偶间隔推进，源码中 anchor 每两轮选择一次。
- anchor author 由 `AnchorElection` 决定，round-robin 实现使用 validator 顺序和 round 计算。
- 当后续 round 对 anchor 的投票权足够，anchor 就能成为排序候选。
- finalize 时不是只提交 anchor，而是提交从 anchor 反向可达、尚未 ordered 的节点集合。
- 输出前会 reverse，使结果按因果依赖在前、后继节点在后。

```mermaid
flowchart LR
    subgraph R1["Round 1"]
        A1["A1"]
        B1["B1"]
        C1["C1"]
        D1["D1"]
    end
    subgraph R2["Round 2"]
        A2["A2"]
        B2["B2"]
        C2["C2"]
        D2["D2"]
    end
    subgraph R3["Round 3"]
        A3["A3 anchor"]
        B3["B3"]
        C3["C3"]
        D3["D3"]
    end
    subgraph R4["Round 4"]
        A4["A4"]
        B4["B4"]
        C4["C4"]
        D4["D4"]
    end
    A1 --> A2
    B1 --> A2
    C1 --> A2
    A2 --> A3
    B2 --> A3
    C2 --> A3
    A3 --> A4
    A3 --> B4
    A3 --> C4
    B3 --> A4
    C3 --> B4
```

上图表达的是原则，不是固定 validator 数量：当后续节点对 anchor 的父链接或可达投票权达到阈值时，所有诚实节点都会在同一个 anchor 上得到相同排序起点。

## OrderRule 的确定性排序步骤

`OrderRule::process_new_node` 只在“新节点 round 超过最低未排序 anchor round，且奇偶关系使排序检查有意义”时触发检查。主流程如下：

```mermaid
flowchart TD
    NewNode["process_new_node"] --> Gate{"round 与最低未排序 anchor 匹配"}
    Gate -->|否| Stop["返回"]
    Gate -->|是| Check["check_ordering_between"]
    Check --> FindVote["find_first_anchor_with_enough_votes"]
    FindVote --> HasVote{"anchor 有足够 votes"}
    HasVote -->|否| Stop
    HasVote -->|是| FindOrder["find_first_anchor_to_order"]
    FindOrder --> Reach["遍历 anchor 可达 unordered nodes"]
    Reach --> Pick["选择同 parity 的最早可排序 anchor"]
    Pick --> Finalize["finalize_order"]
    Finalize --> Mark["reachable_mut 标记 Ordered"]
    Mark --> Reverse["reverse 得到因果顺序"]
    Reverse --> Notify["notifier 发送 ordered nodes"]
    Notify --> Reputation["更新 commit history 和 anchor reputation"]
```

`finalize_order` 同时计算 skipped anchors 对应的 `failed_authors_and_rounds`。这让下游 pipeline 和提交事件能保留“哪些预期 anchor 没有成功产出”的信息，为 leader reputation 和故障分析提供输入。

## 安全性：DAG 路径依赖哪些条件

DAG 安全性不是单一函数给出的结论，而是由多层不变量叠加：

| 层 | 安全约束 |
|---|---|
| 加密层 | `NodeCertificate` 是 metadata 上的 quorum aggregate signature，metadata digest 绑定完整 node 内容。 |
| DAG 结构层 | parents 分 round，父节点必须存在，author round 去重，窗口裁剪不裁掉仍需排序的可达节点。 |
| 投票权层 | strong links 和 anchor votes 都通过 validator verifier 检查 voting power。 |
| 排序层 | 所有 validators 使用同一 `AnchorElection` 和同一 deterministic reachable traversal。 |
| 持久化层 | pending node、votes、certified nodes 和 commit events 可恢复，重启后不会凭空改变已排序前缀。 |
| 提交流水线 | ordered nodes 进入 pipeline 后，执行结果和 commit vote 再形成 ledger 层提交证明。 |

一个 Byzantine validator 可以制造无效 node、重复 node、缺父节点 node 或 payload 超限 node，但这些都会在 `Node::verify`、`NodeBroadcastHandler::validate`、`DagStore::validate_new_node` 或 fetch response 校验阶段被拒绝。即使 Byzantine validator 让自身节点缺席，也只会影响 anchor 是否被跳过，不会让诚实节点对同一个 certified DAG 前缀产生不同全序。

## 活性：DAG 需要持续补齐强链接

DAG 活性依赖以下事实：

- 足够诚实 validators 持续发布 certified nodes。
- 每个新 round 能引用上一轮 quorum certificates 作为 parents。
- 缺父节点 fetch 能在窗口内补齐。
- responsive 策略不会在健康链路上人为拖慢 round。
- anchor election 最终会选择到能够被后续 round 投票确认的 anchor。

当网络短暂不同步时，本地会出现 round 不齐和缺父节点。`DagFetcher`、`DagStateSync`、storage replay 和 `process_all` 共同恢复：

1. storage 先恢复本 epoch 已保存 certified nodes。
2. `DagStore` 按 round 重建连续窗口。
3. `OrderRule::new` 重放 commit events，恢复 ordered 边界和 reputation。
4. `process_all` 扫描当前 DAG，把重启前已具备条件但未输出的 anchor 补齐。
5. `DagDriver::new` 对 pending node 做恢复广播，或根据 highest strong links 进入新 round。

## 与 AptosBFT 的关键差异

| 维度 | DAG 共识 | AptosBFT 链式共识 |
|---|---|---|
| 数据生产者 | 每个 validator 每轮都能生产 node | 每轮由 leader 生产 block |
| 数据可用性瓶颈 | 通过多 author DAG 和 reliable broadcast 分摊 | leader proposal 是本轮数据入口 |
| 排序方式 | anchor rule 从 certified DAG 中确定性线性化 | QC、order vote、TC 推动单链 round |
| 投票对象 | node metadata | block vote data 或 ordered ledger info |
| 缺数据处理 | 缺父节点 fetch 和 DAG state sync | block retrieval、payload fetch、state sync |
| 提交入口 | ordered nodes 进入 pipeline | ordered block 或 2-chain commit 进入 pipeline |
| leader 概念 | anchor election 只影响排序标尺 | proposer election 决定每轮 block author |

## 常见误区

### 误区一：DAG 没有 leader，所以没有排序选择

DAG 没有每轮唯一 block leader，但仍有 anchor election。anchor 不是负责打包所有数据的 leader，而是排序规则中的确定性标尺。即使 anchor author 节点缺席，该 round 可以被标记为 failed anchor 并继续推进。

### 误区二：CertifiedNode 就等于最终提交

Certified node 只证明“该节点内容被 quorum 见证”。它还需要进入 DAG、满足 anchor votes、被 `OrderRule` 输出、通过 pipeline 执行和 commit vote，才会成为 ledger 层提交的一部分。

### 误区三：父链接越多越安全

协议关心父链接 author 的 voting power 是否满足阈值，以及这些父节点是否在正确 round。无限增加父链接不会提升超过 quorum 的安全阈值，反而增加验证、存储和网络成本。

### 误区四：fetch 到节点即可直接排序

fetch response 仍要验证 certified node、父关系和窗口约束。只有进入 `DagStore` 的 certified nodes 才能被 reachable traversal 和 order rule 使用。

## 调试阅读路线

| 现象 | 首查位置 |
|---|---|
| 本地不进入新 round | `DagStore::highest_strong_links_round`、`RoundState::check_for_new_round`、`DagDriver::check_new_round` |
| 收到节点但不投票 | `NodeBroadcastHandler::validate`、payload 限制、父证书验证、缺父 fetch |
| certified node 插入失败 | `DagStore::validate_new_node`、duplicate author round、父节点存在性、窗口下界 |
| anchor 不输出 | `OrderRule::find_first_anchor_with_enough_votes`、`DagStore::check_votes_for_node` |
| 重启后排序边界异常 | `OrderRule::new`、`DAGStorage::get_commit_events`、`DagStore::new` |
| 网络大量 fetch | `DagFetcher::fetch`、`DagSnapshotBitmask`、`lowest_incomplete_round` |
| ordered nodes 没有提交 | `adapter.rs`、`pipeline/`、`commit_signer.rs` |

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/dag/tests/types_test.rs` | node、vote、certificate 的结构和验签行为。 |
| `consensus/src/dag/tests/dag_test.rs` | DAG store 插入、可达性、投票权和裁剪。 |
| `consensus/src/dag/tests/order_rule_tests.rs` | anchor ordering、failed authors、reputation 更新。 |
| `consensus/src/dag/tests/fetcher_test.rs` | 缺父节点 fetch、bitmask 和响应处理。 |
| `consensus/src/dag/tests/rb_handler_tests.rs` | reliable broadcast 接收端验证与签名。 |
| `consensus/src/dag/tests/dag_driver_tests.rs` | round 推进、节点创建、pending node 恢复。 |
| `consensus/src/dag/tests/integration_tests.rs` | 多节点 DAG 路径的端到端行为。 |

## 外部研究背景

Aptos Labs research 页面收录了多篇 DAG-BFT 相关论文，可作为理解本实现设计谱系的背景材料。文档中的实现结论仍以本仓库源码为准，不把论文算法逐字等同为当前代码。更完整的横向分析见 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。

| 资料 | 与本文的关系 |
|---|---|
| [Aptos Labs Research](https://aptoslabs.com/research) | 研究入口，列出 Aptos Labs 相关共识、DAG、执行、密码学论文。 |
| [All You Need is DAG](https://www.datocms-assets.com/131589/1713985988-2102-08325.pdf) | 解释 DAG 作为 BFT 共识基础结构的理论动机。 |
| [Narwhal and Tusk](https://www.datocms-assets.com/131589/1713985691-2105-11827.pdf) | 解释 DAG-based mempool 与共识解耦的经典设计。 |
| [Bullshark: The Partially Synchronous Version](https://www.datocms-assets.com/131589/1713985926-2209-05633.pdf) | 对应本文 anchor ordering 与部分同步活性背景。 |
| [Bullshark: DAG BFT Protocols Made Practical](https://www.datocms-assets.com/131589/1713985880-2201-05677.pdf) | 对应 practical DAG-BFT、anchor、延迟与吞吐设计背景。 |
| [Shoal](https://www.datocms-assets.com/131589/1714138853-2306-03058v2.pdf) | 对应 DAG-BFT 延迟与鲁棒性优化背景。 |

## 结论

Aptos DAG 共识的核心是把“节点认证”和“最终排序”拆成两个阶段。前一阶段用 reliable broadcast 和 quorum signatures 把每个 validator 的本轮数据变成可验证事实；后一阶段用 anchor rule 在本地 certified DAG 上抽取相同全序。这个结构降低了单 leader 数据瓶颈，同时把复杂度转移到 DAG 补齐、窗口裁剪、anchor reputation 和 pipeline 对接上。阅读或修改 DAG 路径时，应优先保护 digest 绑定、父 round 约束、author round 去重、投票权检查和 ordered 前缀恢复这五个不变量。
