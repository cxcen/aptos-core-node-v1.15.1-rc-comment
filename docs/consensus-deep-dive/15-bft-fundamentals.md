# BFT 共识原理基础

本文独立讲解 BFT (Byzantine Fault Tolerant) 共识的理论原理，覆盖拜占庭将军问题、SMR 复制模型、Quorum 原理、PBFT、HotStuff 系列、视图切换、提交规则与安全性/活性证明。本文不绑定 AptosBFT 实现细节；AptosBFT 的源码级分析见 [AptosBFT 共识技术原理深入分析](13-bft-consensus-principles.md)，DAG 路径理论见 [DAG 共识技术原理深入分析](12-dag-consensus-principles.md)，论文横向对照见 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。

## 本文目标

- 建立从「拜占庭将军问题」到「现代链式 BFT」的完整理论脉络。
- 用统一符号和 quorum 公式解释 PBFT、HotStuff、AptosBFT 等协议的共同基础。
- 用 mermaid 图把协议动作、证书演化、视图切换、提交规则可视化。
- 给出安全性、活性证明的骨架，不复述具体协议的伪代码。
- 为 [AptosBFT 共识技术原理深入分析](13-bft-consensus-principles.md) 提供前置阅读。

## 符号约定

为避免把 quorum 集合和 quorum 阈值混在一起，本文统一使用以下符号：

| 符号 | 含义 |
|---|---|
| `V` | 当前 validator/replica 集合。 |
| `n` | validator 数量，也就是集合 `V` 的大小。 |
| `f` | Byzantine validator 数量上界。 |
| `w(i)` | validator `i` 的 voting power；等权模型中每个 validator 权重为 1。 |
| `W` | 总 voting power。 |
| `S` | 一个投票集合，且 `S` 是 `V` 的子集。 |
| `q` | quorum threshold，等权 `n=3f+1` 时为 `2f+1`。 |
| `b` | blocking threshold，等权 `n=3f+1` 时为 `f+1`。 |
| `GST` | Global Stabilization Time，部分同步模型中系统进入稳定同步期的未知时间点。 |
| `Delta` | GST 之后消息延迟上界；公式块中可写作 `\Delta`。 |

关键关系式：

$$
n = |V|
$$

$$
W = \sum_{i\in V} w(i)
$$

$$
b = W - q + 1
$$

## 阅读路径

```mermaid
flowchart LR
    BG["拜占庭将军问题"] --> SMR["状态机复制"]
    SMR --> Sync["同步模型"]
    Sync --> FLP["FLP 不可能"]
    FLP --> Partial["部分同步"]
    Partial --> Quorum["Quorum 原理"]
    Quorum --> PBFT["PBFT"]
    Quorum --> HotStuff["HotStuff"]
    PBFT --> ChainBFT["链式 BFT 通用框架"]
    HotStuff --> ChainBFT
    ChainBFT --> AptosBFT["AptosBFT 实现"]
    ChainBFT --> DAG["DAG-BFT"]
    DAG --> Prefix["Prefix Consensus"]
```

## 1. 拜占庭将军问题

### 1.1 问题定义

n 个将军围攻一座城市，需要所有忠诚将军采取一致行动。将军之间只能通过信使传递消息。部分将军可能是叛徒 (Byzantine)，他们可以：

- 不发送任何消息。
- 对不同接收者发送互相矛盾的命令。
- 选择性地把不同消息发给不同将军。
- 与其他叛徒合谋。

所有忠诚将军必须达成相同的进攻/撤退决策，并且当 commander 忠诚时，所有忠诚 lieutenant 必须服从 commander 的命令。这个问题抽象到区块链里，就是所有诚实 replicas 必须对同一交易序列达成相同提交前缀。

```mermaid
flowchart LR
    L1["Loyal 1"] --> L2["Loyal 2"]
    L1 --> L3["Loyal 3"]
    L2 --> L3
    L3 --> T["Traitor"]
    T -.伪造.-> L1
    T -.伪造.-> L2
    L1 -.-> D["决策"]
    L2 -.-> D
    L3 -.-> D
```

核心要求是「一致性」(consistency) 和「正确性」(correctness)：忠诚将军必须行动一致，且必须采取由忠诚将军初始意图可推导出的行动。

### 1.2 口头协议 OM(m)

口头消息 (oral message) 模型不是“网络任意篡改消息”的模型，而是“消息没有不可伪造签名”的模型。接收方知道消息来自谁，但无法把某个转述链路上的值绑定到最初发送者。Lamport 等人在 1982 年的原始论文中证明：

- 当节点数满足下式时，存在 OM(m) 类递归协议让忠诚将军达成一致：

$$
n > 3f
$$

- 当节点数满足下式时，仅靠口头消息无法保证一致性：

$$
n \leq 3f
$$

OM(m) 的递归结构：每个将军把收到的消息转发给其他将军，多轮之后形成一棵消息树，叶子节点是初始命令，内部节点是多数派决定。

### 1.3 签名协议 SM(m)

签名消息 (signed message) 模型中消息可以被验证且不可伪造：

- 每个将军用自己的私钥对消息签名。
- 接收方可以验证签名来源和完整性。
- 签名不能被第三方伪造。

签名的作用是让“谁在什么时候说过什么”成为可验证事实，叛徒不能把忠诚节点没说过的话伪造成忠诚节点签名。因此 SM(m) 能显著降低递归转述中的歧义。区块链 BFT 协议虽然大量使用签名和聚合签名，但通常仍采用 `n >= 3f+1` 的规模假设，因为提交证书、超时证书和活性推进都依赖 quorum 交集，而不是只解决一次性 commander-lieutenant 问题。

### 1.4 容错边界 n ≥ 3f+1

现代区块链 BFT 协议普遍使用加密签名，但安全提交仍依赖 quorum 交集。签名保证消息不可伪造，quorum 保证两个冲突提交证书不能完全由互不相交的诚实节点集合分别形成。

这里先讨论等权模型。设系统中有 `n` 个 validator，最多 `f` 个 Byzantine validator。一个证书需要 `q` 个签名才能成立。BFT 共识希望同时满足两个约束：

- 活性约束：即使 `f` 个 Byzantine validator 沉默或拒绝投票，诚实 validator 仍然能形成证书。
- 安全约束：任意两个可能冲突的证书必须在至少一个诚实 validator 上相交，因为诚实 validator 的 SafetyRules 不会给冲突对象双签。

因此，容错边界不是单纯从“多数派”得到的，而是由“活性能凑够票”和“安全性交集里必须有诚实节点”两个条件共同夹出来的。

```mermaid
flowchart TD
    Model["n validators<br/>at most f Byzantine"] --> Live["liveness need"]
    Model --> Safe["safety need"]
    Live --> L1["q <= n - f"]
    Safe --> S1["2q - n >= f + 1"]
    L1 --> Combine["constraints must be compatible"]
    S1 --> Combine
    Combine --> Result["n >= 3f + 1<br/>q = 2f + 1"]
```

#### 活性约束：quorum 不能太大

如果 Byzantine validator 全部不投票，系统里最多只有 `n-f` 个诚实 validator 可以响应。协议要在这种情况下继续推进，就必须允许这些诚实 validator 单独形成证书：

$$
q \leq n-f
$$

如果把 `q` 设得比 `n-f` 更大，那么只要 Byzantine validator 沉默，系统就永远收不到足够签名。这样的协议可能安全，但没有活性。

#### 安全约束：quorum 不能太小

假设两个冲突 block 分别拿到了证书，签名集合分别是 `S_1` 和 `S_2`，并且两个集合都达到 quorum：

$$
|S_1| \geq q
$$

$$
|S_2| \geq q
$$

两个集合的交集至少为：

$$
|S_1 \cap S_2|
\geq |S_1| + |S_2| - n
\geq 2q-n
$$

仅仅“有交集”还不够。Byzantine validator 可以对两个冲突 block 都签名，所以如果交集最多只有 `f` 个 validator，那么最坏情况下交集可以全部是 Byzantine validator。安全性真正需要的是：交集大小至少为 `f+1`，这样无论 Byzantine validator 怎么分布，交集中都必然有至少一个诚实 validator。

$$
|S_1 \cap S_2| \geq f+1
$$

结合交集下界，得到安全约束：

$$
2q-n \geq f+1
$$

也就是：

$$
q \geq \frac{n+f+1}{2}
$$

#### 两个约束合并推出边界

活性要求：

$$
q \leq n-f
$$

安全要求：

$$
q \geq \frac{n+f+1}{2}
$$

要让这样的 `q` 存在，必须满足：

$$
\frac{n+f+1}{2} \leq n-f
$$

两边同乘 2：

$$
n+f+1 \leq 2n-2f
$$

移项：

$$
3f+1 \leq n
$$

所以得到部分同步、quorum-based BFT 的标准规模边界：

$$
n \geq 3f+1
$$

在最小规模 `n=3f+1` 时，活性上界和安全下界正好相等：

$$
n-f = 2f+1
$$

$$
\frac{n+f+1}{2}
= \frac{(3f+1)+f+1}{2}
= 2f+1
$$

因此最小可用 quorum 只能取：

$$
q = 2f+1
$$

两个 `2f+1` quorum 在 `3f+1` 个节点中至少相交：

$$
2(2f+1)-(3f+1)=f+1
$$

由于 Byzantine validator 最多只有 `f` 个，这 `f+1` 个交集节点中至少有 1 个诚实 validator。该诚实 validator 的本地签名规则阻止两个冲突证书同时成立。

```mermaid
flowchart TD
    Q1["Quorum S1<br/>2f + 1 votes"] --> Inter["intersection<br/>at least f + 1 validators"]
    Q2["Quorum S2<br/>2f + 1 votes"] --> Inter
    Inter --> Honest["at least 1 honest validator"]
    Honest --> Rule["honest SafetyRules<br/>no conflicting signatures"]
    Rule --> Safety["global safety"]
```

#### 为什么 n=3f 不够

当 `n=3f` 时，如果为了活性选择 `q=2f`，两个 quorum 可以只在 Byzantine validator 上相交：

```mermaid
flowchart LR
    B["Byzantine group<br/>f validators<br/>double-sign"] --> CertA["certificate for block A<br/>f + f = 2f"]
    B --> CertB["certificate for block B<br/>f + f = 2f"]
    H1["Honest group H1<br/>f validators"] --> CertA
    H2["Honest group H2<br/>f validators"] --> CertB
    CertA --> Conflict["conflicting certificates"]
    CertB --> Conflict
```

把 `3f` 个 validator 分成三组：

- Byzantine 组：`f` 个，可以给两个冲突 block 都签名。
- 诚实组 `H1`：`f` 个，只给 block A 签名。
- 诚实组 `H2`：`f` 个，只给 block B 签名。

block A 可以得到 Byzantine 组加 `H1` 的 `2f` 票；block B 可以得到 Byzantine 组加 `H2` 的 `2f` 票。两个证书的交集只有 Byzantine 组，没有任何诚实 validator 同时看见并阻止冲突签名。因此 `q=2f` 不安全。

如果把 `q` 提高到 `2f+1`，安全交集够了，但当 `f` 个 Byzantine validator 沉默时，系统只剩 `2f` 个诚实 validator，永远凑不出 `2f+1` 票，活性失败。因此在 `n=3f` 时，安全和活性不能同时满足。

#### 签名为什么不能绕过这个边界

签名只能证明“某个 validator 确实签过这条消息”，不能阻止 Byzantine validator 对两个冲突对象都签名。BFT 共识真正依赖的是两层约束：

- 加密签名让伪造签名不可行。
- quorum 交集保证两个冲突证书共享至少一个诚实 signer。

诚实 signer 的本地规则不会双签冲突对象。quorum 交集把这个本地约束放大成全局安全性：只要两个证书都必须包含同一个诚实 validator，就不可能同时为冲突对象成立。

### 1.5 区块链中的实例

比特币 PoW 是一种概率性 BFT 实现：通过算力投票替代显式 quorum。中本聪共识的安全假设是诚实算力占多数。

Tendermint、HotStuff、AptosBFT 等联盟链/许可链 BFT 协议使用显式 quorum + 加密签名。Aptos 在 n=3f+1 等权模型下使用：

$$
q = 2f+1 \text{ (quorum voting power)}
$$

$$
b = f+1 \text{ (blocking voting power)}
$$

## 2. 状态机复制 SMR

### 2.1 SMR 模型

状态机复制 (State Machine Replication) 把单一可信节点的工作分摊到 n 个分布式节点。所有诚实节点从同一初始状态 s₀ 开始，按相同顺序应用相同操作序列 (transactions)，最终得到相同的最终状态。

```mermaid
flowchart TD
    Client["Client 请求"] --> Replica1["Replica 1"]
    Client --> Replica2["Replica 2"]
    Client --> Replica3["Replica 3"]
    Replica1 --> OpSeq["相同操作序列"]
    Replica2 --> OpSeq
    Replica3 --> OpSeq
    OpSeq --> State1["State 1"]
    OpSeq --> State2["State 2"]
    OpSeq --> State3["State 3"]
```

### 2.2 安全性和活性

SMR 协议必须同时满足两条性质：

- 安全性 (safety)：所有诚实节点提交相同前缀的交易序列，不存在两个诚实节点各自提交相互冲突的区块。
- 活性 (liveness)：诚实的客户端请求最终会被某个诚实节点提交。

更形式化地说，令 `Log_i(t)` 表示诚实节点 `i` 在时间 `t` 已提交的日志：

$$
\forall i,j \in Honest,\ \forall t_1,t_2:\ Log_i(t_1) \preceq Log_j(t_2)\ \lor\ Log_j(t_2) \preceq Log_i(t_1)
$$

其中符号 `preceq` 表示“是前缀”。这就是 SMR 的 prefix safety。活性则可以表达为：如果诚实客户端持续向诚实节点提交有效请求，且系统在 GST 后保持同步，则该请求最终出现在所有诚实节点的提交日志前缀中。

两条性质的张力是 BFT 协议设计的核心：

```mermaid
flowchart LR
    S["Safety 安全性"] --> Tradeoff["协议权衡"]
    L["Liveness 活性"] --> Tradeoff
    Tradeoff --> Sync["部分同步假设"]
    Tradeoff --> Optimistic["乐观响应优化"]
```

### 2.3 同步模型分类

| 模型 | 假设 | 影响 |
|---|---|---|
| 同步 (synchronous) | 消息延迟有已知上界 | 协议可容忍任意 f 错误且确定性 |
| 异步 (asynchronous) | 消息延迟无上界 | FLP 不可能，无法同时满足安全性和确定性活性 |
| 部分同步 (partial synchrony) | 存在未知 GST 之后系统进入同步 | HotStuff/Tendermint/AptosBFT 的标准假设 |

## 3. FLP 不可能定理与突破

### 3.1 FLP 定理

Fischer、Lynch、Paterson 在 1985 年证明：在纯异步模型下，即使只有 1 个崩溃错误，也不存在确定性协议能同时保证安全性和活性。

直觉：协议无法区分「慢节点」与「崩溃节点」，任何超时都可能是误判。

### 3.2 部分同步模型

DLS 论文 (Dwork, Lynch, Stockmeyer 1988) 提出部分同步模型作为突破 FLP 的标准方法：

- 存在未知全局稳定时间 GST (Global Stabilization Time)。
- GST 之后消息延迟有上界 Δ。
- GST 之前协议可能短暂不可靠。

```mermaid
flowchart LR
    Pre["GST 之前"] --> Async["异步期"]
    Async --> Post["GST 之后"]
    Post --> Sync["同步期"]
    Sync --> Bound["消息延迟 ≤ Δ"]
```

### 3.3 突破 FLP 的常见手段

| 手段 | 代表协议 | 代价 |
|---|---|---|
| 部分同步假设 | HotStuff、Tendermint、AptosBFT | GST 之前可能停顿 |
| 随机化 | Ben-Or 协议、Algorand | 高概率活性，不保证确定性 |
| 时钟同步 | 同步 BFT | 需要可信时钟 |
| 领导者选举 | PBFT、HotStuff | 视图切换开销 |

### 3.4 GST 与 view change 的关系

BFT 协议在 GST 之前可能反复进入视图切换。视图切换本身不破坏安全性，但意味着协议可能停滞在选择新 leader 或等待 QC 阶段。一旦 GST 到来，新 leader 通常能在合理时间内形成 QC，协议恢复推进。

```mermaid
stateDiagram-v2
    [*] --> View1
    View1 --> View2: timeout
    View2 --> View3: timeout
    View3 --> View4: GST arrives
    View4 --> View5: QC formed
    View5 --> Steady: steady progress
    Steady --> View5: continuous rounds
    View5 --> View6: timeout
    View6 --> Steady
```

## 4. Quorum 原理

### 4.1 Quorum 定义

设 validator 集合为 `V`，投票权函数为 `w`，总投票权为 `W`。一个投票集合 `S` 是 quorum，当且仅当：

$$
\text{weight}(S) = \sum_{i\in S}w(i) \geq q
$$

其中 `q` 是 quorum threshold。等权 `n=3f+1` 时：

$$
q = 2f+1
$$

### 4.2 交集定理

任意两个 quorum `S_1`、`S_2` 满足：

$$
\text{weight}(S_1 \cap S_2) \geq \text{weight}(S_1) + \text{weight}(S_2) - W
$$

当 `S_1`、`S_2` 都达到 quorum 阈值时：

$$
\text{weight}(S_1 \cap S_2) \geq 2q - W
$$

代入 `n=3f+1`、`q=2f+1`：

$$
\text{weight}(S_1 \cap S_2) \geq 2(2f+1) - (3f+1) = f+1
$$

交集至少包含 f+1 个投票权。由于 Byzantine 投票权 < f+1（否则 Byzantine 总权超过 f），交集必然包含至少一个诚实节点。

### 4.3 Quorum 与 blocking threshold

AptosBFT 和许多 2-chain BFT 协议不仅使用 quorum threshold，还使用 blocking threshold：

| 阈值 | 定义 | 等权 n=3f+1 |
|---|---|---|
| `q` | 形成 QC、TC、OrderCert 的阈值 | `2f+1` |
| `b` | blocking threshold，满足 `b = W - q + 1` | `f+1` |

blocking threshold 不能单独提交冲突证书，但它能触发本地超时回声、健康度判断或 DAG strong vote 这类“需要被协议注意”的信号。直觉上，如果某个证据已经有 `b` 权重支持，那么任意 quorum 都必须与它相交：

$$
\text{weight}(S_b)\ge b \land \text{weight}(S_q)\ge q \Rightarrow \text{weight}(S_b\cap S_q)>0
$$

### 4.4 Voting power 推广

实际系统 (Aptos、Ethereum) 中 validator 投票权可以不等。定义统一符号：

$$ 
W = \sum_{i \in V} w(i)
$$

$$
q = \text{quorum\_voting\_power threshold}
$$

$$
b = W - q + 1
$$

voting power 不等时：

- Byzantine 投票权 < W/3。
- 任意两个 quorum 交集 weight ≥ 2q-W > 0。
- 交集权重保证至少包含诚实投票权。

```mermaid
flowchart TD
    V1["V1 weight 30"] --> Q1["Quorum 1"]
    V2["V2 weight 20"] --> Q1
    V3["V3 weight 25"] --> Q1
    V4["V4 weight 15"] --> Q1
    V5["V5 weight 10"] --> Q1
    V3 --> Q2["Quorum 2"]
    V4 --> Q2
    V5 --> Q2
    V6["V6 weight 25"] --> Q2
    V7["V7 weight 25"] --> Q2
    Q1 --> I["交集 V3+V4+V5 weight 50"]
    Q2 --> I
    I --> Honest["必然包含诚实投票"]
```

## 5. PBFT (Practical Byzantine Fault Tolerance)

### 5.1 三阶段协议

Castro 和 Liskov 在 1999 年提出 PBFT，是第一个实用的 BFT SMR 协议。核心是三阶段协议：

| 阶段 | 主节点动作 | 备份节点动作 |
|---|---|---|
| pre-prepare | 分配序号 n，广播 PRE-PREPARE | 验证并广播 PREPARE |
| prepare | 等待 2f+1 PREPARE | 收到 2f+1 PREPARE 后广播 COMMIT |
| commit | 等待 2f+1 COMMIT | 收到 2f+1 COMMIT 后执行请求 |

```mermaid
sequenceDiagram
    participant C as Client
    participant L as Leader v
    participant V1 as Validator v1
    participant V2 as Validator v2
    participant V3 as Validator v3

    C->>L: request
    L->>V1: PRE-PREPARE n v m
    L->>V2: PRE-PREPARE n v m
    L->>V3: PRE-PREPARE n v m
    V1->>L: PREPARE n v d
    V1->>V2: PREPARE n v d
    V1->>V3: PREPARE n v d
    V2->>L: PREPARE n v d
    V2->>V1: PREPARE n v d
    V2->>V3: PREPARE n v d
    V3->>L: PREPARE n v d
    V3->>V1: PREPARE n v d
    V3->>V2: PREPARE n v d
    Note over V1: 收到 2f+1 PREPARE 进入 prepared
    V1->>L: COMMIT n d
    V1->>V2: COMMIT n d
    V1->>V3: COMMIT n d
    Note over V1: 收到 2f+1 COMMIT 后执行
    V1->>C: reply
```

### 5.2 View change

当主节点疑似故障或网络超时，备份节点发起视图切换：

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Suspect: timeout or invalid prepare
    Suspect --> ViewChange: broadcast VIEW-CHANGE
    ViewChange --> NewView: 2f+1 VIEW-CHANGE received
    NewView --> Normal: new leader takes over
```

VIEW-CHANGE 携带已 prepared 请求集合。新主节点收集 2f+1 VIEW-CHANGE 后构造 NEW-VIEW，包含：

- 至少 2f+1 VIEW-CHANGE 集合。
- 新视图的 PRE-PREPARE 序列 (从 prepared 集合推导)。

新视图的 PRE-PREPARE 必须基于原 prepared 集合，否则可能丢失已 prepared 请求，破坏活性。

### 5.3 检查点协议

PBFT 使用周期性检查点回收日志：

- 每隔 K 个请求做一次稳定检查点。
- 检查点消息 (CHECKPOINT) 携带已执行请求的 digest。
- 收到 2f+1 CHECKPOINT 后稳定化，可丢弃之前日志。

### 5.4 安全性证明骨架

PBFT 安全性的核心论据：

```mermaid
flowchart TD
    SameSeq["同一视图同一序号"] --> SamePrep["诚实节点在同序号 prepared"]
    SamePrep --> SameCommit["诚实节点在同序号 committed"]
    SameCommit --> CommitSame["执行相同请求"]
    VC["视图切换"] --> CarryPrep["new-view 携带 prepared 集合"]
    CarryPrep --> NoLoss["新视图不丢失已 prepared 请求"]
    NoLoss --> CommitSame
```

形式化：

- Prepared invariant：在同一视图同一序号下，两个诚实节点不会为不同请求达到 prepared 状态。
- Committed invariant：在同一视图同一序号下，诚实节点达到 committed 状态后，请求必然被新视图保留。

### 5.5 性能特征

| 指标 | PBFT | 备注 |
|---|---|---|
| 消息复杂度 | O(n²) | 每个阶段广播 n-1 条消息 |
| 提交延迟 | 3 个网络跳数 | pre-prepare → prepare → commit |
| 视图切换开销 | O(n³) | VIEW-CHANGE 包含 prepared 集合 |
| 客户端验证 | O(1) | 等待 f+1 个相同 reply |

### 5.6 复杂度瓶颈与改进方向

O(n²) 消息复杂度是 PBFT 的瓶颈。改进方向：

- 签名聚合：把 O(n) 条签名聚合成 1 条，降低验证复杂度。
- 树形广播：用 Merkle 树广播替代全广播，把消息大小降到 O(n) 但每条消息传递路径不同。
- HotStuff 的线性化：把 commit 和 view change 解耦到不同阶段，但消息仍是 O(n)。

## 6. HotStuff 系列

### 6.1 基本 HotStuff

Yin 等人在 2019 年提出 HotStuff，把 PBFT 的 O(n²) 通信降到 O(n) 同时简化 view change。核心思想：

- 把 prepare、pre-commit、commit、decide 串成 4 个阶段，每阶段都做 quorum 投票。
- 每个阶段只广播 1 条 quorum certificate (QC)，而非 n 条单独签名。
- view change 复用 commit QC 作为「highest QC」证明。

```mermaid
sequenceDiagram
    participant L as Leader
    participant V1 as V1
    participant V2 as V2
    participant V3 as V3

    L->>V1: PREPARE B1
    L->>V2: PREPARE B1
    L->>V3: PREPARE B1
    V1->>L: vote PREPARE
    V2->>L: vote PREPARE
    V3->>L: vote PREPARE
    L->>V1: PRE-COMMIT B1 with prepareQC
    L->>V2: PRE-COMMIT B1 with prepareQC
    L->>V3: PRE-COMMIT B1 with prepareQC
    V1->>L: vote PRE-COMMIT
    V2->>L: vote PRE-COMMIT
    V3->>L: vote PRE-COMMIT
    L->>V1: COMMIT B1 with preCommitQC
    L->>V2: COMMIT B1 with preCommitQC
    L->>V3: COMMIT B1 with preCommitQC
    V1->>L: vote COMMIT
    V2->>L: vote COMMIT
    V3->>L: vote COMMIT
    L->>V1: DECIDE B1 with commitQC
    L->>V2: DECIDE B1 with commitQC
    L->>V3: DECIDE B1 with commitQC
```

每个阶段生成一个 QC，4 个 QC 形成 3-chain，最终 decide 链头。

### 6.2 2-chain 简化与 Jolteon/AptosBFT

经典 HotStuff 使用 3-chain commit：三个连续 QC 才能决定祖先 block。后续 Jolteon/Ditto 与 AptosBFT 这类 2-chain 协议把提交路径压短：在额外的 timeout/safety 规则配合下，两连续 QC 或 QC+order-vote 就能给出安全排序证据。

```mermaid
flowchart LR
    B1["B1 round r QC1"] --> B2["B2 round r+1 QC2"]
    QC2 --> Decide["decide B1"]
    B2 --> B3["B3 round r+2 QC3"]
    QC3 --> Decide2["decide B2"]
```

2-chain fallback 规则可以抽象为：`B_0` 被 commit，当且仅当存在直接子块 `B_1`，且 `B_1` 的 proposal 携带 `QC(B_0)`，同时 `QC(B_1)` 已形成：

$$
Commit(B_0) \Longleftrightarrow
\exists B_1:\ parent(B_1)=B_0 \land QC(B_0) \land QC(B_1)
$$

这条规则本身不够完整，还需要 `safe_to_vote`、`safe_to_timeout` 和本地持久化投票轮次共同防止 Byzantine leader 在超时跳轮时制造冲突 QC。AptosBFT 的完整公式见 [13-bft-consensus-principles.md](13-bft-consensus-principles.md)。

### 6.3 Chained HotStuff

Chained HotStuff 把 4 个阶段压缩成 1 个流水线：

```mermaid
flowchart LR
    R1["round r prepare"] --> R2["round r+1 pre-commit"]
    R2 --> R3["round r+2 commit"]
    R3 --> R4["round r+3 decide"]
    R4 --> R5["round r+4 prepare next"]
```

每个 round 既是下一 round 的 prepare，也是当前 chain 的推进阶段。提交延迟等价于 3-chain，但消息复杂度仍是 O(n)。

### 6.4 线性消息复杂度

HotStuff 线性化的关键是把 PBFT 的 prepare/commit 各广播 n 条改成每阶段广播 1 个 QC：

| 协议 | 每轮消息复杂度 | 总通信 |
|---|---|---|
| PBFT | O(n²) | n-1 × 3 阶段 × n 节点 |
| HotStuff | O(n) | 3 阶段 × (leader 广播 n-1 + voters 回报 leader) |
| Chained HotStuff | O(n) | 同上，但流水线化 |

签名聚合 (BLS 或 Schnorr 聚合) 是 O(n) 复杂度的工程基础：n 个签名可聚合成 1 条固定大小签名。

### 6.5 Pacemaker 模块

HotStuff 把 view change 抽象成独立的 Pacemaker 模块：

- 收到 QC 后延长本地 round 计时器。
- 超时后触发新 view 并广播 NEW-VIEW。
- 持续推进直到收到新 QC。

```mermaid
flowchart TD
    Start["start round r"] --> Wait["wait for QC or timeout"]
    Wait --> QCArrived["QC arrived"]
    Wait --> Timeout["timeout"]
    QCArrived --> Advance["advance to round r+1"]
    Timeout --> ViewChange["trigger view change"]
    ViewChange --> NewView["broadcast NEW-VIEW"]
    NewView --> Start
    Advance --> Start
```

Pacemaker 让协议层不必关心具体的超时和视图切换细节，只需向 Pacemaker 询问当前 round。

## 7. 链式 BFT 通用框架

### 7.1 Leader-based 协议

现代 BFT 协议几乎都是 leader-based：

- 每个 view/round 有一个 leader 提议 block。
- validators 投票形成 QC。
- view change 切换 leader。

```mermaid
flowchart LR
    Round1["Round 1"] --> L1["Leader A"]
    L1 --> Block1["Block B1"]
    Block1 --> Vote1["Validators 投票"]
    Vote1 --> QC1["QC for B1"]
    QC1 --> Round2["Round 2"]
    Round2 --> L2["Leader B"]
    L2 --> Block2["Block B2"]
    Block2 --> Vote2["Validators 投票"]
    Vote2 --> QC2["QC for B2"]
```

### 7.2 QC 与 TC

两种基础证书：

- Quorum Certificate (QC)：2f+1 个 vote 签名聚合，证明某 block 已被 quorum 认证。
- Timeout Certificate (TC)：2f+1 个 timeout 签名聚合，证明某 round 已被 quorum 放弃。

```mermaid
flowchart TD
    Block["Block B"] --> VoteSet["2f+1 vote signatures"]
    VoteSet --> QC["QC(B)"]
    Round["round r timeout"] --> TimeoutSet["2f+1 timeout signatures"]
    TimeoutSet --> TC["TC(r)"]
    QC --> Commit2["2-chain commit"]
    TC --> Skip["跳过 round r"]
```

### 7.3 提交规则

不同协议使用不同 commit rule：

| 协议 | 提交规则 | 提交延迟 |
|---|---|---|
| PBFT | 三阶段 commit + local execution | 3 个网络跳 |
| HotStuff 3-chain | 三连续 QC | 3 个 round |
| HotStuff 2-chain | 两连续 QC + lock | 2 个 round |
| Chained HotStuff | 流水线 2-chain | 3 个 round (但并行) |
| AptosBFT 2-chain + order vote | 1 QC + 2f+1 order vote | 1 round 快路径 + fallback 2-chain |
| AptosBFT 2-chain fallback | 两连续 QC | 2 round |

### 7.4 SafetyRules 抽象

把本地签名约束抽成三条规则：

- safe_to_vote：什么时候可以为某个 block 签 vote。
- safe_to_timeout：什么时候可以为某个 round 签 timeout。
- safe_for_order_vote：AIP-89 路径下什么时候可以为某 block 签 order vote。

```mermaid
flowchart TD
    Request["签名请求"] --> Type{"类型"}
    Type -->|vote| VRule["safe_to_vote"]
    Type -->|timeout| TRule["safe_to_timeout"]
    Type -->|order vote| ORule["safe_for_order_vote"]
    VRule --> SignVote["签 vote"]
    TRule --> SignTimeout["签 timeout"]
    ORule --> SignOrder["签 order vote"]
    SignVote --> Persist["持久化状态"]
    SignTimeout --> Persist
    SignOrder --> Persist
```

每条规则都对应一个不变量，违反规则意味着签出可能与已签名证书冲突的消息。AptosBFT 的具体实现在 [13-bft-consensus-principles.md](13-bft-consensus-principles.md) 中详细展开。

## 8. 视图切换对比

### 8.1 PBFT view change

```mermaid
sequenceDiagram
    participant V1 as V1
    participant V2 as V2
    participant V3 as V3
    participant Lnew as new Leader

    V1->>V2: VIEW-CHANGE v+1 C set P
    V1->>V3: VIEW-CHANGE v+1 C set P
    V2->>V1: VIEW-CHANGE v+1 C set P
    V2->>V3: VIEW-CHANGE v+1 C set P
    V3->>V1: VIEW-CHANGE v+1 C set P
    V3->>V2: VIEW-CHANGE v+1 C set P
    Note over Lnew: 收到 2f+1 VIEW-CHANGE
    Lnew->>V1: NEW-VIEW v+1 Vset O set
    Lnew->>V2: NEW-VIEW v+1 Vset O set
    Lnew->>V3: NEW-VIEW v+1 Vset O set
```

PBFT view change 携带 prepared 集合。消息条数通常可写成 O(n²)，但每个 VIEW-CHANGE 和 NEW-VIEW 可能携带 O(n) 规模的 prepared 证明集合，因此认证材料和验证成本会膨胀到 O(n³) 量级。HotStuff 的 highQC 设计正是为了把 view-change 证明压缩成固定大小的最高安全证据。

### 8.2 HotStuff pacemaker

HotStuff 把 view change 简化为携带 highest QC：

```mermaid
sequenceDiagram
    participant V1 as V1
    participant V2 as V2
    participant V3 as V3
    participant Lnew as new Leader

    V1->>V2: NEW-VIEW v+1 highQC
    V1->>V3: NEW-VIEW v+1 highQC
    V2->>V1: NEW-VIEW v+1 highQC
    V2->>V3: NEW-VIEW v+1 highQC
    V3->>V1: NEW-VIEW v+1 highQC
    V3->>V2: NEW-VIEW v+1 highQC
    Note over Lnew: 收到 2f+1 NEW-VIEW，挑选最高 highQC
    Lnew->>V1: PROPOSAL v+1 B with parentQC=highQC
```

NEW-VIEW 只携带 highest QC，是 O(n) 消息。HotStuff 用 lock-commit rule 保证 highest QC 一定是安全父链。

### 8.3 视图切换工程优化

| 优化 | 思想 | 协议 |
|---|---|---|
| 复用 QC 作 view change | view change 不带 prepared 集合 | HotStuff |
| Echo timeout | 收到 f+1 timeout 后本地也 timeout | AptosBFT、Jolteon |
| 签名聚合 | 多个 timeout 合成 TC | AptosBFT |
| 视图同步 | 收到高 view 的消息后立即同步 | Tendermint |
| 渐进式超时 | 超时窗口随 view 线性增加 | PBFT |

```mermaid
flowchart LR
    Local["本地 timeout"] --> Send["广播 timeout"]
    Send --> Echo["收到 f+1 timeout"]
    Echo --> EchoLocal["本地跟随 timeout"]
    EchoLocal --> TC["收到 2f+1 timeout 形成 TC"]
    TC --> Next["进入下一 view"]
```

## 9. 经典 BFT 协议对比

| 维度 | PBFT | Tendermint | HotStuff | Jolteon | AptosBFT |
|---|---|---|---|---|---|
| 提出年份 | 1999 | 2014 | 2019 | 2021 | 2022 |
| 消息复杂度 | O(n²) | O(n²) | O(n) | O(n) | O(n) |
| 提交延迟 | 3 hop | 1 successful round (propose/prevote/precommit) | 2-3 round | 2 round | 1 round + 2-chain fallback |
| 提交规则 | 三阶段 | 2f+1 precommit 后 commit | 2/3-chain | 2-chain | 2-chain + order vote |
| View change | 复杂 (prepared 集合) | 轮询 | Pacemaker | Pacemaker + 急切 view change | Pacemaker + TC |
| 客户端复杂度 | 等待 f+1 reply | 等待 1 reply + 验证 | 等待 1 reply + 验证 | 同 HotStuff | 同 HotStuff |
| 典型优化 | Zyzzyva | proposer rotation | Chained HotStuff | eager view-change | Quorum Store、order vote、optimistic proposal |

```mermaid
flowchart TD
    PBFT["PBFT 1999<br/>O(n^2) 3 阶段"] --> Tendermint["Tendermint 2014<br/>prevote precommit"]
    Tendermint --> Casper["Casper FFG 2017<br/>finality gadget"]
    PBFT --> HotStuff["HotStuff 2019<br/>O(n) 线性化"]
    HotStuff --> Chained["Chained HotStuff<br/>流水线"]
    HotStuff --> Jolteon["Jolteon 2021<br/>急切 view change"]
    HotStuff --> AptosBFT["AptosBFT 2022<br/>order vote"]
    AptosBFT --> DAG["DAG-BFT 2023+"]
```

### 9.1 PBFT vs HotStuff 关键差异

```mermaid
flowchart LR
    PBFTPath["PBFT"] --> PBFTStage1["pre-prepare"]
    PBFTStage1 --> PBFTStage2["prepare n msgs"]
    PBFTStage2 --> PBFTStage3["commit n msgs"]
    PBFTStage3 --> PBFTSub["PBFT 提交"]
    HSP["HotStuff"] --> HSStage1["prepare QC"]
    HSStage1 --> HSStage2["pre-commit QC"]
    HSStage2 --> HSStage3["commit QC"]
    HSStage3 --> HSDecide["decide"]
    PBFTStage2 -.O(n^2).-> CostPBFT
    HSStage2 -.O(n).-> CostHS
```

## 10. 进阶话题

### 10.1 Optimistic responsiveness

Optimistic responsiveness 是 HotStuff 的关键优化：协议在网络实际同步时能在真实网络延迟 δ 内推进，而不是依赖最坏网络延迟 Δ。

```mermaid
flowchart LR
    Real["实际网络延迟 δ"] --> OR["Optimistic responsiveness"]
    Worst["最坏网络延迟 Δ"] --> OR
    OR --> Fast["同步期提交时间 O(δ)"]
```

实现方式：超时计时器不依赖预设 Δ，而是观察历史 QC 形成时间动态调整。AptosBFT 在网络稳定时也展现这一特性。

### 10.2 流水线优化

链式 BFT 把多个 round 的不同阶段重叠：

```mermaid
gantt
    title 三 round 的流水线
    dateFormat X
    axisFormat %s
    section Round 1
    propose  :a1, 0, 1
    vote     :a2, after a1, 1
    commit   :a3, after a2, 1
    section Round 2
    propose  :b1, after a1, 1
    vote     :b2, after b1, 1
    commit   :b3, after b2, 1
    section Round 3
    propose  :c1, after b1, 1
    vote     :c2, after c1, 1
    commit   :c3, after c2, 1
```

Chained HotStuff 把每 round 的 propose 隐式做下一 round 的 pre-commit，commit pipeline 化使吞吐大幅提升。

对工程实现来说，流水线不只是“多发几个 round”。它还要求：

- block tree 能保留未提交但已认证的分支。
- execution pipeline 能等待父 block 结果，同时预取 payload。
- commit vote 不能早于排序证据和执行结果。
- state sync 能让落后节点补齐中间 block，而不是只同步最新 ledger info。

Aptos 的 pipeline 文档见 [Pipeline 与 Quorum Store](07-pipeline-quorum-store.md)。

### 10.3 DAG-BFT 演进

DAG-BFT 把单 leader 改为多 leader：

```mermaid
flowchart LR
    Chain["链式 BFT<br/>单 leader 提案"] --> DAG["DAG-BFT<br/>多 validator 提案"]
    DAG --> Narwhal["Narwhal/Tusk<br/>Mempool DAG"]
    Narwhal --> Bullshark["Bullshark<br/>零通信排序"]
    Bullshark --> Shoal["Shoal<br/>reputation pipeline"]
```

DAG-BFT 的理论优势：

- 每 slot 多 proposer，抗审查。
- 数据传播和排序解耦。
- 吞吐不依赖单 leader 性能。

Aptos DAG 路径的理论分析见 [12-dag-consensus-principles.md](12-dag-consensus-principles.md)。

### 10.4 抗审查研究方向

Prefix Consensus 研究 leaderless/multi-proposer BFT 的「可提交 prefix」：

```mermaid
flowchart LR
    Inputs["各 validator 输入向量"] --> Prefix["共识 prefix"]
    Prefix --> Submit["可提交 prefix"]
    Submit --> Liveness["抗审查活性"]
    Liveness --> Safety["prefix 安全性"]
```

Prefix Consensus 与 AptosBFT、DAG-BFT 是不同协议族，当前仓库没有等价实现。但它代表了 BFT 抗审查和 leaderless 方向的研究前沿。

## 11. 形式化证明骨架

### 11.1 安全性证明

BFT 协议的安全性证明通常分三步：

```mermaid
flowchart TD
    Start["证明目标"] --> Def["定义 safety：两个诚实节点不提交冲突"]
    Def --> VoteInv["vote 不变量：同一 view 同一序号不双签"]
    VoteInv --> QCInv["QC 不变量：QC 包含至少 1 个诚实节点"]
    QCInv --> Lock["lock rule 防止跨分支签 vote"]
    Lock --> Done["得证"]
```

#### Vote 不变量

任意诚实节点 validator i 在 round r 不会同时签两个不同 block 的 vote，除非它们有相同的 parent QC 证明路径。该不变量的实施由 SafetyRules 保证：

$$
\text{Vote}(i, B) \land \text{Vote}(i, B') \land B \neq B' \Rightarrow \text{safety violation}
$$

SafetyRules 通过维护 last_voted_round 和已观察 QC 集合来防止同一 round 内的冲突签。

#### QC 交集性质

任何 QC 集合 Q 都满足 weight(Q) ≥ 2f+1，因此 Q ∩ V_honest ≠ ∅。两个 QC 集合 Q1、Q2 必然有交集 weight(Q1 ∩ Q2) ≥ f+1，至少一个诚实节点在两个 QC 中都签了名。

#### Lock rule

诚实节点 validator i 一旦为某 block B 投过票，就锁定 B 为当前最高确认 block。后续 vote 必须扩展 B 的 chain (即 B 是新 block 的祖先或 B 的 QC 是新 block 的 parentQC)。

违反 lock rule 的实例：Byzantine leader 在两个不同分支上同时获得 quorum vote。lock rule 通过 quorum 交集保证这种情况不会发生。

### 11.2 活性证明

活性证明依赖部分同步假设：

```mermaid
flowchart TD
    Start["活性目标"] --> GST["GST 之后进入同步期"]
    GST --> Online["足够多诚实 validator 在线"]
    Online --> Leader["某 honest leader 被选为 proposer"]
    Leader --> Proposal["leader 发出合法 proposal"]
    Proposal --> Vote["validators 投票形成 QC"]
    Vote --> Advance["round 推进"]
    Advance --> Progress["协议持续推进"]
```

关键论据：

- GST 之后网络延迟有上界 Δ。
- 任意诚实 leader 的 proposal 必能在 2Δ 内到达所有诚实 validators。
- 任意诚实 validator 的 vote 必能在 2Δ 内到达所有诚实 validators。
- 因此在 Δ' = 4Δ + 处理时间内能形成 QC，round 推进。

活性证明需要额外的 liveness-favoring 假设：诚实 leader 必须在足够长的时间内在线且不被怀疑。AptosBFT 通过 proposer election、failed authors 和 leader reputation 等机制减少 leader 失败概率。

### 11.3 通用安全性论证框架

```mermaid
flowchart TD
    L["本地不变量"] --> Q["quorum 交集"]
    Q --> G["全局安全性"]
    L1["safe_to_vote"] --> L
    L2["safe_to_timeout"] --> L
    L3["safe_for_order_vote"] --> L
    L4["proposal 校验"] --> L
    L5["pending vote 去重"] --> L
    Q --> Q1["QC 交集"]
    Q --> Q2["TC 交集"]
    Q --> Q3["OrderCert 交集"]
    G --> G1["无冲突 QC"]
    G --> G2["无冲突 TC"]
    G --> G3["无冲突 OrderCert"]
```

「本地规则 + quorum 交集 → 全局安全」是 BFT 协议理论的核心范式。

## 12. 同步模型与定理总结

| 定理/假设 | 内容 | 影响 |
|---|---|---|
| FLP 不可能 | 异步模型下无法同时满足 safety 和确定性 liveness | 区块链共识必须放宽假设 |
| DLS 部分同步 | 存在 GST 之后同步 | BFT 标准假设 |
| Dwork 论文 | 部分同步 + n ≥ 3f+1 可达成共识 | HotStuff/Tendermint 基础 |
| n ≥ 3f+1 下界 | 口头消息模型下 | 拜占庭容错最小规模 |
| SM(m) 签名模型 | 签名让消息来源和内容可验证 | 生产 BFT 仍依赖 quorum 交集与投票权阈值 |
| 阈值关系 | quorum threshold `q` 与 blocking threshold `b` 的关系 | 区分可提交证书和阻塞/回声信号 |

```mermaid
flowchart LR
    FLP["FLP 不可能"] --> Partial["部分同步"]
    Partial --> DLS["DLS 安全 + 活性"]
    DLS --> HotStuff["HotStuff"]
    HotStuff --> Chained["Chained HotStuff"]
    DLS --> Tendermint["Tendermint"]
    DLS --> AptosBFT["AptosBFT"]
    Partial --> Random["随机化突破"]
    Random --> BenOr["Ben-Or"]
    Random --> Algorand["Algorand"]
```

## 13. 工程实现的理论桥梁

BFT 理论到工程实现需要回答以下问题：

| 理论概念 | 工程实现 |
|---|---|
| Quorum certificate | BLS 签名聚合 |
| Timeout certificate | 签名集合 + leader 重组 |
| SafetyRules | 持久化 state + 单线程串行签名 |
| Block tree | 有向无环图 + 高效 ancestor 查询 |
| View change | pacemaker + TC 触发 |
| Proposer election | 轮询 / 随机 / reputation |
| Payload availability | Quorum Store / DAG 数据可用层 |
| Execution | pipeline + Block-STM |

```mermaid
flowchart LR
    T["理论概念"] --> E["工程实现"]
    T1["Quorum certificate"] --> E1["BLS 聚合签名"]
    T2["Timeout certificate"] --> E2["签名集合 + leader 重组"]
    T3["SafetyRules"] --> E3["持久化 + 串行签名"]
    T4["Block tree"] --> E4["DAG + ancestor 查询"]
    T5["View change"] --> E5["Pacemaker + TC"]
    T6["Proposer election"] --> E6["轮询 / reputation"]
    T7["Payload availability"] --> E7["Quorum Store / DAG"]
    T8["Execution"] --> E8["Pipeline + Block-STM"]
```

## 14. 与 AptosBFT 的对照

本文的通用理论与 [13-bft-consensus-principles.md](13-bft-consensus-principles.md) 的 AptosBFT 实现对应关系：

| 本文主题 | AptosBFT 对应位置 |
|---|---|
| 拜占庭将军问题 + n ≥ 3f+1 | `ValidatorVerifier` 中 quorum_voting_power 阈值 |
| SMR + 安全性/活性 | `RoundManager` 事件处理不变量 |
| 部分同步 + GST | `RoundState::process_certificates` 在 QC/TC 后推进 round |
| Quorum 交集 | QC、TC、OrderCert 聚合条件 |
| PBFT 三阶段 | AptosBFT 用 chained 流水线替代 |
| HotStuff 2-chain | `construct_ledger_info_2chain` 实现 2-chain commit |
| HotStuff Pacemaker | `RoundManager` 的 round 推进逻辑 |
| Optimistic responsiveness | Round timeout 基于实际网络调整 |
| View change | `process_round_timeout` + TC aggregation |
| Order vote | `process_order_vote_msg` 实现 AIP-89 排序路径 |

```mermaid
flowchart TD
    Theory["本文理论"] --> Impl["AptosBFT 实现"]
    Theory1["Quorum 交集"] --> Impl1["QC、TC、OrderCert 聚合"]
    Theory2["2-chain commit"] --> Impl2["construct_ledger_info_2chain"]
    Theory3["Pacemaker"] --> Impl3["RoundState 推进"]
    Theory4["View change"] --> Impl4["timeout + TC 聚合"]
    Theory5["Order vote"] --> Impl5["AIP-89 排序"]
    Theory6["Optimistic responsiveness"] --> Impl6["动态 timeout"]
    Theory7["Pipeline"] --> Impl7["Aptos execution pipeline"]
```

### 14.1 源码阅读入口

| 理论概念 | Aptos 源码入口 | 阅读重点 |
|---|---|---|
| voting power 与 quorum threshold | `types/src/validator_verifier.rs` | `quorum_voting_power`、`check_voting_power`、`check_aggregated_voting_power`。 |
| proposal、vote、timeout 事件状态机 | `consensus/src/round_manager.rs` | `process_proposal`、`process_vote_msg`、`process_round_timeout_msg`。 |
| round 推进与 timeout | `consensus/src/liveness/round_state.rs` | `process_certificates` 如何把 QC/TC 转成 new round。 |
| vote 与 TC 聚合 | `consensus/src/pending_votes.rs` | 普通 vote、timeout vote、f+1 echo timeout、2f+1 TC。 |
| order vote 聚合 | `consensus/src/pending_order_votes.rs` | `OrderVoteReceptionResult::NewLedgerInfoWithSignatures`。 |
| 2-chain 安全规则 | `consensus/safety-rules/src/safety_rules_2chain.rs` | `safe_to_vote`、`safe_to_timeout`、`safe_for_order_vote`。 |
| block tree 与缺块恢复 | `consensus/src/block_storage/block_store.rs` | QC/TC/root 管理、block retrieval、payload availability。 |
| 数据可用性解耦 | `consensus/src/quorum_store/` | batch、Proof of Store、payload request。 |
| 排序后执行 | `consensus/src/pipeline/` | ordered block、execute、commit vote、ledger commit。 |
| DAG-BFT 对照路径 | `consensus/src/dag/order_rule.rs` | anchor、reachable causal history、deterministic ordering。 |

## 15. 经典 BFT 协议起源图谱

```mermaid
flowchart LR
    BG["拜占庭将军<br/>1982 Lamport"] --> DLS["DLS 部分同步<br/>1988"]
    DLS --> PBFT["PBFT<br/>1999 Castro Liskov"]
    PBFT --> Q/U["Q/U<br/>2005"]
    PBFT --> Zyzzyva["Zyzzyva<br/>2007"]
    PBFT --> Prime["Prime<br/>2018"]
    PBFT --> BFT["BFT-SMaRt<br/>2014"]
    BG --> Tendermint["Tendermint<br/>2014 Buchman"]
    PBFT --> Casper["Casper FFG<br/>2017 Buterin"]
    PBFT --> HotStuff["HotStuff<br/>2019 Yin"]
    HotStuff --> Chained["Chained HotStuff"]
    HotStuff --> Jolteon["Jolteon<br/>2021"]
    HotStuff --> AptosBFT["AptosBFT<br/>2022"]
    HotStuff --> NarwhalHotStuff["Narwhal-HotStuff"]
    NarwhalHotStuff --> Bullshark["Bullshark<br/>2022"]
    Bullshark --> Shoal["Shoal<br/>2023"]
    Tendermint --> CometBFT["CometBFT<br/>2023"]
    PBFT --> HotStuff
    PBFT --> AptosBFT
```

## 16. 故障场景与协议应对

### 16.1 Byzantine leader

```mermaid
flowchart TD
    BL["Byzantine leader"] --> Issue1["发送冲突 proposal"]
    BL --> Issue2["不发送 proposal"]
    BL --> Issue3["发送过期 proposal"]
    Issue1 --> Def1["quorum 交集 + lock rule"]
    Issue2 --> Def2["超时 + view change"]
    Issue3 --> Def3["timestamp deadline 校验"]
    Def1 --> Safety["协议安全"]
    Def2 --> Liveness["协议活性"]
    Def3 --> Safety
```

### 16.2 网络分区

```mermaid
flowchart TD
    Split["网络分区"] --> P1["分区 A: 2f+1"]
    Split --> P2["分区 B: f"]
    P1 --> FormQC["A 形成 QC"]
    P1 --> Progress["A 持续推进"]
    P2 --> Timeout["B 持续 timeout"]
    Timeout --> NoTC["B 无法形成 TC"]
    NoTC --> Wait["B 等待网络恢复"]
    Recover["网络恢复"] --> Sync["B 同步 A 的 QC"]
    Sync --> Resume["B 重新进入协议"]
```

分区 A 满足 quorum 阈值可形成 QC 推进；分区 B 不满足阈值只能 timeout。分区恢复后 B 通过 SyncInfo 同步 A 的 QC，恢复推进。

### 16.3 慢节点 / 落后节点

慢节点收到其他节点的最新 QC 后会通过 SyncInfo 同步：

```mermaid
sequenceDiagram
    participant Slow as 慢节点
    participant Fast as 快节点

    Fast->>Slow: Proposal v+5 with highQC v+4
    Note over Slow: local round 落后
    Slow->>Fast: block retrieval for missing blocks
    Fast->>Slow: block v+1, v+2, v+3, v+4
    Note over Slow: 同步后回到当前 round
    Slow->>Slow: process_pending_votes / catch up
```

### 16.4 客户端与网络层攻击

| 攻击类型 | 防御机制 |
|---|---|
| Sybil 攻击 | 许可链 validator set、PoS 押金 |
| 长程攻击 | 检查点 + finality gadget |
| 拒绝服务 | rate limit、QoS 队列 |
| 时序攻击 | 时间戳 deadline + 单调时钟 |
| 双重签名 | SafetyRules 持久化状态 |

## 17. 测试与验证理论

### 17.1 模型检查

TLA+、Byzantine fault 模型检查可以形式化验证 BFT 协议的不变量：

```mermaid
flowchart LR
    Spec["TLA+ 规约"] --> Check["模型检查器"]
    Check --> Inv["不变量"]
    Inv --> Safety["safety 检查"]
    Inv --> Liveness["liveness 检查"]
    Safety --> Pass["通过"]
    Liveness --> Pass
```

### 17.2 故障注入

工程测试中通过注入不同故障验证协议行为：

| 故障类型 | 注入方式 | 预期行为 |
|---|---|---|
| Leader crash | 随机让 leader 不发送 proposal | view change 触发，下一 leader 接替 |
| Byzantine proposal | leader 对不同节点发送冲突 proposal | proposer、parent QC、round 校验生效；无法形成两个冲突提交证书 |
| Byzantine vote | validator 发送冲突 vote | 冲突签名被检测；诚实 SafetyRules 不双签，无法形成两个冲突 QC |
| 网络延迟 | 随机延迟消息 | 协议最终推进 |
| 网络分区 | 模拟分区 | 多数派分区继续推进 |
| 节点重启 | 模拟重启 | state recovery 后继续 |

### 17.3 性能基准

BFT 协议性能通常用以下指标：

- 吞吐量 (TPS)：单位时间处理交易数。
- 提交延迟：client 提交到 commit 收到的时间。
- view change 频率：单位时间内视图切换次数。
- 带宽使用：每节点单位时间网络流量。

```mermaid
flowchart LR
    TPS["TPS"] --> Eval["性能评估"]
    Latency["提交延迟"] --> Eval
    VC["view change 频率"] --> Eval
    Bandwidth["带宽"] --> Eval
    Eval --> Compare["协议对比"]
```

## 18. 进阶理论方向

### 18.1 模块化 BFT

把 BFT 拆成可替换模块：

- Consensus core：决定排序。
- Data availability：决定数据传播。
- Execution：决定状态转换。
- Finality gadget：在共识外加一层 finality。

```mermaid
flowchart LR
    Core["Consensus core"] --> DA["Data availability"]
    DA --> Exec["Execution"]
    Exec --> FG["Finality gadget"]
```

### 18.2 跨链 BFT

跨链场景下 BFT 需要处理：

- 不同链的最终性时间不同。
- 跨链消息的最终性证明 (Merkle proof + finality proof)。
- 中继链或 light client 验证。

### 18.3 后量子 BFT

后量子时代签名方案需要升级：

- BLS 签名基于椭圆曲线配对，需替换为格密码或哈希签名。
- 签名聚合方案需要重新设计。
- 签名大小可能显著增加，影响消息复杂度。

```mermaid
flowchart TD
    PQ["后量子时代"] --> Agg["签名聚合升级"]
    Agg --> Size["签名大小变化"]
    Agg --> Verify["验证复杂度"]
    Size --> BW["带宽增加"]
    Verify --> CPU["CPU 增加"]
```

## 19. 关键概念速查表

| 概念 | 一句话定义 |
|---|---|
| Byzantine fault | 节点任意偏离协议的行为 |
| Quorum | weight ≥ 2f+1 的 validator 子集 |
| QC | 2f+1 个 vote 的签名聚合 |
| TC | 2f+1 个 timeout 的签名聚合 |
| OrderCert | QC + 2f+1 个 order vote 的签名聚合 |
| SafetyRules | 本地签名约束模块 |
| Lock rule | 节点锁定已 vote 的 block 防止跨分支 |
| View change | 切换 leader 的机制 |
| Pacemaker | view 推进的抽象模块 |
| 2-chain | 两连续 QC 形成 commit 证据 |
| 3-chain | 三连续 QC 形成 commit 证据 (经典 HotStuff) |
| Chained HotStuff | 把 3-chain 流水线化的优化 |
| Order vote | AIP-89 引入的排序路径 |
| Optimistic proposal | 提前发送的下一 round proposal |
| Optimistic responsiveness | 同步期提交时间依赖实际网络延迟 |

## 20. 推荐阅读

### 20.1 经典论文

| 论文 | 年份 | 核心贡献 |
|---|---|---|
| The Byzantine Generals Problem (Lamport, Shostak, Pease) | 1982 | 拜占庭将军问题定义与 OM(m)/SM(m) 协议 |
| Impossibility of Distributed Consensus with One Faulty Process (FLP) | 1985 | FLP 不可能定理 |
| Consensus in the Presence of Partial Synchrony (DLS) | 1988 | 部分同步模型 |
| Practical Byzantine Fault Tolerance (Castro, Liskov) | 1999 | PBFT |
| Tendermint: Byzantine Fault Tolerance in the Age of Blockchains | 2016 | Tendermint 完整描述 |
| HotStuff: Linear View Changes | 2019 | HotStuff 线性化 |
| Jolteon and Ditto: Two Sides of the Same Coin | 2021 | Jolteon 急切 view change |
| AptosBFT: A Hierarchical BFT Consensus Protocol | 2022 | AptosBFT |
| Narwhal and Tusk | 2022 | DAG 数据可用性 |
| Bullshark: DAG BFT Protocols Made Practical | 2022 | DAG 零通信排序 |
| Block-STM | 2022 | 预设顺序并行执行 |
| Shoal | 2023 | DAG-BFT reputation pipeline |

### 20.2 在线资源

- Aptos Labs Research：https://aptoslabs.com/research
- AptosBFT 协议说明：`consensus/README.md`
- HotStuff 论文：https://arxiv.org/abs/1803.05069
- Aptos 共识源码：`consensus/src/`、`consensus/safety-rules/src/`

### 20.3 推荐阅读顺序

1. 拜占庭将军问题原始论文，理解问题本质。
2. FLP 论文，理解为什么异步不可能。
3. DLS 论文，理解部分同步突破。
4. PBFT 论文，理解实用 BFT 起点。
5. HotStuff 论文，理解现代链式 BFT 的关键简化。
6. AptosBFT 论文或 `consensus/README.md`，理解工业级 BFT 实现。

## 21. 结论

BFT 共识原理核心可以浓缩为：

- 拜占庭容错下界 n ≥ 3f+1。
- Quorum 交集把本地规则放大为全局安全。
- 部分同步假设让协议同时保证安全性和活性。
- HotStuff 系列用签名聚合和流水线把 PBFT 从 O(n²) 降到 O(n)。
- SafetyRules 把「本地不签冲突」落到工程实现。
- View change 用 highQC 携带安全证据，简化 PBFT 的复杂 view change。
- Order vote / optimistic proposal 等工程优化在不破坏安全性的前提下缩短提交延迟。

```mermaid
flowchart TD
    Base["BFT 理论基础"] --> Three["3f+1 quorum 交集"]
    Base --> Partial["部分同步 GST"]
    Base --> Lock["lock rule 跨分支防护"]
    Three --> Implement["协议实现"]
    Partial --> Implement
    Lock --> Implement
    Implement --> AptosBFT["AptosBFT"]
    Implement --> HotStuff["HotStuff 系列"]
    Implement --> DAG["DAG-BFT"]
```

修改 BFT 协议时优先保护三条边界：

1. quorum 阈值不能低于 2f+1。
2. SafetyRules 不能放宽约束。
3. view change 必须携带安全证据 (highQC 或 prepared 集合)。

## 维护规则

- 本文是通用 BFT 理论参考，不复述 AptosBFT 实现细节。
- 引用具体协议时给出原始论文链接。
- mermaid 图节点 ID 使用简单英文；复杂引用放正文。
- 理论结论可追溯到原始论文或被广泛引用的综述。
- 后续协议相关更新请直接修改本文。
