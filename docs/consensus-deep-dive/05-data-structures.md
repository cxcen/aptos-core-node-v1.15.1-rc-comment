# Consensus 关键数据结构

## 本文目标

本文解释 Aptos consensus 类型系统中最重要的数据结构及其关系：block、proposal、vote、QC、TC、SyncInfo、WrappedLedgerInfo、payload、Proof of Store、pipeline commit vote。读完后应能看懂协议文档和源码中的消息字段，并知道哪些字段用于 ordering，哪些字段用于 execution 或数据可用性。

## 源码入口

| 文件 | 类型 | 职责 |
|---|---|---|
| `consensus/consensus-types/src/block.rs` | `Block` | 共识提案的签名封装。 |
| `consensus/consensus-types/src/block_data.rs` | `BlockData` | block 内部数据，包含 epoch、round、timestamp、payload、QC、author。 |
| `consensus/consensus-types/src/opt_block_data.rs` | `OptBlockData` | optimistic proposal 的 block data。 |
| `consensus/consensus-types/src/proposal_msg.rs` | `ProposalMsg` | 普通 proposal 和 `SyncInfo`。 |
| `consensus/consensus-types/src/opt_proposal_msg.rs` | `OptProposalMsg` | optimistic proposal 和 `SyncInfo`。 |
| `consensus/consensus-types/src/vote.rs` | `Vote` | validator 对 proposal ledger info 的签名。 |
| `consensus/consensus-types/src/vote_data.rs` | `VoteData` | proposed block 与 parent block 的 voting relation。 |
| `consensus/consensus-types/src/quorum_cert.rs` | `QuorumCert` | 2f+1 vote 聚合证书。 |
| `consensus/consensus-types/src/order_vote.rs` | `OrderVote` | validator 对 ordered-only ledger info 的签名。 |
| `consensus/consensus-types/src/wrapped_ledger_info.rs` | `WrappedLedgerInfo` | ordered/commit proof 的统一包装。 |
| `consensus/consensus-types/src/timeout_2chain.rs` | `TwoChainTimeout`、`TwoChainTimeoutCertificate` | 2-chain timeout vote 和 TC。 |
| `consensus/consensus-types/src/sync_info.rs` | `SyncInfo` | 消息携带的同步摘要。 |
| `consensus/consensus-types/src/payload.rs` | `Payload` | DirectMempool、QuorumStore、OptQuorumStore 等载荷形式。 |
| `consensus/consensus-types/src/proof_of_store.rs` | `ProofOfStore`、`ProofOfStoreMsg` | Quorum Store 数据可用性证明。 |
| `consensus/consensus-types/src/pipeline/commit_vote.rs` | `CommitVote` | 对 execution result 的签名。 |
| `consensus/consensus-types/src/pipeline/commit_decision.rs` | `CommitDecision` | 2f+1 commit vote 聚合结果。 |

## 类型关系图

```mermaid
classDiagram
    class Block
    class BlockData
    class ProposalMsg
    class OptProposalMsg
    class Vote
    class VoteData
    class QuorumCert
    class SyncInfo
    class OrderVote
    class WrappedLedgerInfo
    class TwoChainTimeoutCertificate
    class Payload
    class ProofOfStore
    class CommitVote
    class CommitDecision

    Block --> BlockData
    ProposalMsg --> Block
    ProposalMsg --> SyncInfo
    OptProposalMsg --> SyncInfo
    Vote --> VoteData
    QuorumCert --> VoteData
    SyncInfo --> QuorumCert
    SyncInfo --> TwoChainTimeoutCertificate
    SyncInfo --> WrappedLedgerInfo
    OrderVote --> WrappedLedgerInfo
    BlockData --> Payload
    Payload --> ProofOfStore
    CommitDecision --> CommitVote
```

## Block 与 Proposal

`Block` 是签名后的 consensus proposal。它封装 `BlockData` 和 proposer 签名。`BlockData` 的关键字段语义如下：

| 字段类别 | 说明 |
|---|---|
| epoch/round | 定位该 block 所在 validator set 和 proposer round。 |
| timestamp | ordering 和 execution 使用的 block 时间戳；BlockStore 插入时会等待本地时间不早于该时间。 |
| payload | 交易数据或交易引用；取值包括 direct mempool、QS proof、optimistic QS batch summary、inline batch。 |
| parent id | 指向父 block。 |
| quorum cert | 普通 proposal 携带 parent QC。 |
| author | proposer 的 account address。 |

`ProposalMsg` 是网络消息，包含 `Block` 和 `SyncInfo`。`OptProposalMsg` 包含 `OptBlockData` 和 `SyncInfo`，其证书语义不同：optimistic proposal 在 parent QC 尚未形成前发送，因此携带 grandparent QC 和 parent block info。RoundManager 不会仅凭 optimistic data 投票，必须等本地进入目标 round 并拥有所需 QC 后再转入普通 proposal 验证路径。

## Vote、QC 与 LedgerInfo

`Vote` 包含：

- `VoteData`：描述 proposed block 和 parent block。
- author：投票 validator。
- `LedgerInfo`：SafetyRules 构造的签名对象。
- signature：validator 对 ledger info 的签名。

`QuorumCert` 是对同一 `VoteData` 的 2f+1 签名聚合。QC 的重要性有两层：

1. 它证明 validator supermajority 同意某个 block 可作为链头。
2. 它携带 ledger info，因此可表达 commit rule 或 ordered-only 状态。

在 decoupled execution 下，vote 先对 ordered block 投票，不等待 execution result。execution result 的 certification 移到 pipeline commit vote。

## OrderVote 与 WrappedLedgerInfo

`OrderVote` 是 AIP-89 路径中的额外签名。它对 block 的 ordered-only `LedgerInfo` 签名，不包含 execution result。2f+1 order votes 聚合后形成 `WrappedLedgerInfo`，BlockStore 用它推进 ordered root 并把 blocks 送给 pipeline。

`WrappedLedgerInfo` 的价值是统一处理两类 finality proof：

| 来源 | 语义 |
|---|---|
| order votes | block 已被排序，可进入 execution pipeline。 |
| QC fallback | 未启用 order vote 时，QC 的 ledger info 可转换为 wrapped proof。 |

## Timeout 与 TC

`TwoChainTimeout` 记录 validator 在某个 round 超时，并携带最高 QC。`TwoChainTimeoutCertificate` 聚合 2f+1 timeout signatures，含有：

- timeout round。
- highest HQC round。
- timeout signatures。

TC 让下一轮 proposer 不必等待上一轮 QC，也能在 SafetyRules 约束下继续提案。它同时影响 `SyncInfo::highest_round()` 和 `RoundState::process_certificates` 的新 round reason。

## SyncInfo

`SyncInfo` 是所有主要共识消息携带的同步摘要。它聚合本地最高：

- `highest_quorum_cert`
- `highest_2chain_timeout_cert`
- `highest_ordered_cert`
- `highest_commit_cert`

RoundManager 用 `has_newer_certificates` 判断 remote 是否比本地新。若 remote 更新，先验证 `SyncInfo`，再把证书加入 BlockStore。`SyncInfo::highest_round()` 决定下一轮进度，`highest_ordered_round()` 决定 ordered root 相关 GC 和 order vote 范围。

## Payload 与 Proof of Store

`Payload` 把交易输入抽象成多种来源：

| payload 类型 | 说明 |
|---|---|
| DirectMempool | proposer 直接从 mempool 拉交易，交易随 block 传播。 |
| InQuorumStore | block 中放 QS 的 `ProofOfStore` 引用。 |
| OptQuorumStore | 同时支持 proof batches、optimistic batches、inline batches。 |
| Empty | 空 block 或特殊路径。 |

`ProofOfStore` 是 QS 数据可用性证明，证明某个 batch 已被 2f+1 validators 签收。Optimistic QS 允许 leader 先放 batch summary，不等 PoS 完成；执行阶段若缺 batch，会通过 `BatchRequester` 拉取。

## Pipeline 类型

`PipelinedBlock` 是 BlockStore 内保存的 block wrapper。它在原始 `Block` 之外保存：

- ordered block window。
- state compute result。
- randomness。
- secret shared key。
- execution summary。
- decrypted transactions。
- pipeline futures、input channel、abort handles。
- block QC。

`CommitVote` 和 `CommitDecision` 属于 pipeline 认证层。前者是单 validator 对 execution result 的签名，后者是 2f+1 commit votes 的聚合。它们和 consensus vote/QC 分离，是 decoupled execution 的关键。

## 关键状态

| 类型 | 状态含义 | 消费者 |
|---|---|---|
| `BlockInfo` | block 的 compact metadata | QC、LedgerInfo、observer proof、payload proof。 |
| `VoteData` | proposed/parent relation | Vote、QC、WrappedLedgerInfo。 |
| `LedgerInfoWithSignatures` | ledger info 和聚合签名 | state sync、commit proof、epoch change proof。 |
| `PayloadExecutionLimit` | payload 执行限制 | QS/OptQS payload materialization。 |
| `RandMetadata` / `Randomness` | epoch/round 绑定随机数 | pipeline execute、Move randomness resource。 |
| `SecretSharedKey` | encrypted transaction 解密 key | decryption pipeline。 |

## 异常路径

- **QC 和本地 block info 不一致**：BlockStore 插入 QC 时会比较 ordered-only 字段，避免重启后接受不同执行状态。
- **缺少 payload**：PayloadManager 或 BlockPreparer 等待 QS batch；超过等待边界后由 timeout reason 记录 payload unavailable。
- **过期 batch**：QS 使用 block timestamp 和 batch expiration 清理 proof/batch。
- **跨 epoch proof**：LedgerInfo ends epoch 时会生成新 epoch genesis block 和 genesis QC。
- **observer v2 ordered block**：V2 wire format 携带 secret shared key，observer 需按同样的 payload/decryption 语义执行。

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/consensus-types/src/block_test.rs` | block 构造和验证。 |
| `consensus/src/pending_votes_test.rs` | vote/timeout 聚合。 |
| `consensus/src/quorum_store/tests/types_test.rs` | QS batch 类型。 |
| `consensus/src/quorum_store/tests/batch_proof_queue_test.rs` | proof queue、重复交易、soft limit。 |
| `consensus/src/pipeline/tests/signing_phase_tests.rs` | commit vote/commit decision 相关签名阶段。 |
| `consensus/src/dag/tests/types_test.rs` | DAG node、certified node、fetch request、network message。 |

## 源码阅读建议

1. 先读 `block.rs`、`block_data.rs`、`proposal_msg.rs`。
2. 读 `vote.rs`、`vote_data.rs`、`quorum_cert.rs`。
3. 读 `timeout_2chain.rs` 和 `sync_info.rs`，理解 round advancement。
4. 读 `payload.rs`、`proof_of_store.rs`，理解交易数据可用性。
5. 读 `pipelined_block.rs` 和 `pipeline/commit_vote.rs`，理解 ordering 与 execution certification 分离。
