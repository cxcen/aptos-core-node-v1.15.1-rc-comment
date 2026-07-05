# Aptos Consensus 深度文档索引

本文是 `docs/consensus-deep-dive/` 的唯一入口。整套文档以当前仓库源码为准，重新分析 Aptos consensus 的模块边界、协议流程、数据结构、持久化、流水线、Quorum Store、DAG、随机数、网络同步和测试调试路径。旧的 `docs/consensus-*.md` 只作为参考资料，不在本目录内覆盖或合并。

## 本文目标

- 建立新文档集的阅读顺序和源码地图。
- 明确每篇文档负责回答的问题，避免不同页面重复展开同一主题。
- 给出术语表、验证命令和后续维护标准。

## 文档地图

| 顺序 | 文档 | 核心问题 | 主要源码入口 |
|---:|---|---|---|
| 1 | [总体架构](02-overview.md) | consensus 如何接入 node、epoch、网络、执行、mempool 和 state sync | `consensus/src/consensus_provider.rs`、`consensus/src/epoch_manager.rs`、`consensus/src/round_manager.rs` |
| 2 | [核心协议流程](03-protocol-flow.md) | 一个 round 内 proposal、vote、QC、order vote、timeout 如何推进 | `consensus/src/round_manager.rs`、`consensus/src/liveness/round_state.rs` |
| 3 | [安全规则](04-safety-rules.md) | 本地私钥何时能签 proposal、vote、timeout、order vote、commit vote | `consensus/safety-rules/src/` |
| 4 | [关键数据结构](05-data-structures.md) | Block、Vote、QC、TC、SyncInfo、Payload、Proof of Store 如何关联 | `consensus/consensus-types/src/` |
| 5 | [存储与恢复](06-storage-recovery.md) | BlockStore、BlockTree、持久化和恢复如何保证重启后继续前进 | `consensus/src/block_storage/`、`consensus/src/persistent_liveness_storage.rs` |
| 6 | [Pipeline 与 Quorum Store](07-pipeline-quorum-store.md) | 数据传播、排序后执行、commit vote 和 pre-commit 如何解耦 | `consensus/src/pipeline/`、`consensus/src/quorum_store/` |
| 7 | [DAG 共识](08-dag.md) | DAG 模式如何构造节点、可靠广播、排序锚点和状态同步 | `consensus/src/dag/` |
| 8 | [随机数与 DKG](09-randomness-dkg.md) | DKG、WVUF 随机数、secret sharing 与 pipeline 如何交互 | `consensus/src/rand/`、`types/src/randomness.rs` |
| 9 | [网络、同步与 Observer](10-network-sync-observer.md) | 共识消息、block retrieval、state sync、observer 订阅如何协作 | `consensus/src/network.rs`、`consensus/src/consensus_observer/` |
| 10 | [测试与调试](11-tests-debugging.md) | 如何用现有测试、日志和 metrics 验证各条路径 | `consensus/src/round_manager_tests/`、`consensus/safety-rules/src/tests/` |
| 11 | [DAG 共识技术原理深入分析](12-dag-consensus-principles.md) | DAG 如何通过 certified nodes、strong links、anchor rule 和 pipeline 完成确定性排序 | `consensus/src/dag/types.rs`、`consensus/src/dag/order_rule.rs`、`consensus/src/dag/dag_store.rs` |
| 12 | [AptosBFT 共识技术原理深入分析](13-bft-consensus-principles.md) | 链式 BFT 如何通过 proposal、vote、QC、order vote、TC 和 SafetyRules 保证安全推进 | `consensus/src/round_manager.rs`、`consensus/src/pending_votes.rs`、`consensus/safety-rules/src/safety_rules_2chain.rs` |
| 13 | [Aptos 共识相关文章深入分析](14-related-research-analysis.md) | Aptos Labs research 中 DAG、BFT、Quorum Store、Block-STM、Prefix Consensus 论文如何映射到当前源码 | `consensus/src/dag/`、`consensus/src/quorum_store/`、`consensus/src/pipeline/` |
| 14 | [BFT 共识原理基础](15-bft-fundamentals.md) | 通用 BFT 理论脉络：拜占庭将军问题、SMR、FLP、部分同步、Quorum 原理、PBFT、HotStuff 系列、安全性/活性证明骨架 | 不绑定具体实现，作为 AptosBFT 与 DAG-BFT 的前置理论参考 |

## 总体关系图

```mermaid
flowchart TD
    Provider["ConsensusProvider"] --> Epoch["EpochManager"]
    Epoch --> Round["RoundManager"]
    Epoch --> QS["Quorum Store"]
    Epoch --> Rand["Randomness and Secret Sharing"]
    Round --> Liveness["RoundState and proposer election"]
    Round --> Safety["SafetyRules"]
    Round --> Store["BlockStore and BlockTree"]
    Round --> Network["Consensus Network"]
    Store --> Pipeline["Execution Pipeline"]
    QS --> Payload["PayloadManager"]
    Payload --> Round
    Pipeline --> Execution["Execution and State Sync"]
    Pipeline --> ObserverPub["Consensus Publisher"]
    ObserverPub --> Observer["Consensus Observer"]
    Epoch --> Dag["DAG Mode"]
    Dag --> Pipeline
```

## 推荐阅读顺序

1. 先读 [总体架构](02-overview.md)，确认 `ConsensusProvider`、`EpochManager`、`RoundManager`、`BlockStore`、`PipelineBuilder` 的职责分界。
2. 再读 [关键数据结构](05-data-structures.md)，掌握 `Block`、`Vote`、`QuorumCert`、`SyncInfo`、`WrappedLedgerInfo`、`Payload` 的字段语义。
3. 然后读 [核心协议流程](03-protocol-flow.md) 和 [安全规则](04-safety-rules.md)，把协议动作和本地签名约束对应起来。
4. 接着读 [存储与恢复](06-storage-recovery.md)，理解重启、缺块、state sync 和 ordered/committed root。
5. 如果关注性能与延迟，读 [Pipeline 与 Quorum Store](07-pipeline-quorum-store.md)。
6. 如果关注替代共识路径，读 [DAG 共识](08-dag.md)。
7. 如果关注加密交易和链上随机数，读 [随机数与 DKG](09-randomness-dkg.md)。
8. 最后读 [网络、同步与 Observer](10-network-sync-observer.md) 和 [测试与调试](11-tests-debugging.md)。
9. 如果需要更深入的协议原理讲解，读 [DAG 共识技术原理深入分析](12-dag-consensus-principles.md) 和 [AptosBFT 共识技术原理深入分析](13-bft-consensus-principles.md)。
10. 如果需要把 Aptos Labs research 相关文章和当前源码联系起来，读 [Aptos 共识相关文章深入分析](14-related-research-analysis.md)。
11. 如果希望先建立通用 BFT 理论基础（拜占庭将军问题、PBFT、HotStuff、Quorum 原理、安全性/活性证明骨架），再进入 AptosBFT 实现细节，先读 [BFT 共识原理基础](15-bft-fundamentals.md)。

## 源码总览

| 目录或文件 | 职责 |
|---|---|
| `consensus/README.md` | 协议层说明，覆盖 AptosBFT、2-chain commit、order votes、optimistic proposals、timeout 和 epoch boundary。 |
| `consensus/src/lib.rs` | crate 模块边界，暴露 `consensus_provider`、`network_interface`、`counters`、`persistent_liveness_storage`、`quorum_store`、`consensus_observer`。 |
| `consensus/src/consensus_provider.rs` | Node 启动 consensus 的组装入口，创建 execution proxy、epoch manager、网络任务、QS DB 和随机数存储。 |
| `consensus/src/epoch_manager.rs` | 跨 epoch 生命周期管理，负责 epoch proof、reconfiguration、state sync、round manager 和 DAG/QS/pipeline 启停。 |
| `consensus/src/round_manager.rs` | 单 epoch 内核心事件处理器，处理 proposal、optimistic proposal、vote、order vote、timeout、sync info。 |
| `consensus/src/liveness/` | round 推进、timeout、leader election、proposal generation、proposal status tracking。 |
| `consensus/safety-rules/src/` | 持有 validator consensus 私钥并执行签名安全规则。 |
| `consensus/consensus-types/src/` | 共识协议 wire/data 类型。 |
| `consensus/src/block_storage/` | in-memory block tree、QC/TC/root 管理、缺块同步和 execution pool window。 |
| `consensus/src/pipeline/` | decoupled execution pipeline，覆盖 materialize、decrypt、prepare、execute、commit vote、pre-commit、commit ledger。 |
| `consensus/src/quorum_store/` | Narwhal 风格数据传播层，负责 batch、Proof of Store、optimistic QS、payload 拉取。 |
| `consensus/src/dag/` | DAG 共识路径，覆盖 reliable broadcast、DAG store、anchor election、order rule、state sync。 |
| `consensus/src/rand/` | WVUF randomness、DKG、secret sharing、encrypted transaction 解密 key。 |
| `consensus/src/consensus_observer/` | fullnode/VFN observer 路径，订阅 validator publisher 的 ordered blocks、payload、commit decision。 |

## 术语约定

| 英文 | 中文 | 说明 |
|---|---|---|
| epoch | 纪元 | validator set 和 on-chain consensus config 的生命周期单位。 |
| round | 轮次 | 单个 proposer 尝试提出 block 的协议单位。 |
| proposal | 提案 | leader 广播的 `Block`，普通提案携带 parent QC，optimistic proposal 携带 grandparent QC。 |
| vote | 投票 | validator 对 proposal 的签名，聚合后形成 QC。 |
| quorum certificate | 法定证书 | 2f+1 vote 聚合证明，源码类型是 `QuorumCert`。 |
| timeout certificate | 超时证书 | 2f+1 timeout 聚合证明，源码类型是 `TwoChainTimeoutCertificate`。 |
| order vote | 排序投票 | AIP-89 路径中对 QC 对应 block 的排序签名。 |
| commit proof | 提交证明 | 对 execution result 的提交签名聚合，pipeline 类型是 `CommitDecision`。 |
| payload | 载荷 | block 中交易数据或交易引用。 |
| batch | 批次 | Quorum Store 中由单个 validator 创建和传播的一组交易。 |

## 维护规则

- 新增或修正文档时只修改 `docs/consensus-deep-dive/`。
- 引用源码时使用可搜索的文件路径和结构体/函数名。
- Mermaid 图中的节点 ID 使用简单英文；复杂 Rust 语法放在 Markdown 正文或 quoted label 中。
- 协议结论必须能追溯到 `consensus/README.md`、源码或 AIP 链接。
- 测试锚点优先引用现有 unit/integration tests，不为文档任务新增代码测试。

## 验证命令

```bash
rg --files docs/consensus-deep-dive
node /home/mott/.codex/skills/mermaid-md-fixer/scripts/validate_mermaid_md.mjs docs/consensus-deep-dive
rg --files docs/consensus-deep-dive
cargo test -p aptos-consensus consensus_test
cargo test -p aptos-consensus quorum_store
cargo test -p aptos-consensus pipeline
cargo test -p aptos-consensus dag
```
