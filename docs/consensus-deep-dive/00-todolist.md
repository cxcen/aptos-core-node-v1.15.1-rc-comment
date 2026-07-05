# Aptos Consensus 中文深度文档 TODO

> 目标：重新深入梳理 `consensus/` 各个模块和关键流程，在 `docs/consensus-deep-dive/` 新目录下产出一组可维护、可审校、带必要 Mermaid 图的中文 Markdown 技术文档。
>
> 日期：2026-07-05
>
> 范围：以当前仓库源码为准，重点覆盖 `consensus/README.md`、`consensus/consensus-types/`、`consensus/safety-rules/`、`consensus/src/` 以及相关测试。不得覆盖或修改现有 `docs/consensus-*.md` 文档。

> 状态说明：本文保留为最初的执行计划和验收清单，复盘时用于查看原始范围。当前完成状态以 [01-index.md](01-index.md) 的文档地图和目录内实际文件为准；下方未勾选项不表示对应文档缺失。

## 0. 输出目录约束

- [ ] 所有新文档都写入 `docs/consensus-deep-dive/`。
- [ ] 现有 `docs/consensus-*.md` 只作为历史草稿和参考资料读取，不在本轮任务中覆盖。
- [ ] 新目录内使用数字前缀固定阅读顺序，避免与旧文档同名。
- [ ] 如需引用旧文档，只通过 Markdown 链接引用，不迁移、不删除、不改写旧文件。

## 1. 产出物清单

- [ ] 生成 `docs/consensus-deep-dive/01-index.md`
  - 作为总索引，列出推荐阅读顺序、文档依赖关系、源码对应关系和协议版本说明。
- [ ] 生成 `docs/consensus-deep-dive/02-overview.md`
  - 覆盖总体架构、入口组件、Actor/Channel 模型、Epoch 生命周期和模块边界。
- [ ] 生成 `docs/consensus-deep-dive/03-protocol-flow.md`
  - 覆盖 round lifecycle、proposal、optimistic proposal、vote、QC、order vote、commit、timeout/view-change。
- [ ] 生成 `docs/consensus-deep-dive/04-safety-rules.md`
  - 覆盖 `SafetyRules`、`TSafetyRules`、2-chain 安全规则、order vote 安全规则、持久化 safety data。
- [ ] 生成 `docs/consensus-deep-dive/05-data-structures.md`
  - 覆盖 `Block`、`Vote`、`QuorumCert`、`SyncInfo`、`Timeout`、`LedgerInfo`、payload 与 Proof of Store。
- [ ] 生成 `docs/consensus-deep-dive/06-storage-recovery.md`
  - 覆盖 `BlockStore`、`BlockTree`、`PendingVotes`、`PendingOrderVotes`、`PersistentLivenessStorage`、`RecoveryManager`。
- [ ] 生成 `docs/consensus-deep-dive/07-pipeline-quorum-store.md`
  - 覆盖 Zaptos pipeline、BufferManager、execution/certification/commit、Quorum Store、Optimistic QS、backpressure。
- [ ] 生成 `docs/consensus-deep-dive/08-dag.md`
  - 覆盖 DAG mode、DAG store、bootstrap、driver、handler、fetcher、anchor election、order rule。
- [ ] 生成 `docs/consensus-deep-dive/09-randomness-dkg.md`
  - 覆盖 `rand/dkg`、secret sharing、randomness generation、加密交易和 pipeline 的等待随机数路径。
- [ ] 生成 `docs/consensus-deep-dive/10-network-sync-observer.md`
  - 覆盖 `network.rs`、`network_interface.rs`、block retrieval、state sync、consensus observer publisher/observer/network。
- [ ] 生成 `docs/consensus-deep-dive/11-tests-debugging.md`
  - 覆盖关键测试入口、仿真测试、twins、fuzzing、常用调试日志和 metrics。

## 2. 源码调研 TODO

- [ ] 阅读并摘录 `consensus/README.md`
  - 记录 AptosBFT 当前协议特性：2-chain commit、order votes、optimistic proposals、timeout certificate、epoch boundary。
- [ ] 梳理 `consensus/src/lib.rs`
  - 确认 crate 对外模块、feature gate、测试模块和公开接口。
- [ ] 梳理 `consensus/src/consensus_provider.rs`
  - 确认 consensus 与 node runtime、state sync、mempool、execution 的装配关系。
- [ ] 梳理 `consensus/src/epoch_manager.rs`
  - 记录 epoch 启动、reconfiguration、network task、round manager、pipeline 和 quorum store 的初始化顺序。
- [ ] 梳理 `consensus/src/round_manager.rs`
  - 记录主事件循环、proposal/vote/order vote/timeout 的入口函数和状态更新路径。
- [ ] 梳理 `consensus/src/network.rs` 与 `consensus/src/network_interface.rs`
  - 记录共识消息类型、RPC/direct-send 路由、验证边界和错误处理。
- [ ] 梳理 `consensus/src/liveness/`
  - 记录 `RoundState`、leader election、proposal generator、proposal status tracker、backpressure 对提案的影响。
- [ ] 梳理 `consensus/safety-rules/src/`
  - 记录 safety rule 的接口、local/remote/process/thread 模式、persistent storage 和 metrics 包装。
- [ ] 梳理 `consensus/src/block_storage/`
  - 记录 block tree、block store、sync manager、execution pool、pending block 管理。
- [ ] 梳理 `consensus/src/pending_votes.rs` 与 `consensus/src/pending_order_votes.rs`
  - 记录 vote aggregation、QC/TC 形成、order vote aggregation、重复投票处理。
- [ ] 梳理 `consensus/consensus-types/src/`
  - 记录核心消息和数据结构的字段语义、构造函数、签名验证逻辑和序列化边界。
- [ ] 梳理 `consensus/src/payload_client/` 与 `consensus/src/payload_manager/`
  - 记录 direct mempool、quorum store、mixed payload 路径，以及 proposal payload 的转换。
- [ ] 梳理 `consensus/src/quorum_store/`
  - 记录 batch generator、batch coordinator、proof coordinator、proof manager、batch store、requester 和 DB schema。
- [ ] 梳理 `consensus/src/pipeline/`
  - 记录 pipeline builder、buffer manager、各 phase 依赖、commit reliable broadcast、reset/state sync。
- [ ] 梳理 `consensus/src/dag/`
  - 记录 DAG bootstrap、driver、network、fetcher、handler、store、state sync、anchor election 和 order rule。
- [ ] 梳理 `consensus/src/rand/`
  - 记录 DKG、secret sharing、randomness aggregation 和执行阶段等待随机数的交互。
- [ ] 梳理 `consensus/src/consensus_observer/`
  - 记录 publisher、observer、network、common types，以及 validator/fullnode 观察路径。
- [ ] 梳理 `consensus/src/round_manager_tests/`、`consensus/src/pipeline/tests/`、`consensus/src/quorum_store/tests/`、`consensus/src/dag/tests/`
  - 记录每类测试覆盖的协议分支和可作为文档例子的测试名称。

## 3. Mermaid 图清单

- [ ] 总体架构图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/02-overview.md`
  - 内容：Network、EpochManager、RoundManager、BlockStore、SafetyRules、RoundState、Pipeline、QuorumStore、StateComputer。
- [ ] Epoch 启动与重配置时序图
  - 类型：`sequenceDiagram`
  - 放置：`docs/consensus-deep-dive/02-overview.md`
  - 内容：ConsensusProvider、EpochManager、Network、RoundManager、Pipeline、StateSync。
- [ ] Happy path 共识时序图
  - 类型：`sequenceDiagram`
  - 放置：`docs/consensus-deep-dive/03-protocol-flow.md`
  - 内容：leader proposal、validator vote、QC、order vote、WrappedLedgerInfo、commit。
- [ ] Optimistic proposal 缓冲与转正流程图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/03-protocol-flow.md`
  - 内容：收到 `OptProposalMsg`、等待 parent QC、转换 `ProposalMsg`、执行 safety check。
- [ ] Timeout 与 TC/view-change 状态机
  - 类型：`stateDiagram-v2`
  - 放置：`docs/consensus-deep-dive/03-protocol-flow.md`
  - 内容：NewRound、Timeout、f+1 timeout 加速、2f+1 TC、进入下一轮。
- [ ] Safety rules 决策流程图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/04-safety-rules.md`
  - 内容：proposal validation、preferred round、last voted round、highest timeout round、vote/order vote。
- [ ] Block/QC/Vote/LedgerInfo 关系图
  - 类型：`classDiagram`
  - 放置：`docs/consensus-deep-dive/05-data-structures.md`
  - 内容：核心类型关系和引用方向。
- [ ] BlockStore 与 BlockTree 状态流图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/06-storage-recovery.md`
  - 内容：insert block、execute、QC update、commit、prune、sync missing blocks。
- [ ] Pipeline 阶段依赖图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/07-pipeline-quorum-store.md`
  - 内容：materialize、decrypt、prepare、execute、ledger update、commit vote、pre-commit、commit ledger、post commit。
- [ ] Quorum Store batch 生命周期图
  - 类型：`sequenceDiagram`
  - 放置：`docs/consensus-deep-dive/07-pipeline-quorum-store.md`
  - 内容：BatchGenerator、BatchCoordinator、ProofCoordinator、ProofManager、ProposalGenerator、BatchRequester。
- [ ] DAG 共识模块图
  - 类型：`flowchart`
  - 放置：`docs/consensus-deep-dive/08-dag.md`
  - 内容：DAG driver、DAG store、network、fetcher、RB handler、anchor election、order rule、adapter。
- [ ] DKG 与 randomness 交互图
  - 类型：`sequenceDiagram`
  - 放置：`docs/consensus-deep-dive/09-randomness-dkg.md`
  - 内容：DKG setup、share distribution、randomness request、rand delivery、pipeline execution wait。
- [ ] Consensus observer 发布路径图
  - 类型：`sequenceDiagram`
  - 放置：`docs/consensus-deep-dive/10-network-sync-observer.md`
  - 内容：validator pipeline、publisher、observer network、observer、state sync fallback。

## 4. 文档编写顺序

- [ ] 第 1 步：先完成 `01-index.md`
  - 明确文档地图、阅读顺序和源码覆盖范围。
- [ ] 第 2 步：完成 `02-overview.md`
  - 建立全局架构和模块边界，后续专题文档都引用这篇。
- [ ] 第 3 步：完成 `05-data-structures.md`
  - 先统一术语和核心类型，避免后续流程文档重复解释。
- [ ] 第 4 步：完成 `03-protocol-flow.md`
  - 串联提案、投票、QC、order vote、commit、timeout。
- [ ] 第 5 步：完成 `04-safety-rules.md`
  - 将协议流程中的安全决策单独展开，并标注持久化状态。
- [ ] 第 6 步：完成 `06-storage-recovery.md`
  - 解释 block tree、pending votes、recovery 和 state sync 交互。
- [ ] 第 7 步：完成 `07-pipeline-quorum-store.md`
  - 解释交易数据传播和 ordered block 之后的执行/认证/提交路径。
- [ ] 第 8 步：完成 `08-dag.md`
  - 单独说明 DAG 模式与传统 round-based 路径的差异。
- [ ] 第 9 步：完成 `09-randomness-dkg.md`
  - 单独说明随机数和加密交易对 pipeline 的影响。
- [ ] 第 10 步：完成 `10-network-sync-observer.md`
  - 补全网络、同步、observer、落后恢复路径。
- [ ] 第 11 步：完成 `11-tests-debugging.md`
  - 汇总测试命令、关键测试案例、日志和 metrics。
- [ ] 第 12 步：统一校对全套文档
  - 检查链接、术语、图表语法、源码路径、重复内容和过时描述。

## 5. 每篇文档的固定结构

- [ ] 开头提供“本文目标”
  - 说明读者读完后应理解的模块或流程。
- [ ] 提供“源码入口”
  - 用表格列出核心文件、关键结构体/函数、职责。
- [ ] 提供“核心流程”
  - 用步骤和 Mermaid 图描述主要路径。
- [ ] 提供“关键状态”
  - 说明内存状态、持久化状态、跨任务 channel、metrics/counters。
- [ ] 提供“异常路径”
  - 覆盖 timeout、missing block、state sync、epoch end、network error、backpressure。
- [ ] 提供“测试锚点”
  - 列出可验证该文档内容的测试文件或测试名称。
- [ ] 提供“源码阅读建议”
  - 给出从入口函数到子模块的推荐阅读顺序。

## 6. 质量验收标准

- [ ] 每篇文档至少引用 5 个具体源码文件路径。
- [ ] 每个关键流程至少有 1 张 Mermaid 图或 1 个清晰步骤表。
- [ ] 所有 Mermaid 图使用 GitHub Markdown 可渲染语法。
- [ ] 所有图中的节点名称避免包含复杂 Rust 泛型、生命周期或未转义尖括号。
- [ ] 所有源码路径都能在当前仓库中找到。
- [ ] 所有协议结论都能追溯到源码、`consensus/README.md` 或 Aptos AIP 链接。
- [ ] 禁止留下不可验收的占位语句；所有未完成工作都必须以可勾选任务呈现。
- [ ] 中文术语保持一致：提案、投票、法定证书、超时证书、排序投票、提交证明、纪元、轮次、载荷、批次。
- [ ] 文档之间互相链接，索引页可作为唯一入口。
- [ ] 重新检查现有未跟踪的 `docs/consensus-*.md`，仅记录参考价值和差异，不覆盖、不删除、不合并旧文件。

## 7. 建议执行命令

```bash
rg --files consensus
rg --files docs/consensus-deep-dive
cargo test -p aptos-consensus consensus_test
cargo test -p aptos-consensus quorum_store
cargo test -p aptos-consensus pipeline
cargo test -p aptos-consensus dag
```

## 8. 工作流总览

```mermaid
flowchart TD
    A["确认现有 consensus 文档与源码范围"] --> B["梳理模块入口和关键类型"]
    B --> C["先写索引、总览、数据结构"]
    C --> D["写核心协议流程和安全规则"]
    D --> E["写存储恢复、pipeline、quorum store"]
    E --> F["写 DAG、randomness、network、observer"]
    F --> G["补测试与调试文档"]
    G --> H["统一校对链接、术语、Mermaid 图和源码路径"]
```
