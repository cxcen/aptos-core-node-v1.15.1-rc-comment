# Consensus 测试与调试指南

## 本文目标

本文汇总 consensus 相关测试入口、常用命令、日志/metrics 观察点和调试策略。目标是让读者能按模块验证前面文档描述的协议分支，而不是只运行全量测试后等待失败。

## 源码入口

| 路径 | 覆盖范围 |
|---|---|
| `consensus/src/round_manager_tests/` | RoundManager、proposal、vote、timeout、optimistic proposal、validator txn。 |
| `consensus/safety-rules/src/tests/` | SafetyRules local/thread/process/serializer/vault 和规则套件。 |
| `consensus/src/block_storage/block_store_test.rs` | BlockStore、BlockTree、QC、prune、sync 判断。 |
| `consensus/src/liveness/round_state_test.rs`、`consensus/src/liveness/proposal_generator_test.rs` | proposer election、leader reputation、round state、proposal generator。 |
| `consensus/src/pipeline/tests/` | BufferManager、signing phase、ordering state computer、pipeline integration。 |
| `consensus/src/quorum_store/tests/` | batch generator/store/requester/proof manager/proof queue/network listener。 |
| `consensus/src/dag/tests/` | DAG driver、network、state sync、fetcher、order rule、RB handler、types、integration。 |
| `consensus/src/network_tests.rs` | consensus network API、RPC、bad messages。 |
| `consensus/src/twins/` | twins Byzantine 场景。 |
| `consensus/src/round_manager_fuzzing.rs` | fuzzing entry。 |

## 测试分层

```mermaid
flowchart TD
    Unit["unit tests"] --> Module["module behavior"]
    Module --> Protocol["protocol scenario tests"]
    Protocol --> Integration["integration tests"]
    Integration --> Twins["twins and Byzantine tests"]
    Integration --> Forge["forge and smoke tests"]
    Fuzz["fuzzing"] --> Protocol
```

## 常用命令

```bash
cargo test -p aptos-consensus consensus_test
cargo test -p aptos-consensus opt_proposal_test
cargo test -p aptos-consensus pending_votes_test
cargo test -p aptos-safety-rules
cargo test -p aptos-consensus block_store_test
cargo test -p aptos-consensus round_state_test
cargo test -p aptos-consensus pipeline
cargo test -p aptos-consensus quorum_store
cargo test -p aptos-consensus dag
cargo test -p aptos-consensus network_tests
cargo test -p aptos-consensus twins
```

按失败定位时，优先缩小到文件或测试名：

```bash
cargo test -p aptos-consensus test_opt_proposal_proposed_no_failures -- --nocapture
cargo test -p aptos-safety-rules test_order_votes_with_timeout -- --nocapture
cargo test -p aptos-consensus test_need_fetch_for_qc -- --nocapture
cargo test -p aptos-consensus test_proposal_fairness -- --nocapture
```

## 测试覆盖地图

| 主题 | 推荐测试 |
|---|---|
| happy path proposal/vote/QC | `consensus/src/round_manager_tests/consensus_test.rs` |
| optimistic proposal | `consensus/src/round_manager_tests/opt_proposal_test.rs` |
| transaction filter proposal | `consensus/src/round_manager_tests/txn_filter_proposal_test.rs` |
| validator transaction proposal | `consensus/src/round_manager_tests/vtxn_on_proposal_test.rs` |
| timeout vote aggregation | `consensus/src/pending_votes_test.rs` |
| SafetyRules order vote | `consensus/safety-rules/src/tests/suite.rs` |
| BlockStore prune and fetch | `consensus/src/block_storage/block_store_test.rs` |
| proposer election | `consensus/src/liveness/rotating_proposer_test.rs`、`round_proposer_test.rs`、`cached_proposer_election_test.rs` |
| leader reputation | `consensus/src/liveness/leader_reputation_test.rs` |
| proposal generation | `consensus/src/liveness/proposal_generator_test.rs` |
| pipeline commit flow | `consensus/src/pipeline/tests/buffer_manager_tests.rs` |
| commit vote signing | `consensus/src/pipeline/tests/signing_phase_tests.rs` |
| QS batch generation | `consensus/src/quorum_store/tests/batch_generator_test.rs` |
| QS proof queue | `consensus/src/quorum_store/tests/batch_proof_queue_test.rs` |
| QS proposal payload | `consensus/src/quorum_store/tests/proof_manager_test.rs` |
| DAG ordering | `consensus/src/dag/tests/order_rule_tests.rs` |
| DAG fetch | `consensus/src/dag/tests/fetcher_test.rs` |
| DAG state sync | `consensus/src/dag/tests/dag_state_sync_tests.rs` |
| network API | `consensus/src/network_tests.rs` |
| twins scenarios | `consensus/src/twins/basic_twins_test.rs` |

## 调试日志

Consensus 使用结构化日志和 `LogEvent`。常见观察点：

| 事件 | 位置 | 用途 |
|---|---|---|
| NewRound | `RoundManager::process_new_round_event` | 判断 round 推进来自 QC 还是 timeout。 |
| ReceiveProposal | `process_proposal_msg` | 检查 proposer、round、parent hash。 |
| ReceiveOptProposal | `process_opt_proposal_msg` | 判断 optimistic proposal 是否被缓存或 loopback。 |
| Vote | `process_verified_proposal` | 判断本地是否投票以及投给谁。 |
| BroadcastOrderVote | `broadcast_order_vote` | 判断 QC 后是否产生 order vote。 |
| ReceiveOrderVote | `process_order_vote_msg` | 判断 order vote 是否在本地范围内。 |
| FetchNodes | `dag_fetcher.rs` | 判断 DAG 缺父节点 fetch。 |
| ConsensusObserver | observer modules | 判断订阅、payload、fallback state sync。 |

运行单测时可加：

```bash
RUST_LOG=aptos_consensus=debug cargo test -p aptos-consensus test_name -- --nocapture
```

如果日志过多，优先用测试名缩小范围，而不是全包开启 debug。

## Metrics 观察点

| metrics 来源 | 观察点 |
|---|---|
| `consensus/src/counters.rs` | current round、proposal/vote/order vote、timeouts、sync info、error count。 |
| `consensus/safety-rules/src/counters.rs` | SafetyRules latency、query result、epoch、last voted round、highest timeout round、preferred round。 |
| `consensus/src/pipeline/pipeline_builder.rs`、`consensus/src/pipeline/buffer_manager.rs` counters | prepare/execute/commit latency、pre-commit、post commit、pipeline backlog。 |
| `consensus/src/quorum_store/counters.rs` | batch count、proof count、QS backpressure、inline batches、duplicates。 |
| `consensus/src/dag/observability/counters.rs` | DAG node、fetch、ordering、health。 |
| `consensus/src/consensus_observer/common/metrics.rs` | observer received/rejected messages、forwarded round、fallback。 |

## Debugging Playbooks

### Proposal 没有被投票

1. 查 `ReceiveProposal` 日志，确认 round、author、parent hash。
2. 查 proposer election，确认 author 是否是合法 proposer。
3. 查 `ensure_round_and_sync_up` 是否因 stale round 返回 false。
4. 查 payload availability，尤其 QS payload 是否缺 batch。
5. 查 SafetyRules 错误，是 epoch、last voted round、QC/TC，还是 safe_to_vote 失败。
6. 用 `consensus/src/round_manager_tests/txn_filter_proposal_test.rs` 排除本地交易过滤导致不投票。

### QC 形成但没有 order

1. 确认 on-chain config 中 order vote 是否开启。
2. 查 `broadcast_order_vote` 是否执行。
3. 查 SafetyRules 的 `highest_timeout_round`，确认没有 timeout 后 order vote。
4. 查 `process_order_vote_msg` 是否因为 round 超出窗口被忽略。
5. 查 `PendingOrderVotes` 是否收到足够 voting power。

### Pipeline 卡住

1. 判断卡在 materialize、decrypt、prepare、rand check、execute、ledger update、commit vote、pre-commit、commit ledger 哪一阶段。
2. materialize 卡住时检查 QS batch store/requester。
3. decrypt 卡住时检查 secret sharing key。
4. rand check 或 wait rand 卡住时检查 rand manager。
5. pre-commit 卡住时检查 `PreCommitStatus` 和 state sync。
6. commit ledger 卡住时检查 commit proof 是否聚合。

### Quorum Store payload 不足

1. 查 BatchGenerator 是否受 backpressure 限制。
2. 查 BatchCoordinator 是否因 size/filter 拒绝 batch。
3. 查 ProofCoordinator 是否收齐 signed batch info。
4. 查 ProofManager 的 remaining txn/proof 和 proposal fairness。
5. 查 BatchStore quota 是否拒绝或只 persisted。
6. 查 BatchRequester 是否能从 PoS signers 拉取缺失 batch。

### DAG 无法推进

1. 查 DagStore 的 lowest incomplete round 和 bitmask。
2. 查 RB handler 是否保存了本轮 certified node。
3. 查 fetcher 是否缺 parents 且 RPC fallback 全部失败。
4. 查 anchor election 是否选出 anchor。
5. 查 order rule 是否因强链接不足不提交。
6. 查 DAG state sync 是否被触发。

### Observer 落后

1. 查 active subscriptions 是否健康。
2. 查 ordered block proof 和 commit decision 是否验证失败。
3. 查 payload digest/signature 是否验证失败。
4. 查 pending block 是否等待 payload。
5. 查 observer fallback manager 是否判定 progress stalled。
6. 查 state sync fallback 是否已启动并完成。

## 文档与图表校验

本目录含多张 Mermaid 图，修改文档后运行：

```bash
node /home/mott/.codex/skills/mermaid-md-fixer/scripts/validate_mermaid_md.mjs docs/consensus-deep-dive
```

若出现 Mermaid parse error，优先检查：

- flowchart 节点 label 是否带未引用括号。
- sequenceDiagram message 是否含英文分号。
- stateDiagram label 是否含 Rust path 或尖括号。
- classDiagram 是否把复杂泛型放进 class 名称。

## 源码阅读建议

1. 从失败测试名定位对应模块。
2. 读测试 fixture 和 helper，确认 mock storage、mock execution、mock network 的行为。
3. 再读生产代码，不要先假设协议规则错误。
4. 如果失败涉及签名，优先看 SafetyRules 错误类型。
5. 如果失败涉及进度，优先看 SyncInfo、RoundState、BlockStore root。
6. 如果失败涉及性能或卡住，优先看 pipeline/QS backpressure 和 pending queues。
