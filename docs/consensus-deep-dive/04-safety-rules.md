# Safety Rules 与 BFT 安全边界

## 本文目标

本文解释 Safety Rules 在 Aptos consensus 中的安全边界：它持有 validator consensus 私钥，但调用方只能通过 `TSafetyRules` 请求签名。每个签名入口都先验证 epoch、round、QC/TC、proposal 和本地持久化状态，从而保证重启、重试、timeout 和 rolling upgrade 场景下不双签、不为冲突分支签名。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/safety-rules/src/t_safety_rules.rs` | `TSafetyRules` | SafetyRules 对外接口，定义 proposal、vote、timeout、order vote、commit vote 签名入口。 |
| `consensus/safety-rules/src/safety_rules.rs` | `SafetyRules` | 核心实现，验证 epoch、proposal、QC、LedgerInfo 并管理 signer。 |
| `consensus/safety-rules/src/safety_rules_2chain.rs` | `safe_to_vote`、`safe_for_order_vote`、`guarded_construct_and_sign_vote_two_chain` | 2-chain vote、timeout 和 order vote 规则。 |
| `consensus/safety-rules/src/consensus_state.rs` | `ConsensusState` | 对外暴露的安全状态视图。 |
| `consensus/safety-rules/src/persistent_safety_storage.rs` | `PersistentSafetyStorage` | 安全状态和私钥材料的持久化接口。 |
| `consensus/consensus-types/src/safety_data.rs` | `SafetyData` | 持久化的 epoch、last voted round、preferred round、one-chain round、highest timeout round、last vote。 |
| `consensus/src/metrics_safety_rules.rs` | `MetricsSafetyRules` | 为 SafetyRules 调用包裹 metrics。 |

## 安全规则决策流程

```mermaid
flowchart TD
    Req["signature request"] --> Signer{"signer initialized and in validator set"}
    Signer -->|no| Reject1["reject"]
    Signer -->|yes| Epoch["verify epoch"]
    Epoch --> Proposal{"request type"}
    Proposal -->|proposal| SignProposal["author matches signer and round is fresh"]
    Proposal -->|vote| Vote["verify proposal and QC or TC"]
    Proposal -->|timeout| Timeout["verify timeout and highest QC"]
    Proposal -->|order vote| Order["verify order vote proposal and QC"]
    Proposal -->|commit vote| Commit["verify ledger info transition"]
    Vote --> LastVote["update last voted round in local copy"]
    LastVote --> SafeVote{"2-chain safe to vote"}
    SafeVote -->|yes| PersistVote["sign and persist last vote"]
    SafeVote -->|no| Reject2["reject"]
    Timeout --> SafeTimeout{"safe to timeout"}
    SafeTimeout -->|yes| PersistTimeout["persist highest timeout round"]
    SafeTimeout -->|no| Reject3["reject"]
    Order --> ObserveQC["observe QC"]
    ObserveQC --> SafeOrder{"round greater than highest timeout round"}
    SafeOrder -->|yes| SignOrder["sign order vote"]
    SafeOrder -->|no| Reject4["reject"]
```

## `TSafetyRules` 接口边界

`TSafetyRules` 是调用方唯一应该依赖的接口。它暴露：

| 方法 | 输入 | 输出 | 安全含义 |
|---|---|---|---|
| `consensus_state` | 无 | `ConsensusState` | 只读状态，用于监控和调试。 |
| `initialize` | `EpochChangeProof` | 空 | 根据 epoch proof 更新 validator set 和 signer。 |
| `sign_proposal` | `BlockData` | BLS 签名 | proposer 为自己生成 proposal 签名。 |
| `sign_timeout_with_qc` | `TwoChainTimeout` 和可选 TC | BLS 签名 | timeout vote 签名，并更新 highest timeout round。 |
| `construct_and_sign_vote_two_chain` | `VoteProposal` 和可选 TC | `Vote` | 验证 proposal 后构造 ledger info 并签 vote。 |
| `construct_and_sign_order_vote` | `OrderVoteProposal` | `OrderVote` | 对已 QC 的 block 签排序投票。 |
| `sign_commit_vote` | old/new ledger info | BLS 签名 | pipeline 对 execution result 的 commit vote。 |

RoundManager 不直接持有 validator 私钥。即使 RoundManager 有 bug 反复请求签名，SafetyRules 仍通过持久化状态拒绝违反安全规则的请求。

## 持久化状态

| 字段 | 所在类型 | 作用 |
|---|---|---|
| `epoch` | `SafetyData` | 防止跨 epoch 签名。 |
| `last_voted_round` | `SafetyData` | 保证投票或 timeout round 单调递增。 |
| `preferred_round` | `SafetyData` | 记录 preferred block，用于避免为过旧分支投票。 |
| `one_chain_round` | `SafetyData` | 记录最高 1-chain 进展，2-chain 规则使用。 |
| `highest_timeout_round` | `SafetyData` | 记录已签 timeout 的最高 round，order vote 必须高于它。 |
| `last_vote` | `SafetyData` | 同 round 重试时返回旧 vote，避免生成冲突签名。 |
| waypoint | `PersistentSafetyStorage` | 约束 epoch proof 初始化边界。 |

持久化是 SafetyRules 的安全核心。`guarded_construct_and_sign_vote_two_chain` 先在本地副本上推进 `last_voted_round` 并检查规则，只有签名成功后才写回 `last_vote` 和安全状态。`guarded_sign_timeout_with_qc` 在签 timeout 后写入 `highest_timeout_round`。节点崩溃重启后仍不能遗忘已经表达过的 vote/timeout。

## 2-Chain Vote 规则

`safety_rules_2chain.rs` 中 `safe_to_vote` 接受两类情况：

1. proposal round 等于 parent QC round 的下一轮。
2. proposal round 等于 TC round 的下一轮，并且 proposal 的 QC round 不低于 TC 中最高 HQC round。

这两个条件把 happy path 和 timeout path 统一起来。没有 TC 时，leader 必须直接扩展最高 QC；有 TC 时，leader 可以从 timeout certificate 继续推进，但不能选择低于 TC 所声明最高 QC 的父证书。

## Order Vote 安全规则

Order vote 的安全边界比普通 vote 更直接：`safe_for_order_vote` 要求 block round 高于 `highest_timeout_round`。原因是 validator 如果已经在某个 round 签了 timeout，就表达了“该 round 未能安全完成”的观点；同一 round 或更旧 round 再签 order vote 会破坏不同分支之间的排序唯一性。

这个规则对应 `consensus/README.md` 中的 AIP-89 order vote safety 描述：order vote 可以减少 happy path 网络跳数，但必须受 timeout 状态约束。

## SafetyRules 运行模式

| 文件 | 模式 | 用途 |
|---|---|---|
| `consensus/safety-rules/src/local_client.rs` | local client | consensus 进程内直接调用。 |
| `consensus/safety-rules/src/thread.rs` | thread mode | 单独线程运行 SafetyRules，减少调用方直接访问实现。 |
| `consensus/safety-rules/src/process.rs` | process mode | 独立进程运行 SafetyRules。 |
| `consensus/safety-rules/src/remote_service.rs` | remote service | 网络或 IPC 服务侧封装。 |
| `consensus/safety-rules/src/serializer.rs` | serializer client/service | 将请求和响应序列化，供 remote/thread/process 模式复用。 |

无论运行模式如何，调用方看到的都是 `TSafetyRules`。这使得生产部署可以把私钥隔离到单独进程或服务，同时测试可以用 local/thread 模式覆盖同一套逻辑。

## 关键状态与 metrics

`consensus/safety-rules/src/counters.rs` 暴露的 gauge 包括 epoch、last voted round、highest timeout round、preferred round、waypoint version。`MetricsSafetyRules` 包装每次调用的 latency 和结果计数，让运行时可以观察签名路径是否频繁失败、是否卡在旧 epoch、是否持续拒绝 order vote。

## 异常路径

- **未初始化 signer**：任何签名入口都会提前失败，避免未进入 validator set 的节点参与签名。
- **bad epoch**：请求 epoch 与 SafetyRules 当前 epoch 不一致时拒绝。
- **重复 vote**：如果同 round 已有 `last_vote`，返回旧 vote，而不是重新签一个潜在冲突 vote。
- **旧 round proposal**：`sign_proposal` 和 vote path 都要求 round 高于或符合本地持久化状态。
- **invalid QC/TC**：SafetyRules 使用当前 epoch verifier 验证证书签名。
- **timeout 后 order vote**：`highest_timeout_round` 阻止同 round 或更旧 round 的排序签名。
- **commit vote ledger info 不匹配**：commit vote path 验证 old/new ledger info，避免对错误执行结果签名。

## 测试锚点

| 测试文件 | 关键测试 |
|---|---|
| `consensus/safety-rules/src/tests/suite.rs` | `test_order_votes_correct_execution`、`test_order_votes_with_timeout`、`test_2chain_rules`、`test_2chain_timeout`、`test_sign_commit_vote`。 |
| `consensus/safety-rules/src/tests/local.rs` | local mode client。 |
| `consensus/safety-rules/src/tests/thread.rs` | thread mode client。 |
| `consensus/safety-rules/src/tests/serializer.rs` | serializer request/response。 |
| `consensus/safety-rules/src/tests/networking.rs` | reconnect behavior。 |
| `consensus/src/round_manager_tests/opt_proposal_test.rs` | optimistic proposal 下 SafetyRules 与 round manager 的交互。 |

## 源码阅读建议

1. 先读 `t_safety_rules.rs`，建立接口视图。
2. 读 `safety_data.rs` 和 `consensus_state.rs`，理解持久化状态。
3. 读 `safety_rules_2chain.rs`，聚焦 vote、timeout、order vote 的规则。
4. 读 `safety_rules.rs`，看 epoch 初始化、proposal 验证和 commit vote。
5. 读 `tests/suite.rs`，把每条安全规则和测试场景对应起来。
