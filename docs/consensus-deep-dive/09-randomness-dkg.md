# 随机数、DKG 与 Secret Sharing

## 本文目标

本文解释 Aptos consensus 中的随机数和加密交易支持：DKG 生成下一 epoch 的随机数密钥材料，`rand_gen` 使用 WVUF 生成 per-block randomness，`secret_sharing` 为 encrypted transactions 传播解密 key share，pipeline 在执行前等待 randomness 或 secret shared key。重点是这些子协议如何与 round、block、epoch、pipeline 绑定，避免跨 round 重放和 rolling deployment 分歧。

## 源码入口

| 文件 | 关键结构或函数 | 职责 |
|---|---|---|
| `consensus/src/rand/mod.rs` | module declarations | `dkg`、`rand_gen`、`secret_sharing` 子协议入口。 |
| `consensus/src/rand/dkg/mod.rs` | DKG module | 分布式密钥生成入口。 |
| `consensus/src/rand/rand_gen/rand_manager.rs` | randomness manager | 管理 randomness share、聚合和 block 解锁。 |
| `consensus/src/rand/rand_gen/block_queue.rs` | block queue | 等待 randomness 的 block 队列。 |
| `consensus/src/rand/rand_gen/rand_store.rs` | randomness store | randomness share/aug data 状态。 |
| `consensus/src/rand/rand_gen/network_messages.rs` | network messages | randomness 子协议网络消息。 |
| `consensus/src/rand/secret_sharing/secret_share_manager.rs` | secret share manager | 管理 encrypted transaction 解密 key share。 |
| `consensus/src/rand/secret_sharing/secret_share_store.rs` | secret share store | key share 聚合状态。 |
| `consensus/src/rand/secret_sharing/verifier.rs` | verifier | 验证 secret share。 |
| `types/src/randomness.rs` | `RandMetadata`、`FullRandMetadata`、`Randomness`、`RandKeys` | 链上/共识随机数类型。 |
| `consensus/src/pipeline/pipeline_builder.rs` | `rand_txns_check`、`wait_for_rand`、`decrypt_encrypted_txns` | pipeline 与 randomness/secret sharing 的交互点。 |

## DKG 与 Randomness 交互

```mermaid
sequenceDiagram
    participant Epoch as Epoch N
    participant DKG as DKG
    participant Store as Rand Store
    participant RM as Rand Manager
    participant Pipe as Pipeline
    participant Exec as Execution

    Epoch->>DKG: run distributed key generation
    DKG->>Store: persist key shares for next epoch
    Epoch->>RM: start with RandKeys
    Pipe->>Pipe: detect randomness transaction
    Pipe->>RM: wait for randomness for epoch and round
    RM->>RM: collect and verify proof shares
    RM-->>Pipe: deliver Randomness
    Pipe->>Exec: execute block with randomness
```

`types/src/randomness.rs` 明确区分两类 metadata：

| 类型 | 作用 |
|---|---|
| `RandMetadata` | 只包含 epoch 和 round，是签名/证明使用的最小 metadata。 |
| `FullRandMetadata` | 额外携带 block id 和 timestamp，用于调用方关联上下文，但不进入签名 metadata。 |
| `Randomness` | 已生成的 randomness bytes 和 metadata。 |
| `RandKeys` | 当前 validator 持有的 augmented secret/public key share、公钥 share 和 certified APKs。 |

这种设计的安全点是：随机数证明必须绑定 `(epoch, round)`，防止跨 round 重放；block id/timestamp 只是上下文，不改变签名域。

## Pipeline 中的随机数等待

Pipeline 在 `PipelineBuilder::build_internal` 中创建两段 randomness 相关 future：

1. `rand_txns_check`：在 prepare 完成且父 block execute 完成后，读取父状态视图，扫描交易是否使用 randomness annotation。
2. `wait_for_rand`：如果 block 需要 randomness，则等待 `rand_rx` 传入 randomness；否则直接通过。

父 execute 完成后再做 randomness check 是必要的，因为 Move module metadata 来自父状态。如果滚动部署阶段关闭 rand check，源码会把所有 block 视为需要 randomness，使新旧版本节点在“是否等待 randomness”的行为上保持一致。

```mermaid
flowchart TD
    Prepare["prepare transactions"] --> Check["scan randomness metadata"]
    Parent["parent execute done"] --> Check
    Check --> Need{"block needs randomness"}
    Need -->|no| Execute["execute immediately"]
    Need -->|yes| Wait["wait for randomness signal"]
    Rand["RandManager delivers randomness"] --> Wait
    Wait --> Execute
```

## Secret Sharing 与加密交易

Encrypted transactions 需要另一路 secret sharing 子协议。Pipeline 的 `decrypt_encrypted_txns` 阶段在 materialize 后运行，输入包括：

- materialized transactions。
- local author。
- secret share config。
- derived self key share channel。
- secret shared key receiver。
- observer mode 标志。
- `PipelinedBlock` 中保存 decrypted transactions 的 cell。

`secret_sharing` 模块负责传播和验证 key shares；聚合出 secret shared key 后，pipeline 才能把 encrypted transactions 解密为常规交易并进入 prepare。

## 与 Quorum Store Batch V2 的关系

Quorum Store Batch V2 支持 `BatchKind` 区分 normal 和 encrypted transactions。BatchGenerator 会按配置把 encrypted transactions 分离到对应 batch kind；ProofManager 的 V2 payload 保留 `BatchInfoExt`，使 pipeline materialize/decrypt 阶段知道交易类别。没有 Batch V2 时，测试覆盖 encrypted transactions 被过滤或按兼容路径处理。

## 关键状态

| 状态 | 位置 | 作用 |
|---|---|---|
| DKG transcript / key shares | `rand/dkg` 和 storage | 生成下一 epoch randomness key material。 |
| `RandKeys` | `types/src/randomness.rs` | 当前 epoch randomness share 生成和验证材料。 |
| block queue | `rand_gen/block_queue.rs`、`secret_sharing/block_queue.rs` | 保存等待 randomness 或 key share 的 blocks。 |
| reliable broadcast state | `rand_gen/reliable_broadcast_state.rs`、`secret_sharing/reliable_broadcast_state.rs` | 子协议广播和签收状态。 |
| `PipelinedBlock::randomness` | `consensus/consensus-types/src/pipelined_block.rs` | block execution 可读取的 randomness。 |
| `PipelinedBlock::secret_shared_key` | `consensus/consensus-types/src/pipelined_block.rs` | block decryption 使用的 key。 |

## 异常路径

- **randomness share 不足**：block 保持等待，execute 阶段不推进。
- **randomness metadata 不匹配**：epoch/round 验证失败，应拒绝 share 或 randomness。
- **rand check 关闭**：全部 block 等待 randomness，牺牲延迟换 rolling deployment 一致性。
- **secret share 验证失败**：该 share 不进入聚合，缺失 key 时 encrypted block 不能解密。
- **observer 路径**：observer 不参与投票，但要接收 ordered block V2 或 payload，按 validator pipeline 一致逻辑解密和执行。
- **epoch 切换**：DKG 产物属于特定 epoch，旧 epoch key material 不应跨 epoch 复用。

## 测试锚点

| 测试文件 | 覆盖点 |
|---|---|
| `consensus/src/round_manager_tests/vtxn_on_proposal_test.rs` | DKG result handling 和 validator transaction proposal。 |
| `consensus/src/rand/rand_gen/test_utils.rs` | randomness 测试工具。 |
| `consensus/src/rand/secret_sharing/test_utils.rs` | secret sharing 测试工具。 |
| `consensus/src/quorum_store/tests/batch_generator_test.rs` | encrypted transactions with batch v2、filtered without batch v2、gas buckets、only encrypted transactions。 |
| `consensus/src/pipeline/tests/phase_tester.rs` | pipeline phase 测试工具，可用于 randomness/decryption future。 |
| `consensus/src/pipeline/tests/integration_tests.rs` | pipeline 集成入口。 |

## 源码阅读建议

1. 从 `types/src/randomness.rs` 理解 metadata 和 key types。
2. 读 `consensus/src/rand/mod.rs`，确认 DKG、rand_gen、secret_sharing 三个子协议边界。
3. 读 `rand_gen/rand_manager.rs` 和 `rand_gen/block_queue.rs`。
4. 读 `secret_sharing/secret_share_manager.rs`、`secret_share_store.rs`、`verifier.rs`。
5. 回到 `pipeline_builder.rs` 的 `rand_txns_check`、`wait_for_rand`、`decrypt_encrypted_txns`，把子协议输出和执行阻塞点对应起来。
