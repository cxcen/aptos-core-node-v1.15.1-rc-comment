// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/**
高层并行执行逻辑实现在 `executor.rs`。并行 executor 的输入是一整个 block 的交易序列：
tx_1, tx_2, ..., tx_n；这个顺序定义了预设串行化顺序 tx_1 < tx_2 < ... < tx_n。

每笔交易可能被执行多次，第 i 次执行称为该交易的 incarnation i。当系统判断当前结果不能继续
使用、需要以递增后的 incarnation 重新执行时，该 incarnation 被视为 aborted。一个 version
由交易索引和 incarnation 组成。为了支持可能并发发生的读写，并行执行维护一个内存中的多版本
数据结构：每个内存位置都按交易保存最新写入值及其交易 version。该结构位于
`../../mvhashmap/src/lib.rs`。交易 tx 读取某个位置时，会从多版本结构中取得在预设串行化顺序
里位于 tx 之前、且索引最高的交易写入的值及其 version。例如 tx_5 可以读到 tx_3 写入的值，
即使 tx_6 也写过同一位置。如果没有更小交易写过该位置，则读取会落到底层 storage，基于
block 执行前的状态解析。

对每个 incarnation，并行执行在 `txn_last_input_output.rs` 中维护读集和写集。读集记录该
incarnation 读取过的内存位置及对应 version；写集描述该 incarnation 产生的
`(memory location, value)` 更新。incarnation 执行结束时，写集会应用到共享的多版本数据结构。
执行完成后还必须通过 validation：validation 会重新读取读集并比较观察到的 version。直观地说，
validation 成功表示该 incarnation 写入共享内存的结果仍然基于最新可见输入；validation 失败
表示该 incarnation 必须 abort。例如交易推测执行时读到 x=2，但之后 validation 观察到 x=3，
则这次执行结果不再适用，必须丢弃并重新调度该交易。

当 incarnation 因 validation 失败而 abort 时，多版本数据结构中对应写集的条目会被替换为特殊
的 ESTIMATE 标记。它表示下一次 incarnation 预计仍会写同一内存位置，用于发现潜在依赖。具体
来说，如果交易 tx_j 的 incarnation 读取到由更小交易 tx_k 写出的 ESTIMATE，它会停止并等待
条件变量；tx_k 的下一次执行完成后会唤醒该条件变量，tx_j 才继续。这样 tx_j 不会继续消费一个
很可能在未来 validation 中导致 abort 的值；如果 tx_k 的下一次 incarnation 确实写同一位置，
旧 ESTIMATE 会被覆盖，没有被覆盖的 ESTIMATE 会由下一次 incarnation 清理。

并行 executor 依赖 `scheduler.rs` 中的协作式 scheduler 在 worker 之间协调 validation 与
execution 任务。由于预设串行化顺序要求交易按索引提交，一个 incarnation validation 成功并不
代表它可以立即提交；更早交易的 abort 和重新执行仍可能让它的读集失效。因此交易 abort 时，
所有更高索引交易会被调度做重新 validation。同一个 incarnation 可能被不同线程多次、甚至并发
validation，但并行执行保证每个 version 只有第一次 abort 会成功，其余 abort 会被忽略。由于
提交顺序按交易索引递增，scheduler 会优先处理更低索引交易的 validation 和 execution 任务。

抽象来看，协作式 scheduler 维护两个有序集合：待执行 validation 的集合 V，以及待执行
execution 的集合 E。两者都是不含重复项的优先队列。初始状态下 V 为空，E 包含 block 中所有
交易的初始 incarnation。某个交易 tx 不在 E 中，表示它要么正在执行，要么最后一个 incarnation
已经完成。

每个线程重复执行 `executor.rs` 中的循环：
- 检查是否完成：如果 V 和 E 都为空，且没有其他线程正在执行任务，则返回。
- 查找下一个任务：在 V 和 E 中选择交易索引最小的 tx 并执行：
  1. Execution 任务：执行 tx 的下一次 incarnation。如果读取到 ESTIMATE，则 abort 本次执行
     并把 tx 放回 E。否则：
     (a) 如果本次写入了该交易上一轮已完成 incarnation 没写过的位置，则为所有不在 E 且未在
         执行中的交易 `>= tx` 创建 validation 任务并加入 V。
     (b) 否则只为 tx 自身创建 validation 任务并加入 V。
  2. Validation 任务：校验 tx 的最新 incarnation。成功则继续；失败则 abort：
     (a) 将失败 incarnation 写入多版本数据结构的所有值标记为 ESTIMATE。
     (b) 为所有不在 E 且未在执行中的交易 `> tx` 创建 validation 任务并加入 V。
     (c) 为 tx 创建 incarnation 递增后的 execution 任务并加入 E。

当 tx_k 读取到 tx_j（j < k）写出的 ESTIMATE 时，称 tx_k 遇到了依赖；tx_k 被视为 tx_j 的依赖，
因为它的读取依赖 tx_j 预计会写出的值。上面的抽象描述中，交易遇到依赖后会立即放回 E；实际
实现更细：tx_k 会先单独登记为 tx_j 的依赖，只有 tx_j 的下一次 incarnation 完成（依赖被解决）
后才会重新加入 E。

在 `scheduler.rs` 中，V 和 E 各自由一个原子计数器配合交易状态跟踪机制实现；交易状态说明某
笔交易是否已准备好 validation 或 execution。线程取任务时会递增两个计数器中较小的一个，直到
找到可执行任务。添加 tx 的 validation/execution 任务时，线程会更新状态，并在对应计数器大于
tx 时把它降回 tx。作为 1(b) 和 2(c) 的优化，新任务可以直接返回给调用方，而不是降低计数器。

某个 incarnation 可能写入一个此前已被更高索引交易 incarnation 读取过的位置，这就是 1(a) 中
incarnation 完成后要为更高交易创建 validation 任务的原因。validation 是乐观调度的：例如可以
并发校验 tx_j、tx_{j+1}、tx_{j+2}、tx_{j+4} 的最新 incarnation。假设 tx_j、tx_{j+1} 和
tx_{j+4} validation 成功，而 tx_{j+2} validation 失败，并行 validation 能更早发现 tx_{j+2}
的失败，代价是 tx_{j+4} 的 validation 之后需要重做。尽早发现失败并 abort incarnation 对性能
很关键，因为任何读到已 abort incarnation 写入值的 incarnation 也必须 abort，形成级联 abort。

当 incarnation 只写入同一交易上一个已完成 incarnation 写集的子集，即 1(b) 场景，并行执行只
为该 incarnation 本身调度 validation。这依赖 2(a) 的性质：abort 时上一轮 incarnation 的整个
写集都会被标记为 ESTIMATE。随后 2(b) 会乐观地为更高交易创建 validation 任务，执行这些任务的
线程可以直接通过 ESTIMATE 发现失败，而不必等待后续 incarnation 完成。
**/
mod captured_reads;
mod code_cache;
pub mod code_cache_global;
pub mod code_cache_global_manager;
mod cold_validation;
pub(crate) mod combinatorial_tests;
pub mod counters;
pub mod errors;
pub mod executor;
mod executor_utilities;
pub mod explicit_sync_wrapper;
pub mod hot_state_op_accumulator;
mod limit_processor;
mod scheduler;
mod scheduler_status;
mod scheduler_v2;
mod scheduler_wrapper;
pub mod task;
pub mod txn_commit_hook;
pub mod txn_last_input_output;
pub mod txn_provider;
pub mod types;
#[cfg(test)]
mod unit_tests;
mod value_exchange;
pub mod view;
mod worker_pool;
