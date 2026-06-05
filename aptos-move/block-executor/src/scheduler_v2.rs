// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Block-STM v2 调度器。
//!
//! 本模块维护块内交易的执行队列、abort/stall 传播、顺序 commit hook、post-commit 任务以及
//! 模块发布后的冷校验要求。调用方是 Block-STM worker：worker 从 `next_task()` 拉取任务，
//! 执行 VM、处理 abort manager、运行顺序 commit hook，并把状态转移结果回报给调度器。
//!
//! 关键不变量：
//! - 交易 index 仍决定最终提交顺序；并发执行只改变“何时产生推测输出”，不改变串行语义。
//! - `ExecutionStatuses` 是单笔交易调度状态的事实来源，`SchedulerV2` 只通过它的受控 API
//!   开始执行、开始 abort、完成执行和完成 abort。
//! - `AbortedDependencies` 记录更高 index 交易曾因某笔交易输出而 abort，用于传播 stall，
//!   减少立刻重执行又再次被同一依赖 invalidation 的浪费。
//! - 模块发布读校验走 `ColdValidationRequirements` 的低频路径，因为全局代码缓存不参与普通
//!   push validation；提交前必须确认这些要求已处理或已过期。
//! - 原子字段大量使用 `Relaxed`，因为正确性同步主要由状态锁、armed lock 和 commit hook
//!   的顺序协议提供；`SeqCst` 只用于全局 halt/done 这类需要统一观察顺序的标志。

use crate::{
    cold_validation::{ColdValidationRequirements, ValidationRequirement},
    scheduler::ArmedLock,
    scheduler_status::ExecutionStatuses,
};
use aptos_infallible::Mutex;
use aptos_mvhashmap::types::{Incarnation, TxnIndex};
use aptos_types::error::{code_invariant_error, PanicError};
use concurrent_queue::{ConcurrentQueue, PopError};
use crossbeam::utils::CachePadded;
use fail::fail_point;
use move_core_types::language_storage::ModuleId;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};

// ================================ BlockSTMv2 Scheduler (`SchedulerV2`) ================================
//
// `SchedulerV2` 的主要职责：
//
// 1. **任务分发**：通过 `TaskKind` 把执行、模块冷校验、post-commit 和控制任务交给 worker。
// 2. **交易生命周期协调**：所有交易的 `PendingScheduling`、`Executing`、`Executed`、
//    abort/stall 计数和 incarnation 都由 `ExecutionStatuses` 维护，调度器只负责按顺序调用它。
// 3. **并发依赖管理**：`AbortManager` 在某笔交易完成时携带它 invalidation 的更高 index 交易集合；
//    `AbortedDependencies` 再把这些关系转化为 stall/unstall 传播，避免高 index 交易在低 index 依赖
//    尚不稳定时反复做无效重执行。
// 4. **提交顺序**：`next_to_commit_idx` 和 `CommitMarkerFlag` 保证 commit hook 仍按原始交易顺序执行。
//    `queueing_commits_lock` 只串行化 commit hook 的派发，不保护 VM 输出本身。
// 5. **执行进度控制**：`executed_once_max_idx` 确保第一次重执行要等所有更低 index 至少产生一次推测写；
//    `min_never_scheduled_idx` 给模块冷校验提供上界，因为从未调度过的交易之后会自然看到已发布模块。
// 6. **停止与完成**：`halt()` 停止继续执行新交易，但 post-commit 队列中已经产生的任务仍可被消费，
//    直到 `is_done` 发布最终完成状态。
//
// 该设计通过依赖、abort 和提交顺序的细粒度管理扩大并行度；stall 机制是性能启发式，不改变串行语义。

/// 管理某笔交易输出引起的 push invalidation，并启动依赖交易的 abort。
///
/// `AbortManager` 不是 `Sync`，它只属于正在执行某个 owner 交易的 worker。owner 交易完成后，
/// 它的写可能使更高 index 交易读取过的旧值失效；该 worker 通过 `AbortManager`：
///
/// 1. 收集需要 invalidation 的依赖交易。
/// 2. 调用 `SchedulerV2::start_abort()` 尝试启动这些交易的 abort。
/// 3. 在 `invalidated_dependencies` 中记录 abort 是否真的启动。
///
/// 执行尝试结束后，`AbortManager` 会按值移动到 `SchedulerV2::finish_execution()`。这个所有权转移
/// 保证 invalidation 结果只能被消费一次：成功启动 abort 的交易必须在 `finish_execution()` 中继续
/// 调用 `finish_abort()`，否则状态机会停在半完成位置。
pub(crate) struct AbortManager<'a> {
    owner_txn_idx: TxnIndex,
    owner_incarnation: Incarnation,
    scheduler: &'a SchedulerV2,
    // map 中的交易 index 表示 `(owner_txn_idx, owner_incarnation)` 的写使该交易的读失效。
    // 若 entry 中保存了 incarnation，说明 `start_abort()` 已成功，随后必须调用 `finish_abort()`。
    invalidated_dependencies: BTreeMap<TxnIndex, Option<Incarnation>>,
}

impl<'a> AbortManager<'a> {
    pub(crate) fn new(
        owner_txn_idx: TxnIndex,
        owner_incarnation: Incarnation,
        scheduler: &'a SchedulerV2,
    ) -> Self {
        Self {
            owner_txn_idx,
            owner_incarnation,
            scheduler,
            invalidated_dependencies: BTreeMap::new(),
        }
    }

    pub(crate) fn invalidate_dependencies(
        &mut self,
        dependencies: BTreeMap<TxnIndex, Incarnation>,
    ) -> Result<(), PanicError> {
        // 可以考虑按 incarnation 逆序遍历，以便 `invalidate()` 更容易跳过过期 abort 尝试。
        for (txn_idx, incarnation) in dependencies {
            self.invalidate(txn_idx, incarnation)?;
        }
        Ok(())
    }

    fn invalidate(
        &mut self,
        invalidated_txn_idx: TxnIndex,
        invalidated_incarnation: Incarnation,
    ) -> Result<(), PanicError> {
        if invalidated_txn_idx <= self.owner_txn_idx {
            return Err(code_invariant_error(format!(
                "Execution of version ({}, {}) may not invalidate lower version ({}, {})",
                self.owner_txn_idx,
                self.owner_incarnation,
                invalidated_txn_idx,
                invalidated_incarnation,
            )));
        }

        // 先根据本地记录决定是否需要 abort，再执行动作；分成两步是为了满足借用规则。
        let action_needed = match self.invalidated_dependencies.get(&invalidated_txn_idx) {
            None => {
                // 本 `AbortManager` 尚未处理过该交易，需要尝试 abort。
                true
            },
            Some(None) => {
                // 之前尝试过但未成功，例如目标 incarnation 已经被其他路径 abort；当前 incarnation
                // 可能更新，因此再尝试一次。
                true
            },
            Some(Some(stored_successful_abort_incarnation)) => {
                if *stored_successful_abort_incarnation < invalidated_incarnation {
                    // 同一个 `AbortManager` 已经成功 abort 了旧 incarnation，却又看到同一交易更高
                    // incarnation。这会破坏“成功 abort 后必须先被 `finish_execution()` 消费”的承诺。
                    return Err(code_invariant_error(format!(
                        "Lower incarnation {} than {} already invalidated by Abort Manager for txn version ({}, {})",
                        *stored_successful_abort_incarnation, invalidated_incarnation,
                        self.owner_txn_idx, self.owner_incarnation
                    )));
                }
                // 已经成功 abort 了相同或更新 incarnation；旧 incarnation 的读记录不保证会被立即清理，
                // 因此后续看到较旧 invalidation 时直接忽略。一个 incarnation 也可能注册多个读位置。
                false
            },
        };

        if action_needed {
            let abort_outcome: Option<Incarnation> =
                self.start_abort(invalidated_txn_idx, invalidated_incarnation)?;

            // 记录本次 abort 结果；可能插入新条目，也可能把之前的 `None` 更新成 `Some(incarnation)`。
            self.invalidated_dependencies
                .insert(invalidated_txn_idx, abort_outcome);
        }

        Ok(())
    }

    /// 通过调度器尝试启动指定交易 incarnation 的 abort。
    ///
    /// 返回值区分三种情况：
    /// - `Ok(Some(incarnation))`：该 incarnation 的 abort 已成功启动，调用方承诺稍后完成收尾。
    /// - `Ok(None)`：状态已不允许启动 abort，例如目标已被其他路径处理。
    /// - `Err(PanicError)`：`ExecutionStatuses` 检测到不变量损坏。
    fn start_abort(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<Option<Incarnation>, PanicError> {
        fail_point!("abort-manager-start-abort-none", |_| Ok(None));
        fail_point!("abort-manager-start-abort-some", |_| Ok(Some(incarnation)));
        Ok(self
            .scheduler
            .start_abort(txn_idx, incarnation)?
            .then_some(incarnation))
    }

    // 消费本 manager。返回 map 中 `Some(incarnation)` 的条目表示 `start_abort()` 已成功，
    // `finish_execution()` 必须继续调用 `finish_abort()`。
    fn take(
        self,
    ) -> (
        TxnIndex,
        Incarnation,
        BTreeMap<TxnIndex, Option<Incarnation>>,
    ) {
        (
            self.owner_txn_idx,
            self.owner_incarnation,
            self.invalidated_dependencies,
        )
    }
}

/// 记录某个 owner 交易曾经 abort 过的下游交易，并负责传播 stall 状态。
///
/// 当 owner 交易重新执行且写集变化时，读取过它旧输出的更高 index 交易可能被 abort。
/// `AbortedDependencies` 绑定到 owner index，保存这些下游交易，并在 owner 自身处于 stall 或
/// unstalled 时把信号传播给下游。
///
/// 下游集合被拆成 `not_stalled_deps` 与 `stalled_deps`，因为依赖记录可能与其他线程的 stall/unstall
/// 传播并发出现。这样可以只对尚未传播过的依赖调用 `add_stall()`，也只对已经传播过的依赖调用
/// `remove_stall()`。
///
/// 不变量：`stalled_deps` 与 `not_stalled_deps` 必须始终不相交；外层 `SchedulerV2`
/// 用每个 index 对应的 `Mutex` 保护该结构。
struct AbortedDependencies {
    is_stalled: bool,
    not_stalled_deps: BTreeSet<TxnIndex>,
    stalled_deps: BTreeSet<TxnIndex>,
}

impl AbortedDependencies {
    fn new() -> Self {
        Self {
            is_stalled: false,
            not_stalled_deps: BTreeSet::new(),
            stalled_deps: BTreeSet::new(),
        }
    }

    fn record_dependencies(&mut self, dependencies: impl Iterator<Item = TxnIndex>) {
        for dep in dependencies {
            if !self.stalled_deps.contains(&dep) {
                self.not_stalled_deps.insert(dep);
            }
        }
    }

    // 对所有尚未传播 stall 的依赖调用 `add_stall()`，并把真正发生状态变化的 index 加入传播队列。
    fn add_stall(
        &mut self,
        statuses: &ExecutionStatuses,
        stall_propagation_queue: &mut BTreeSet<usize>,
    ) -> Result<(), PanicError> {
        for idx in &self.not_stalled_deps {
            // 测试中显式检查两个集合不相交的不变量。
            #[cfg(test)]
            assert!(!self.stalled_deps.contains(idx));

            if statuses.add_stall(*idx)? {
                // 该依赖的状态变化可能继续影响它自己记录的下游依赖。
                stall_propagation_queue.insert(*idx as usize);
            }
        }

        self.stalled_deps.append(&mut self.not_stalled_deps);
        self.is_stalled = true;
        Ok(())
    }

    // 对所有已传播 stall 的依赖调用 `remove_stall()`，并把真正解除 stall 的 index 加入传播队列。
    // 若解除后的交易处于可调度状态，`ExecutionStatuses` 会通过 `ExecutionQueueManager` 重新入队。
    fn remove_stall(
        &mut self,
        statuses: &ExecutionStatuses,
        stall_propagation_queue: &mut BTreeSet<usize>,
    ) -> Result<(), PanicError> {
        for idx in &self.stalled_deps {
            // 测试中显式检查两个集合不相交的不变量。
            #[cfg(test)]
            assert!(!self.not_stalled_deps.contains(idx));

            if statuses.remove_stall(*idx)? {
                // 下游依赖也可能需要递归解除 stall。
                stall_propagation_queue.insert(*idx as usize);
            }
        }

        self.not_stalled_deps.append(&mut self.stalled_deps);
        self.is_stalled = false;
        Ok(())
    }
}

/// 管理 Block-STM v2 的执行队列和初次执行进度。
///
/// 该组件保存当前可由 worker 执行的交易 index 集合，并暴露与调度进度相关的水位。它不直接修改
/// 交易状态；交易是否真的能从队列中执行，仍由 `ExecutionStatuses::start_executing()` 在状态锁下确认。
pub(crate) struct ExecutionQueueManager {
    /// 已完成初次执行的连续前缀上界。
    ///
    /// 当该值为 `i` 时，表示 `0..i` 的交易都至少执行过一次。v2 会推迟交易 `j` 的第一次重执行，
    /// 直到 `executed_once_max_idx >= j`，确保它可以基于所有更低 index 的初始推测写做更有信息量的执行。
    /// `Relaxed` 足够：它只是调度水位，交易是否真的执行过仍通过每笔交易的状态锁确认。
    executed_once_max_idx: CachePadded<AtomicU32>,
    /// 尚未从 `execution_queue` 弹出过的最小交易 index。
    ///
    /// 这是“从未调度过”区间的下界，用于估算模块发布后需要冷校验的最大范围。
    /// `Relaxed` 只提供冷校验范围的保守上界，不发布模块或交易输出数据。
    min_never_scheduled_idx: CachePadded<AtomicU32>,
    /// 当前已调度但尚未被 worker 抢走的交易 index 集合。
    ///
    /// `BTreeSet::pop_first()` 倾向按升序分发，通常能减少冲突。TODO(BlockSTMv2)：评估更高性能的
    /// 表示方式，例如 packed ints、带锁区间或 `CachePadded<ConcurrentQueue<TxnIndex>>`。
    execution_queue: Mutex<BTreeSet<TxnIndex>>,
}

impl ExecutionQueueManager {
    pub(crate) fn new(num_txns: TxnIndex) -> Self {
        Self {
            executed_once_max_idx: CachePadded::new(AtomicU32::new(0)),
            min_never_scheduled_idx: CachePadded::new(AtomicU32::new(0)),
            execution_queue: Mutex::new((0..num_txns).collect()),
        }
    }

    fn pop_next(&self) -> Option<TxnIndex> {
        let ret = self.execution_queue.lock().pop_first();
        if let Some(idx) = ret {
            // 该水位只给冷校验选择上界；真实交易状态仍由 `ExecutionStatuses` 确认。
            self.min_never_scheduled_idx
                .fetch_max(idx + 1, Ordering::Relaxed);
        }
        ret
    }

    fn min_never_scheduled_idx(&self) -> TxnIndex {
        // 冷校验只需要保守读取从未调度区间上界，`Relaxed` 不参与模块内容或输出数据同步。
        self.min_never_scheduled_idx.load(Ordering::Relaxed)
    }

    // 必须在持有第 `txn_idx` 个交易状态锁时调用，避免队列更新与 stall 状态切换交错。
    pub(crate) fn add_to_schedule(&self, is_first_reexecution: bool, txn_idx: TxnIndex) {
        // Block-STM v2 对第一次重执行做特殊处理：必须等所有更低 index 至少执行过一次。
        // 这样可以利用它们已经产生的初始推测写来减少盲目重执行；同理，incarnation 0 不会被早停 abort。
        // `executed_once_max_idx` 的 `Relaxed` 读取只控制是否现在入队；若读到旧值，后续水位推进会再次入队。
        if !is_first_reexecution || self.executed_once_max_idx.load(Ordering::Relaxed) >= txn_idx {
            self.execution_queue.lock().insert(txn_idx);
        }
    }

    pub(crate) fn remove_from_schedule(&self, txn_idx: TxnIndex) {
        self.execution_queue.lock().remove(&txn_idx);
    }
}

// `ExecutionQueueManager` 的测试辅助接口。
impl ExecutionQueueManager {
    #[cfg(test)]
    pub(crate) fn new_for_test(executed_once_max_idx: u32) -> Self {
        Self {
            executed_once_max_idx: CachePadded::new(AtomicU32::new(executed_once_max_idx)),
            min_never_scheduled_idx: CachePadded::new(AtomicU32::new(0)),
            execution_queue: Mutex::new(BTreeSet::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_execution_queue(&self, expected_indices: &Vec<TxnIndex>) {
        let queue = self.execution_queue.lock();
        assert_eq!(queue.len(), expected_indices.len());
        for scheduled_idx in expected_indices {
            assert!(queue.contains(scheduled_idx));
        }
    }
}

/// worker 可从 `SchedulerV2` 接收的任务类型。
#[derive(PartialEq, Debug)]
pub(crate) enum TaskKind<'a> {
    /// 执行指定交易版本。incarnation 从 `0` 开始，每次 abort 后重执行都会递增。
    Execute(TxnIndex, Incarnation),
    /// 对已完成顺序 commit hook 的交易执行可并行 post-commit 收尾。
    PostCommitProcessing(TxnIndex),
    /// 对指定交易版本做模块读集冷校验，集合中是需要验证可见性的 `ModuleId`。
    ModuleValidation(TxnIndex, Incarnation, &'a BTreeSet<ModuleId>),
    /// 当前没有立即可做的任务，worker 应让出或稍后再次调用 `next_task()`。
    NextTask,
    /// 调度器已经没有更多工作，worker 可以结束。
    Done,
}

/// 单笔交易在顺序 commit hook 阶段的状态标记。
///
/// 典型生命周期为 `NotCommitted -> CommitStarted -> Committed`。该标记只追踪 commit hook
/// 与 post-commit 派发阶段，不代表 VM 输出写入多版本结构的时间点。
#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
enum CommitMarkerFlag {
    /// 初始状态：尚未派发顺序 commit hook。
    NotCommitted = 0,
    /// 已通过 `start_commit()` 派发顺序 commit hook，等待调用方执行完后调用 `end_commit()`。
    CommitStarted = 1,
    /// 顺序 commit hook 已完成；从调度器视角可派发 post-commit 任务。
    Committed = 2,
}

/// `SchedulerV2::start_commit()` 的返回结果，用于区分没有返回交易的原因。
#[derive(Debug)]
pub(crate) enum CommitResult {
    /// 有交易已经准备好进入顺序 commit hook。
    Ready(TxnIndex, Incarnation),
    /// 下一笔交易被未完成的冷校验阻塞。
    BlockedByValidation,
    /// 其他原因导致当前没有可提交交易，例如尚未执行、已停止或已完成。
    None,
}

pub(crate) struct SchedulerV2 {
    /// 块内交易总数，创建后不可变。
    num_txns: TxnIndex,
    /// 处理该调度器任务的 worker 数量，创建后不可变。
    #[allow(dead_code)]
    num_workers: u32,

    /// 每笔交易调度状态的事实来源。
    ///
    /// 内部维护当前 scheduling state、incarnation、stall 计数和依赖 shortcut 标志，并嵌入
    /// `ExecutionQueueManager` 来管理可执行队列。
    txn_statuses: ExecutionStatuses,

    /// 每个交易 index 的下游 abort 依赖集合。
    ///
    /// `aborted_dependencies[i]` 保存曾因 `i` 的写而被 abort 的 `j > i`。当 `i` 自身 stall 或
    /// 解除 stall 时，这些依赖会递归传播。每个元素由独立 `Mutex` 保护。
    aborted_dependencies: Vec<CachePadded<Mutex<AbortedDependencies>>>,

    /// 下一笔可尝试派发顺序 commit hook 的交易 index。
    ///
    /// 只在持有 `queueing_commits_lock` 的 commit 协调路径推进；原子类型用于跨 worker 读取水位。
    /// 水位读写使用 `Relaxed`，因为顺序正确性来自 commit hook 锁和 per-txn marker 协议。
    next_to_commit_idx: CachePadded<AtomicU32>,
    /// 所有交易完成 post-commit 后置为 true，表示调度器整体完成。
    is_done: CachePadded<AtomicBool>,
    /// 显式停止标记，通常由错误、截断或上层停止条件触发。
    is_halted: CachePadded<AtomicBool>,

    /// 提交前必须处理的低频冷校验要求。
    ///
    /// 典型场景是某笔交易发布模块：更高 index 交易的模块读取不走普通 push validation，
    /// 因此需要额外确认它们的 module read set 仍然有效。
    cold_validation_requirements: CachePadded<ColdValidationRequirements<ModuleId>>,

    /// 串行化顺序 commit hook 派发的 armed lock。
    ///
    /// 它只保护 `start_commit()`/`end_commit()` 所在的调度临界区，不保护 VM 输出或 post-commit 队列。
    queueing_commits_lock: CachePadded<ArmedLock>,
    /// 已提交且等待并行 post-commit 处理的交易 index 队列。
    post_commit_processing_queue: CachePadded<ConcurrentQueue<TxnIndex>>,
    /// 每笔交易的 commit hook 阶段标记。
    ///
    /// marker 只在 commit hook 协议中区分阶段，`Relaxed` 读写不发布 VM 输出；提交顺序由
    /// `queueing_commits_lock` 和 `next_to_commit_idx` 的临界区保证。
    committed_marker: Vec<CachePadded<AtomicU8>>,
}

impl SchedulerV2 {
    /// 创建新的 `SchedulerV2`。
    ///
    /// `num_txns` 和 `num_workers` 都必须大于 0；空块应在上层提前返回。构造函数只初始化调度状态，
    /// 不启动 worker，也不持有交易输入或 VM 输出。
    pub(crate) fn new(num_txns: TxnIndex, num_workers: u32) -> Self {
        assert!(num_txns > 0, "No scheduler needed for 0 transactions");
        assert!(num_workers > 0, "Scheduler requires at least 1 worker");

        Self {
            num_txns,
            num_workers,
            txn_statuses: ExecutionStatuses::new(num_txns),
            aborted_dependencies: (0..num_txns)
                .map(|_| CachePadded::new(Mutex::new(AbortedDependencies::new())))
                .collect(),
            next_to_commit_idx: CachePadded::new(AtomicU32::new(0)),
            is_done: CachePadded::new(AtomicBool::new(false)),
            is_halted: CachePadded::new(AtomicBool::new(false)),
            cold_validation_requirements: CachePadded::new(ColdValidationRequirements::new(
                num_txns,
            )),
            queueing_commits_lock: CachePadded::new(ArmedLock::new()),
            post_commit_processing_queue: CachePadded::new(ConcurrentQueue::<TxnIndex>::bounded(
                num_txns as usize,
            )),
            committed_marker: (0..num_txns)
                .map(|_| CachePadded::new(AtomicU8::new(CommitMarkerFlag::NotCommitted as u8)))
                .collect(),
        }
    }

    /// 非阻塞尝试获取顺序 commit hook 协调锁。
    ///
    /// 返回 `true` 后，worker 可以循环调用 `start_commit()` 派发顺序 commit hook；离开该临界区时必须
    /// 调用 `commit_hooks_unlock()`，以便重新 armed 或释放其他 worker。
    pub(crate) fn commit_hooks_try_lock(&self) -> bool {
        self.queueing_commits_lock.try_lock()
    }

    /// 取得下一笔可进入顺序 commit hook 的交易。
    ///
    /// # 调用约束
    ///
    /// 只能在持有 `queueing_commits_lock` 时调用。返回 `CommitResult::Ready` 后，调用方负责执行
    /// 需要串行化的 commit hook，并立即调用 `end_commit()` 完成该 index。
    ///
    /// # 状态检查
    ///
    /// 该函数要求调度器未停止、`next_to_commit_idx < num_txns`、目标交易状态为 `Executed`、
    /// 前一交易 marker 已经是 `Committed`，并且目标交易没有被未完成冷校验阻塞。通过后会把当前
    /// marker 从 `NotCommitted` 切到 `CommitStarted`，再推进 `next_to_commit_idx`。
    pub(crate) fn start_commit(&self) -> Result<CommitResult, PanicError> {
        // 正确性由 armed lock 的 Acquire/Release 边界提供；这里的 Relaxed 只读取水位。
        let next_to_commit_idx = self.next_to_commit_idx.load(Ordering::Relaxed);
        assert!(next_to_commit_idx <= self.num_txns);

        if self.is_halted() || next_to_commit_idx == self.num_txns {
            // 已停止或所有顺序 commit hook 都已派发。
            return Ok(CommitResult::None);
        }

        let incarnation = self.txn_statuses.incarnation(next_to_commit_idx);
        if self.txn_statuses.is_executed(next_to_commit_idx) {
            self.commit_marker_invariant_check(next_to_commit_idx)?;

            // 所有更低 index 已提交，当前最新 incarnation 已执行且未被 abort。如果它读取的值不正确，
            // 对应更低 index 的最后一次已提交重执行会在 `finish_execution()` 中 invalidation 并导致 abort；
            // 归纳地说，这必须发生在当前交易可提交之前。因此普通读集已安全。
            //
            // 唯一例外是未满足的冷校验：它可能还未被调度，也可能在目标交易执行中被延迟到执行结束后处理。
            // 延迟发生在状态变为 `Executed` 之前，真正校验和解除阻塞发生在之后。
            if self
                .cold_validation_requirements
                .is_commit_blocked(next_to_commit_idx, incarnation)
            {
                // 不能提交仍有未满足冷校验的交易。常见路径下该情况比 `!is_executed` 更少，因此放在后面检查。
                return Ok(CommitResult::BlockedByValidation);
            }
            // 冷校验检查可能在要求刚满足后通过；若校验失败，状态会先被 abort 并递增 incarnation，
            // 再解除阻塞。阻塞发生于持有同一 commit hook 锁的顺序路径中，因此这里重新读取 incarnation
            // 可防止旧版本继续提交。
            if incarnation != self.txn_statuses.incarnation(next_to_commit_idx) {
                return Ok(CommitResult::None);
            }

            if self
                .committed_marker
                .get(next_to_commit_idx as usize)
                .is_some_and(|marker| {
                    // marker 是 commit hook 临界区内的阶段标记；`Relaxed` 不发布交易输出。
                    marker.swap(CommitMarkerFlag::CommitStarted as u8, Ordering::Relaxed)
                        != CommitMarkerFlag::NotCommitted as u8
                })
            {
                return Err(code_invariant_error(format!(
                    "Marking {} as PENDING_COMMIT_HOOK, but previous marker != NOT_COMMITTED",
                    next_to_commit_idx
                )));
            }

            // TODO(BlockSTMv2)：`fetch_add` 即使用 Relaxed 也是 RMW 屏障。这里旧值只用于不变量检查，
            // 后续可考虑改成普通 Relaxed 写。
            let prev_idx = self.next_to_commit_idx.fetch_add(1, Ordering::Relaxed);
            if prev_idx != next_to_commit_idx {
                return Err(code_invariant_error(format!(
                    "Scheduler committing {}, stored next to commit idx = {}",
                    next_to_commit_idx, prev_idx
                )));
            }

            return Ok(CommitResult::Ready(
                next_to_commit_idx,
                self.txn_statuses.incarnation(next_to_commit_idx),
            ));
        }

        Ok(CommitResult::None)
    }

    /// 顺序 commit hook 成功执行后调用。
    ///
    /// 调用方必须刚从 `start_commit()` 获得同一个 `txn_idx`，并且仍处于 commit hook 协调临界区。
    /// 本函数把 marker 从 `CommitStarted` 切到 `Committed`，再把 index 放入 post-commit 队列。
    /// 队列容量为 `num_txns`，正常情况下 push 不应失败。
    pub(crate) fn end_commit(&self, txn_idx: TxnIndex) -> Result<(), PanicError> {
        let prev_marker = self.committed_marker[txn_idx as usize].load(Ordering::Relaxed);
        if prev_marker != CommitMarkerFlag::CommitStarted as u8 {
            return Err(code_invariant_error(format!(
                "Marking txn {} as COMMITTED, but previous marker {} != {}",
                txn_idx,
                prev_marker,
                CommitMarkerFlag::CommitStarted as u8
            )));
        }
        // Relaxed 足够：commit hook 锁串行化顺序，marker 只作为同一协议下的阶段标记。
        self.committed_marker[txn_idx as usize]
            .store(CommitMarkerFlag::Committed as u8, Ordering::Relaxed);

        if let Err(e) = self.post_commit_processing_queue.push(txn_idx) {
            return Err(code_invariant_error(format!(
                "Error adding {txn_idx} to commit queue, len {}, error: {:?}",
                self.post_commit_processing_queue.len(),
                e
            )));
        }

        Ok(())
    }

    /// 释放顺序 commit hook 协调锁。
    ///
    /// 如果下一笔交易已经执行且调度器未停止，释放前会重新 `arm()`，提示其他 worker 仍可能有 commit
    /// 工作可做；否则只解锁。
    pub(crate) fn commit_hooks_unlock(&self) {
        let next_to_commit_idx = self.next_to_commit_idx.load(Ordering::Relaxed);
        if next_to_commit_idx < self.num_txns
            && !self.is_halted()
            && self.txn_statuses.is_executed(next_to_commit_idx)
        {
            self.queueing_commits_lock.arm();
        }

        self.queueing_commits_lock.unlock();
    }

    /// 检查 post-commit 队列是否为空。
    pub(crate) fn post_commit_processing_queue_is_empty(&self) -> bool {
        self.post_commit_processing_queue.is_empty()
    }

    /// 返回尚未被初次调度的最小交易 index。
    ///
    /// 该值来自 `ExecutionQueueManager::min_never_scheduled_idx()`，用于冷校验区间上界。
    /// 如果读取值超过 `num_txns`，说明调度状态损坏并返回 `PanicError`。
    pub(crate) fn min_never_scheduled_idx(&self) -> Result<TxnIndex, PanicError> {
        let ret = self
            .txn_statuses
            .get_execution_queue_manager()
            .min_never_scheduled_idx();
        if ret > self.num_txns {
            return Err(code_invariant_error(format!(
                "min_never_scheduled_idx: {} > num_txns: {}",
                ret, self.num_txns
            )));
        }
        Ok(ret)
    }

    /// 为 worker 获取下一项任务。
    ///
    /// 优先级为：
    /// 1. 若 `is_done` 已发布，返回 `Done`。
    /// 2. 若当前 worker 是冷校验 dedicated worker，优先处理达到阈值的模块冷校验。
    /// 3. 优先消费 post-commit 队列，确保已提交交易的可并行收尾尽快完成；最后一笔 post-commit
    ///    被弹出时设置 `is_done`。
    /// 4. 若队列为空且已 halt，返回 `Done`。
    /// 5. 从执行队列弹出 index，并在 `ExecutionStatuses` 中尝试切到 `Executing`。
    /// 6. 没有任务时返回 `NextTask`。
    ///
    /// TODO：让接口显式接收 worker ID 后，可指定部分 worker 扫描高优先级任务，或提供测试专用版本。
    pub(crate) fn next_task(&self, worker_id: u32) -> Result<TaskKind<'_>, PanicError> {
        if self.is_done() {
            return Ok(TaskKind::Done);
        }

        if let Some(cold_validation_task) = self.handle_cold_validation_requirements(worker_id)? {
            return Ok(cold_validation_task);
        }

        match self.pop_post_commit_task()? {
            Some(txn_idx) => {
                return Ok(TaskKind::PostCommitProcessing(txn_idx));
            },
            None => {
                if self.is_halted() {
                    return Ok(TaskKind::Done);
                }
            },
        }

        if let Some(txn_idx) = self.txn_statuses.get_execution_queue_manager().pop_next() {
            if let Some(incarnation) = self.start_executing(txn_idx)? {
                return Ok(TaskKind::Execute(txn_idx, incarnation));
            }
        }

        Ok(TaskKind::NextTask)
    }

    /// 为 block epilogue 交易准备调度状态。
    ///
    /// 如果 `block_epilogue_idx != num_txns`，说明块已经被截断，epilogue 需要在某个前缀位置重新执行。
    /// 此时目标状态不能仍是 `Executing`：即使块已 halt，推测执行也必须先记录执行结果并通知调度器，
    /// 否则共享多版本结构中的输出无法清理。正常情况下会把状态切到可执行的新 incarnation。
    pub(crate) fn prepare_for_block_epilogue(
        &self,
        block_epilogue_idx: TxnIndex,
    ) -> Result<Incarnation, PanicError> {
        if block_epilogue_idx != self.num_txns {
            self.txn_statuses
                .prepare_for_block_epilogue(block_epilogue_idx)
        } else {
            Ok(0)
        }
    }

    /// 完成一笔交易执行并处理由其输出引起的调度后果。
    ///
    /// `abort_manager` 按值传入，表示本函数取得 invalidation 集合的唯一所有权。收尾步骤包括：
    /// 1. 消费 `AbortManager` 中的 invalidated set。
    /// 2. 对 `incarnation > 0` 的执行，记录本次成功 abort 的下游依赖，用于后续 stall 传播；
    ///    incarnation 0 的初始写可能与后续稳定写差异很大，因此不记录。
    /// 3. 对 `start_abort()` 已成功的下游交易调用 `finish_abort()`，并加入 stall 传播队列。
    /// 4. 调用 `ExecutionStatuses::finish_execution()` 完成 owner 交易自身状态转移。
    /// 5. 若 owner 已可提交，并且前一交易不再是 `NotCommitted`，则 armed commit hook 锁。
    /// 6. incarnation 0 完成后推进 `executed_once_max_idx`，释放被延迟的第一次重执行。
    /// 7. 根据状态变化递归传播 stall/unstall。
    pub(crate) fn finish_execution<'a>(
        &'a self,
        abort_manager: AbortManager<'a>,
    ) -> Result<Option<BTreeSet<ModuleId>>, PanicError> {
        let (txn_idx, incarnation, invalidated_set) = abort_manager.take();

        if txn_idx == self.num_txns {
            // `num_txns` 位置只可能是额外的 block epilogue 交易，不参与普通调度队列。
            return Ok(None);
        }

        if incarnation > 0 {
            // 只记录非初次执行的 abort 依赖，符合 v2 的 optimistic value validation 思路：
            // 初次写可能造成大量一次性 invalidation，而后续 incarnation 可能写回相同路径，此时记录
            // stall 会带来多余保守性。
            self.aborted_dependencies[txn_idx as usize]
                .lock()
                .record_dependencies(invalidated_set.keys().copied());
        }

        let mut stall_propagation_queue: BTreeSet<usize> = BTreeSet::new();
        for (txn_idx, maybe_incarnation) in invalidated_set {
            if let Some(incarnation) = maybe_incarnation {
                self.txn_statuses
                    .finish_abort(txn_idx, incarnation, false)?;
                stall_propagation_queue.insert(txn_idx as usize);
            }
        }

        let maybe_module_validation_requirements =
            self.txn_statuses.finish_execution(txn_idx, incarnation)?;
        if maybe_module_validation_requirements.is_some() {
            stall_propagation_queue.insert(txn_idx as usize);

            if txn_idx == 0
                || self.committed_marker[txn_idx as usize - 1].load(Ordering::Relaxed)
                    != CommitMarkerFlag::NotCommitted as u8
            {
                // 若前一交易 marker 仍是 `NotCommitted`，最低的这类 index 会在以下两种情况下 armed：
                // `txn_idx = 0` 的基本情形，或前一 marker 更新后由 `commit_hooks_unlock()` 检查执行状态。
                self.queueing_commits_lock.arm();
            }
        }

        if incarnation == 0 {
            self.try_increase_executed_once_max_idx(txn_idx);
        }

        // 递归处理 add/remove stall 的传播队列。
        self.propagate(stall_propagation_queue)?;

        Ok(maybe_module_validation_requirements)
    }

    /// 把调度器置为 halted 状态。
    ///
    /// 该操作使用 `SeqCst`，让所有 worker 以统一顺序观察 halt。halt 后不再分发新的执行任务；
    /// 已进入 post-commit 队列的任务仍会被消费，队列为空后 `next_task()` 返回 `Done`。
    /// 返回值表示本次调用是否真正完成了从未停止到停止的状态切换。
    pub(crate) fn halt(&self) -> bool {
        // TODO(BlockSTMv2)：支持等待 worker 后，需要在这里通知等待者。
        !self.is_halted.swap(true, Ordering::SeqCst)
    }

    /// 检查全局 halt 或指定交易 incarnation 是否已开始 abort。
    ///
    /// worker 在执行中轮询该函数以决定是否提前停止当前 incarnation。incarnation 0 即使已经被
    /// invalidation，也不会因为 abort 提前中断；它必须产生初始推测写，供后续智能调度和第一次重执行参考。
    #[inline]
    pub(crate) fn is_halted_or_aborted(&self, txn_idx: TxnIndex, incarnation: Incarnation) -> bool {
        if self.is_halted() {
            return true;
        }

        if incarnation == 0 {
            // 第 0 次执行不能因早期 abort 中断，因为系统需要它的初始输出估计，即使该输出基于已失效读。
            return false;
        }

        self.txn_statuses
            .already_started_abort(txn_idx, incarnation)
    }

    // 直接 abort 某个交易版本，不经过 `AbortManager`。
    //
    // `AbortManager` 绑定在 `finish_execution()` 的 push invalidation 主路径上；这里提供给其他
    // 需要直接访问 abort 功能的场景：
    // 1. 处理依赖时，启发式认为某交易优先级低且很可能再次失效，可直接 speculative abort。
    //    此时状态必须是 `Executing`，当前不传播 add/remove stall。TODO(BlockSTMv2)：评估是否补齐传播。
    // 2. commit 期间重执行交易，例如 delayed field invalidation，或为了把模块发布交易的部分输出应用到
    //    共享结构。调用方会自己执行下一 incarnation，因此 `start_next_incarnation = true` 会要求状态为
    //    `Executed`，并原子切到 `Executing`，绕过 `PendingScheduling`，防止 scheduler 把任务交给其他 worker。
    // 3. 模块冷校验失败也会触发 invalidation，需要直接 abort。
    pub(crate) fn direct_abort(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        start_next_incarnation: bool,
    ) -> Result<bool, PanicError> {
        if self.txn_statuses.start_abort(txn_idx, incarnation)? {
            self.txn_statuses
                .finish_abort(txn_idx, incarnation, start_next_incarnation)?;
            return Ok(true);
        }

        if start_next_incarnation {
            return Err(code_invariant_error(format!(
                "SchedulerV2: self-abort with start_next_incarnation failed for {} {}",
                txn_idx, incarnation
            )));
        }

        Ok(false)
    }

    pub(crate) fn record_validation_requirements(
        &self,
        worker_id: u32,
        txn_idx: TxnIndex,
        module_ids: BTreeSet<ModuleId>,
    ) -> Result<(), PanicError> {
        if worker_id >= self.num_workers {
            return Err(code_invariant_error(format!(
                "Worker ID {} must be less than the number of workers {}",
                worker_id, self.num_workers
            )));
        }
        if txn_idx >= self.num_txns {
            return Err(code_invariant_error(format!(
                "Txn index {} must be less than the number of transactions {}",
                txn_idx, self.num_txns
            )));
        }

        let min_never_scheduled_idx = self.min_never_scheduled_idx()?;
        if txn_idx >= min_never_scheduled_idx {
            return Err(code_invariant_error(format!(
                "Calling txn idx {} must be less than min_never_scheduled_idx {}",
                txn_idx, min_never_scheduled_idx
            )));
        }
        self.cold_validation_requirements.record_requirements(
            worker_id,
            txn_idx,
            min_never_scheduled_idx,
            module_ids,
        )
    }

    /// executor 完成某项冷校验要求后调用。
    ///
    /// `was_deferred` 表示该要求曾挂在正在执行的交易上；这种情况下完成信号走 deferred 状态数组，
    /// 否则必须紧跟一次 `get_validation_requirement_to_process()` 返回的普通处理任务。
    pub(crate) fn finish_cold_validation_requirement(
        &self,
        worker_id: u32,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        was_deferred: bool,
    ) -> Result<(), PanicError> {
        if was_deferred {
            self.cold_validation_requirements
                .deferred_requirements_completed(txn_idx, incarnation)?;
        } else {
            self.cold_validation_requirements
                .validation_requirement_processed(worker_id, txn_idx, incarnation, false)?;
        }
        Ok(())
    }
}

/// `SchedulerV2` 的内部辅助接口。
impl SchedulerV2 {
    // TODO(BlockSTMv2)：为 scheduler 层冷校验集成补充专门测试；当前主要由 cold validation 测试和
    // proptest 覆盖。
    fn handle_cold_validation_requirements(
        &self,
        worker_id: u32,
    ) -> Result<Option<TaskKind<'_>>, PanicError> {
        if !self
            .cold_validation_requirements
            .is_dedicated_worker(worker_id)
        {
            return Ok(None);
        }

        // 这里的 `next_commit` 只用于调整冷校验处理优先级；提交正确性仍由 `start_commit()` 的锁内检查保证。
        let next_commit = self.next_to_commit_idx.load(Ordering::Relaxed);
        let threshold = next_commit + self.num_workers as TxnIndex * 3 + 4;
        if let Some((
            txn_idx,
            incarnation,
            ValidationRequirement {
                requirements: modules_to_validate,
                is_deferred,
            },
        )) = self
            .cold_validation_requirements
            .get_validation_requirement_to_process(
                worker_id,
                // 冷校验处理阈值是启发式：距离最后提交 index 越近优先级越高，阈值随 worker 数量线性扩大。
                // 若某要求对应的交易 index 高于阈值，worker 先处理其他任务；如果该 incarnation 之后被 abort，
                // 对应要求会自然过期，避免浪费校验。
                threshold,
                &self.txn_statuses,
            )?
        {
            if is_deferred {
                let defer_outcome = self.txn_statuses.defer_module_validation(
                    txn_idx,
                    incarnation,
                    modules_to_validate,
                )?;

                if defer_outcome == Some(false) {
                    // defer 失败是因为 incarnation 已完成执行；让 dedicated worker 立即按普通任务处理。
                    return Ok(Some(TaskKind::ModuleValidation(
                        txn_idx,
                        incarnation,
                        modules_to_validate,
                    )));
                }

                self.cold_validation_requirements
                    .validation_requirement_processed(
                        worker_id,
                        txn_idx,
                        incarnation,
                        // 若 defer 未成功是因为要求已经过期，`validation_still_needed` 必须传 false。
                        defer_outcome == Some(true),
                    )?;
            } else {
                // 便宜检查：若目标 incarnation 已开始 abort，该冷校验要求已经过期。
                if self
                    .txn_statuses
                    .already_started_abort(txn_idx, incarnation)
                {
                    self.cold_validation_requirements
                        .validation_requirement_processed(worker_id, txn_idx, incarnation, false)?;
                } else {
                    return Ok(Some(TaskKind::ModuleValidation(
                        txn_idx,
                        incarnation,
                        modules_to_validate,
                    )));
                }
            }
        }
        Ok(None)
    }

    // 尝试提交交易前的 marker 不变量检查。调用方已持有 commit hook 锁；前一个 index 的 marker
    // 必须是 `Committed`。`NotCommitted` 表示之前推进 index 后未设置状态；`CommitStarted`
    // 表示调用方漏掉 `end_commit()`，只应出现在错误路径。
    fn commit_marker_invariant_check(
        &self,
        next_to_commit_idx: TxnIndex,
    ) -> Result<(), PanicError> {
        if next_to_commit_idx > 0 {
            let prev_committed_marker =
                self.committed_marker[next_to_commit_idx as usize - 1].load(Ordering::Relaxed);
            if prev_committed_marker != CommitMarkerFlag::Committed as u8 {
                return Err(code_invariant_error(format!(
                    "Trying to get commit hook for {}, but previous index marker {} != {} (COMMITTED)",
                    next_to_commit_idx, prev_committed_marker, CommitMarkerFlag::Committed as u8,
                )));
            };
        }
        Ok(())
    }

    fn pop_post_commit_task(&self) -> Result<Option<TxnIndex>, PanicError> {
        match self.post_commit_processing_queue.pop() {
            Ok(txn_idx) => {
                if txn_idx == self.num_txns - 1 {
                    // 最后一笔 post-commit 被领取后，所有后置任务都已分发完成。`SeqCst` 与读取端
                    // `Acquire` 配合，让 worker 以一致顺序观察完成状态。
                    self.is_done.store(true, Ordering::SeqCst);
                }
                Ok(Some(txn_idx))
            },
            Err(PopError::Empty) => Ok(None),
            Err(PopError::Closed) => {
                Err(code_invariant_error("Commit queue should never be closed"))
            },
        }
    }

    /// 通过 abort 依赖图递归传播 stall 或 unstall。
    ///
    /// 队列中保存状态可能变化的交易 index。每次弹出最小 index，先锁住它的
    /// `aborted_dependencies`，再根据 `ExecutionStatuses` 当前状态决定：
    /// - 若该交易已执行且未 stall，则对它的下游依赖传播 `remove_stall()`。
    /// - 否则传播 `add_stall()`。
    ///
    /// 每个交易只依赖更高 index，队列按升序处理，因此递归传播会终止。
    fn propagate(&self, mut stall_propagation_queue: BTreeSet<usize>) -> Result<(), PanicError> {
        // 每笔交易的依赖者总是更高 index；升序处理传播队列可避免回到更低 index 形成循环。
        while let Some(task_idx) = stall_propagation_queue.pop_first() {
            // 在依赖锁内检查状态并传播，避免依赖集合移动与状态判断错位。
            let mut aborted_deps_guard = self.aborted_dependencies[task_idx].lock();

            // 队列只保存 index，而不是 add/remove 命令；每次根据最新状态重新判断传播方向。
            // 这样可以避免非原子传播过程中合并相反命令的复杂边界。
            if self
                .txn_statuses
                .shortcut_executed_and_not_stalled(task_idx)
            {
                // 当前交易已经可作为稳定依赖，传播解除 stall。
                aborted_deps_guard
                    .remove_stall(&self.txn_statuses, &mut stall_propagation_queue)?;
            } else {
                // 当前交易尚不稳定或自身仍 stalled，传播 add stall。
                aborted_deps_guard.add_stall(&self.txn_statuses, &mut stall_propagation_queue)?;
            }
        }
        Ok(())
    }

    /// 通过 `ExecutionStatuses` 启动指定交易 incarnation 的 abort。
    ///
    /// 这里只封装状态机调用；指标和 speculative log 清理由调用链的更外层执行器负责。
    fn start_abort(&self, txn_idx: TxnIndex, incarnation: Incarnation) -> Result<bool, PanicError> {
        self.txn_statuses.start_abort(txn_idx, incarnation)
    }

    /// 通过 `ExecutionStatuses` 尝试把交易切到 `Executing`。
    ///
    /// 成功返回当前 incarnation；返回 `None` 表示该交易已不处于可执行调度状态。
    fn start_executing(&self, txn_idx: TxnIndex) -> Result<Option<Incarnation>, PanicError> {
        self.txn_statuses.start_executing(txn_idx)
    }

    /// 尝试推进 `executed_once_max_idx` 初次执行水位。
    ///
    /// 当交易 `txn_idx` 的 incarnation 0 完成时调用。如果当前水位正好等于 `txn_idx`，说明它可能补齐了
    /// 一个连续前缀；函数会向后扫描所有已经 `ever_executed` 的交易，并把被第一次重执行延迟的
    /// `pending_scheduling_and_not_stalled` 交易重新加入执行队列。
    fn try_increase_executed_once_max_idx(&self, txn_idx: TxnIndex) {
        let execution_queue_manager = self.txn_statuses.get_execution_queue_manager();
        // 同步依赖状态锁，而不是下面的 Relaxed 原子本身：
        // 1. `finish_execution(idx)` 在 idx 状态锁下写入内部状态。
        // 2. 这里检查 `executed_once_max_idx == txn_idx` 后，递增水位并在状态锁下调用 `ever_executed()`。
        // 经典 flag 原则：如果 `ever_executed()` 失败，后续完成该 index 的线程仍会看到水位等于自己。
        if execution_queue_manager
            .executed_once_max_idx
            .load(Ordering::Relaxed)
            == txn_idx
        {
            let mut idx = txn_idx;
            while idx < self.num_txns && self.txn_statuses.ever_executed(idx) {
                // 成功的 `ever_executed()` 检查持有第 idx 个状态锁，并且发生在上一轮把水位推进到 idx 之后。
                execution_queue_manager
                    .executed_once_max_idx
                    .store(idx + 1, Ordering::Relaxed);

                // 第一次重执行只有在 `executed_once_max_idx >= idx` 时才会入队。这里必须保证不会出现：
                // 我们刚把 idx 入队，随后 `add_stall()` 在状态锁下移除它，而对应 `remove_stall()` 又因为
                // 旧水位判断没有重新入队。该竞态不会发生，因为 stall/remove_stall 都必须晚于本次
                // `ever_executed()` 的状态锁，并会观察到已经推进的水位。
                //
                // TODO(BlockSTMv2)：审计是否应保持 `ever_executed` 的锁，而不是重新获取。
                if self.txn_statuses.pending_scheduling_and_not_stalled(idx) {
                    execution_queue_manager.execution_queue.lock().insert(idx);
                }

                idx += 1;
            }
        }
    }

    fn is_done(&self) -> bool {
        // 与 `pop_post_commit_task()` 中的 `SeqCst` store 配合；看到 true 后 worker 不再拉取任务。
        self.is_done.load(Ordering::Acquire)
    }

    fn is_halted(&self) -> bool {
        // 与 `halt()` 的 `SeqCst` swap 配合；看到 true 后 worker 停止分发新的执行任务。
        self.is_halted.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler_status::{ExecutionStatus, SchedulingStatus, StatusWithIncarnation};
    use claims::{assert_err, assert_none, assert_ok, assert_ok_eq, assert_some_eq};

    impl CommitResult {
        /// 如果结果是 `Ready`，返回 `(txn_idx, incarnation)`；否则返回 `None`。
        pub(crate) fn ready(self) -> Option<(TxnIndex, Incarnation)> {
            match self {
                CommitResult::Ready(txn_idx, incarnation) => Some((txn_idx, incarnation)),
                _ => None,
            }
        }
    }
    use fail::FailScenario;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::cmp::min;
    use test_case::test_case;

    // 测试辅助函数：把指定 index 之后的所有交易标记为 invalidated。
    fn invalidate_after_index(
        abort_manager: &mut AbortManager,
        invalidated_set: &mut BTreeSet<(TxnIndex, Incarnation)>,
        after_idx: TxnIndex,
    ) -> Result<(), PanicError> {
        for (invalidated_txn_idx, invalidated_incarnation) in
            invalidated_set.split_off(&(after_idx + 1, 0))
        {
            abort_manager.invalidate(invalidated_txn_idx, invalidated_incarnation)?;
        }
        Ok(())
    }

    #[test]
    fn record_aborted_dependencies() {
        let mut deps = AbortedDependencies::new();
        assert!(!deps.is_stalled);
        assert!(deps.not_stalled_deps.is_empty());
        assert!(deps.stalled_deps.is_empty());

        deps.record_dependencies([3, 5, 7].into_iter());
        assert_eq!(deps.not_stalled_deps.len(), 3);
        assert!(deps.stalled_deps.is_empty());
        deps.record_dependencies([3, 6, 7].into_iter());
        assert_eq!(deps.not_stalled_deps.len(), 4);
        assert!(deps.stalled_deps.is_empty());

        deps.stalled_deps.insert(2);
        deps.record_dependencies([1, 2, 3].into_iter());
        assert_eq!(deps.not_stalled_deps.len(), 5);
        assert_eq!(deps.stalled_deps.len(), 1);
    }

    #[test]
    fn stall_aborted_dependencies() {
        let mut stall_propagation_queue = BTreeSet::new();

        // `num_txns` 为 6。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(6), vec![
                ExecutionStatus::new(),
                ExecutionStatus::new(),
                // `txn_idx` 为 2、3、4 的状态都使用非 0 incarnation，并覆盖不同内部状态。
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    0,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        1,
                    ),
                    0,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 1),
                    0,
                ),
                // 交易 5 的状态已经处于 stalled。
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    1,
                ),
            ]);
        assert_eq!(statuses.len(), 6);
        let manager = &statuses.get_execution_queue_manager();
        let mut deps = AbortedDependencies::new();

        assert!(!deps.is_stalled);
        assert_ok!(deps.add_stall(&statuses, &mut stall_propagation_queue));
        assert!(deps.is_stalled);
        deps.not_stalled_deps.insert(0);
        // incarnation 0 不应被该路径 stall，因此返回错误。
        assert_err!(deps.add_stall(&statuses, &mut stall_propagation_queue));
        // 后续把 0 视为已 stalled，避免该错误分支影响其余断言。
        assert!(deps.stalled_deps.insert(0));
        assert!(deps.not_stalled_deps.remove(&0));

        // 当状态需要执行且 stall 成功时，交易 2 必须从执行队列移除；其他状态或失败 stall 不应移除。
        manager.execution_queue.lock().clear();
        manager.execution_queue.lock().append(&mut (2..6).collect());
        deps.not_stalled_deps.append(&mut (2..6).collect());
        assert_ok!(deps.add_stall(&statuses, &mut stall_propagation_queue));

        // 检查执行队列、传播队列以及 stalled/not_stalled 集合。
        assert_eq!(manager.execution_queue.lock().len(), 3);
        for i in 3..6 {
            assert!(manager.execution_queue.lock().contains(&i));
        }

        // 交易 5 已经 stalled，因此不会再次进入传播队列。
        assert_eq!(stall_propagation_queue.len(), 3);
        for i in 2..5 {
            assert!(stall_propagation_queue.contains(&i));
        }

        assert_eq!(deps.stalled_deps.len(), 5);
        assert_eq!(deps.not_stalled_deps.len(), 0);
        assert!(deps.stalled_deps.contains(&0)); // pre-inserted
        for i in 2..6 {
            assert!(deps.stalled_deps.contains(&i));
        }
    }

    #[test]
    fn remove_stall_aborted_dependencies() {
        let mut stall_propagation_queue = BTreeSet::new();

        // `num_txns` 为 8。
        let mut statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(6), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    0,
                ),
                ExecutionStatus::new(),
                // 接下来 3 个状态的 index 都不超过 `executed_once_max_idx`。只有 4 需要重新入执行队列，
                // 因为 2 和 3 不需要执行；三者都应进入传播队列。
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        1,
                    ),
                    1,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 1),
                    1,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    1,
                ),
                // 下面的状态 index 大于 `executed_once_max_idx`，用于测试第一次重执行的延迟行为。
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    1,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 2),
                    1,
                ),
                // `num_stalls = 2`，解除一次后仍然 stalled，因此不应加入任何队列。
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 2),
                    2,
                ),
            ]);
        let mut deps = AbortedDependencies::new();
        assert_eq!(statuses.len(), 8);

        deps.is_stalled = true;
        assert_ok!(deps.remove_stall(&statuses, &mut stall_propagation_queue));
        assert!(!deps.is_stalled);
        deps.stalled_deps.insert(0);
        // `num_stalls = 0` 时解除 stall 应失败。
        assert_err!(deps.remove_stall(&statuses, &mut stall_propagation_queue));
        *statuses.get_status_mut(0) = ExecutionStatus::new_for_test(
            StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 0),
            1,
        );
        // incarnation 0 不能走该解除路径。
        assert_err!(deps.remove_stall(&statuses, &mut stall_propagation_queue));

        let manager = &statuses.get_execution_queue_manager();
        manager.executed_once_max_idx.store(4, Ordering::Relaxed);

        // 后续忽略 index 0，把它标记成 not_stalled。
        assert!(deps.not_stalled_deps.insert(0));
        assert!(deps.stalled_deps.remove(&0));

        manager.execution_queue.lock().clear();
        deps.stalled_deps.append(&mut (2..8).collect());
        assert_ok!(deps.remove_stall(&statuses, &mut stall_propagation_queue,));

        // 检查调度队列、传播队列以及 stalled/not_stalled 集合。
        assert_eq!(manager.execution_queue.lock().len(), 2);
        for i in [4, 6].iter() {
            assert!(manager.execution_queue.lock().contains(i));
        }

        assert_eq!(stall_propagation_queue.len(), 5);
        for i in 2..7 {
            stall_propagation_queue.contains(&i);
        }

        assert_eq!(deps.stalled_deps.len(), 0);
        assert_eq!(deps.not_stalled_deps.len(), 7);
        assert!(deps.not_stalled_deps.contains(&0)); // pre-inserted
        for i in 2..8 {
            assert!(deps.not_stalled_deps.contains(&i));
        }
    }

    #[test]
    fn propagate() {
        let scheduler = SchedulerV2::new(10, 2);

        let test_indices = [0, 2, 4];
        for idx in test_indices {
            assert!(!scheduler.aborted_dependencies[idx].lock().is_stalled);
            assert!(!scheduler.txn_statuses.get_status(idx as u32).is_stalled());
        }
        scheduler.propagate(BTreeSet::from(test_indices)).unwrap();
        for idx in test_indices {
            assert!(scheduler.aborted_dependencies[idx].lock().is_stalled);
            // `propagate()` 不会修改起点自身状态，只会基于当前已更新状态向 abort 依赖传播。
            assert!(!scheduler.txn_statuses.get_status(idx as u32).is_stalled());
        }

        scheduler.aborted_dependencies[0].lock().is_stalled = false;

        // 把 4 记录为 2 的依赖，并验证解除 stall 能传播到它。
        scheduler.aborted_dependencies[2]
            .lock()
            .stalled_deps
            .insert(4);
        assert_some_eq!(scheduler.start_executing(2).unwrap(), 0);
        assert_some_eq!(scheduler.start_executing(4).unwrap(), 0);
        assert_ok!(scheduler.txn_statuses.finish_execution(2, 0));
        assert_ok!(scheduler.txn_statuses.finish_execution(4, 0));
        // 从 2 开始传播时不会对 2 自身 remove stall，但会对 4 调用 remove。
        assert_ok_eq!(scheduler.txn_statuses.add_stall(4), true);
        assert!(scheduler.txn_statuses.get_status(4).is_stalled());
        scheduler.propagate(BTreeSet::from([2])).unwrap();
        assert!(!scheduler.aborted_dependencies[2].lock().is_stalled);
        assert!(!scheduler.aborted_dependencies[4].lock().is_stalled);
        assert!(!scheduler.txn_statuses.get_status(4).is_stalled());
    }

    fn stall_and_add_dependency(
        scheduler: &SchedulerV2,
        idx: TxnIndex,
        dep_idx: TxnIndex,
        num_stalls: usize,
    ) {
        assert!(num_stalls > 0);

        assert_some_eq!(scheduler.start_executing(dep_idx).unwrap(), 0);
        assert_ok!(scheduler.finish_execution(AbortManager::new(dep_idx, 0, scheduler)));
        assert_ok_eq!(scheduler.txn_statuses.add_stall(dep_idx), true);
        assert!(scheduler.txn_statuses.get_status(dep_idx).is_stalled());
        for _ in 1..num_stalls {
            assert_ok_eq!(scheduler.txn_statuses.add_stall(dep_idx), false);
        }
        assert!(scheduler.txn_statuses.get_status(dep_idx).is_stalled());

        scheduler.aborted_dependencies[dep_idx as usize]
            .lock()
            .is_stalled = true;
        scheduler.aborted_dependencies[idx as usize]
            .lock()
            .stalled_deps
            .insert(dep_idx);
    }

    #[test]
    fn finish_execution_remove_stall() {
        let scheduler = SchedulerV2::new(10, 2);
        assert_some_eq!(scheduler.start_executing(0).unwrap(), 0);

        scheduler.aborted_dependencies[0].lock().is_stalled = true;
        stall_and_add_dependency(&scheduler, 0, 2, 1);
        stall_and_add_dependency(&scheduler, 0, 3, 2);

        assert_ok!(scheduler.finish_execution(AbortManager::new(0, 0, &scheduler)));

        assert!(!scheduler.aborted_dependencies[0].lock().is_stalled);
        assert!(!scheduler.aborted_dependencies[2].lock().is_stalled);
        assert!(scheduler.aborted_dependencies[3].lock().is_stalled);
        assert!(!scheduler.txn_statuses.get_status(0).is_stalled());
        assert!(!scheduler.txn_statuses.get_status(2).is_stalled());
        assert!(scheduler.txn_statuses.get_status(3).is_stalled());
        assert_ok_eq!(scheduler.txn_statuses.remove_stall(3), true);

        for i in 0..3 {
            assert_eq!(
                scheduler.committed_marker[i].load(Ordering::Relaxed),
                CommitMarkerFlag::NotCommitted as u8
            );
        }
        assert_eq!(scheduler.next_to_commit_idx.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_abort_manager_invalidate() {
        let scheduler = SchedulerV2::new(10, 1);
        let mut abort_manager = AbortManager::new(2, 0, &scheduler);

        // 初始状态下不应记录任何 invalidation。
        assert!(abort_manager.invalidated_dependencies.is_empty());

        let scenario = FailScenario::setup();
        assert!(fail::has_failpoints());

        // 通过 failpoint 验证低版本 invalidation 会报错，且不会调用 `start_abort()`。
        fail::cfg("abort-manager-start-abort-none", "panic").unwrap();
        assert_err!(abort_manager.invalidate(1, 0));
        assert_err!(abort_manager.invalidate(2, 0)); // same version
        assert_err!(abort_manager.invalidate(0, 0));

        // 模拟 `start_abort()` 返回 None 的情况。
        fail::cfg("abort-manager-start-abort-none", "return").unwrap();
        assert_ok!(abort_manager.invalidate(3, 0));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&3), &None);
        fail::remove("abort-manager-start-abort-none");
        // 确认之前的 None 可被后续成功 abort 的 incarnation 替换。
        fail::cfg("abort-manager-start-abort-some", "return").unwrap();
        assert_ok!(abort_manager.invalidate(3, 2));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&3), &Some(2));

        // 模拟 `start_abort()` 成功返回 incarnation。
        assert_ok!(abort_manager.invalidate(4, 0));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&4), &Some(0));

        // 已有 Some 值时，再尝试更高 incarnation 应触发不变量错误。
        fail::cfg("abort-manager-start-abort-some", "panic").unwrap();
        assert_err!(abort_manager.invalidate(4, 1));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&4), &Some(0));

        // 与已存 incarnation 相同的 invalidation 应被忽略；failpoint 不应被触发。
        assert_ok!(abort_manager.invalidate(4, 0));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&4), &Some(0));
        fail::remove("abort-manager-start-abort");

        // 验证不同交易的多条 invalidation 可同时保存。
        fail::cfg("abort-manager-start-abort-some", "return").unwrap();
        assert_ok!(abort_manager.invalidate(5, 2));
        assert_ok!(abort_manager.invalidate(6, 4));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&5), &Some(2));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&6), &Some(4));
        fail::remove("abort-manager-start-abort-some");

        // 验证多次调用和不同顺序不会破坏已有记录，较低 incarnation 会被忽略。
        fail::cfg("abort-manager-start-abort-some", "panic").unwrap();
        assert_ok!(abort_manager.invalidate(5, 1));
        assert_err!(abort_manager.invalidate(5, 4));
        assert_err!(abort_manager.invalidate(6, 6));
        assert_ok!(abort_manager.invalidate(6, 1));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&5), &Some(2));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&6), &Some(4));

        scenario.teardown();
    }

    #[test]
    fn test_abort_manager_take() {
        let scheduler = SchedulerV2::new(10, 1);
        let mut abort_manager = AbortManager::new(2, 0, &scheduler);

        // 测试开始前配置 failpoint。
        let scenario = FailScenario::setup();
        assert!(fail::has_failpoints());

        // 在指定 failpoint 配置下记录几条 invalidation。
        fail::cfg("abort-manager-start-abort-none", "return").unwrap();
        assert_ok!(abort_manager.invalidate(3, 0));
        fail::remove("abort-manager-start-abort-none");
        fail::cfg("abort-manager-start-abort-some", "return").unwrap();
        assert_ok!(abort_manager.invalidate(4, 1));
        assert_ok!(abort_manager.invalidate(5, 2));

        // 在消费 manager 前检查记录内容。
        assert_eq!(abort_manager.invalidated_dependencies.len(), 3);
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&3), &None);
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&4), &Some(1));
        assert_some_eq!(abort_manager.invalidated_dependencies.get(&5), &Some(2));

        // 消费 invalidation，并验证返回的所有权内容。
        let (owner_txn_idx, owner_incarnation, invalidations) = abort_manager.take();

        assert_eq!(owner_txn_idx, 2);
        assert_eq!(owner_incarnation, 0);
        assert_eq!(invalidations.len(), 3);
        assert_some_eq!(invalidations.get(&3), &None);
        assert_some_eq!(invalidations.get(&4), &Some(1));
        assert_some_eq!(invalidations.get(&5), &Some(2));

        scenario.teardown();
    }

    #[test_case(1)]
    #[test_case(2)]
    #[test_case(4)]
    #[test_case(8)]
    #[test_case(16)]
    #[test_case(32)]
    fn commit_and_executed_idx_simple(num_workers: u32) {
        if num_workers as usize > num_cpus::get() {
            // 理想情况下应使用更精细的方式按环境跳过测试：
            // https://users.rust-lang.org/t/how-to-programatically-ignore-a-unit-test/64096/5
            return;
        }

        let num_txns: u32 = 1000;
        let scheduler = SchedulerV2::new(num_txns, num_workers);
        let txn_execution_idx = AtomicU32::new(0);
        assert!(!scheduler.is_done());

        rayon::scope(|s| {
            for _ in 0..num_workers {
                s.spawn(|_| loop {
                    let idx = txn_execution_idx.fetch_add(1, Ordering::SeqCst);
                    if idx >= num_txns {
                        break;
                    }

                    assert_some_eq!(scheduler.start_executing(idx).unwrap(), 0);
                    assert_ok!(scheduler.finish_execution(AbortManager::new(idx, 0, &scheduler)));
                });
            }
        });

        assert!(!scheduler.is_done());
        assert_eq!(scheduler.next_to_commit_idx.load(Ordering::Relaxed), 0);
        assert_eq!(
            scheduler
                .txn_statuses
                .get_execution_queue_manager()
                .executed_once_max_idx
                .load(Ordering::Relaxed),
            num_txns
        );
        assert_eq!(scheduler.post_commit_processing_queue.len(), 0);

        for i in 0..num_txns {
            assert!(scheduler.txn_statuses.is_executed(i));

            assert_eq!(
                scheduler.committed_marker[i as usize].load(Ordering::Relaxed),
                CommitMarkerFlag::NotCommitted as u8
            );
            assert_err!(scheduler.end_commit(i));

            assert_some_eq!(scheduler.start_commit().unwrap().ready(), (i, 0));
            assert_eq!(
                scheduler.committed_marker[i as usize].load(Ordering::Relaxed),
                CommitMarkerFlag::CommitStarted as u8
            );

            // 当前 commit hook 完成前，下一笔不能被派发。
            if i != num_txns - 1 {
                // commit flag 检查在 `next_to_commit_idx = num_txns` 的完成检查之后；
                // 完成检查会返回 `Ok(None)`。
                assert_err!(scheduler.start_commit());
            } else {
                assert_none!(scheduler.start_commit().unwrap().ready());
            }
            assert_ok!(scheduler.end_commit(i));
            assert_eq!(
                scheduler.committed_marker[i as usize].load(Ordering::Relaxed),
                CommitMarkerFlag::Committed as u8
            );

            assert_err!(scheduler.end_commit(i));
        }

        assert_eq!(
            scheduler.post_commit_processing_queue.len(),
            num_txns as usize
        );

        assert!(scheduler.txn_statuses.is_executed(0));
        assert_ok_eq!(scheduler.post_commit_processing_queue.pop(), 0);

        for i in 1..num_txns {
            assert!(!scheduler.is_done());
            assert_ok_eq!(scheduler.next_task(0), TaskKind::PostCommitProcessing(i));
        }
        assert!(scheduler.is_done());
    }

    #[test]
    fn remove_stall_propagation_scenario() {
        let mut scheduler = SchedulerV2::new(10, 1);
        *scheduler.txn_statuses.get_status_mut(3) = ExecutionStatus::new_for_test(
            StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 5),
            0,
        );
        stall_and_add_dependency(&scheduler, 3, 5, 1);
        stall_and_add_dependency(&scheduler, 5, 7, 1);
        stall_and_add_dependency(&scheduler, 3, 8, 2);
        stall_and_add_dependency(&scheduler, 3, 6, 1);
        stall_and_add_dependency(&scheduler, 6, 9, 1);
        assert_ok_eq!(scheduler.txn_statuses.start_abort(6, 0), true);
        assert_ok!(scheduler.txn_statuses.finish_abort(6, 0, false));

        assert_ok!(scheduler.propagate(BTreeSet::from([3])));

        assert!(!scheduler.txn_statuses.get_status(3).is_stalled());
        assert!(!scheduler.txn_statuses.get_status(5).is_stalled());
        assert!(!scheduler.txn_statuses.get_status(7).is_stalled());
        assert!(scheduler.txn_statuses.get_status(8).is_stalled());
        assert!(!scheduler.txn_statuses.get_status(6).is_stalled());
        assert!(scheduler.txn_statuses.get_status(9).is_stalled());
        assert!(!scheduler.aborted_dependencies[0].lock().is_stalled);
        assert!(!scheduler.aborted_dependencies[5].lock().is_stalled);
        assert!(!scheduler.aborted_dependencies[7].lock().is_stalled);
        assert!(scheduler.aborted_dependencies[8].lock().is_stalled);
        assert!(scheduler.aborted_dependencies[6].lock().is_stalled);
        assert!(scheduler.aborted_dependencies[9].lock().is_stalled);
    }

    #[test]
    fn start_commit_simple() {
        let mut scheduler = SchedulerV2::new(10, 1);

        // 测试交易 index 0 的基础提交流程。
        assert_eq!(scheduler.next_to_commit_idx.load(Ordering::Relaxed), 0);
        assert_none!(scheduler.start_commit().unwrap().ready());
        // 下一项任务应开始执行 `(0, 0)`。
        assert_ok_eq!(scheduler.next_task(0), TaskKind::Execute(0, 0));
        assert_none!(scheduler.start_commit().unwrap().ready());
        // 执行完成后可以派发 commit hook。
        assert_ok!(scheduler.finish_execution(AbortManager::new(0, 0, &scheduler)));
        assert_eq!(
            scheduler.committed_marker[0].load(Ordering::Relaxed),
            CommitMarkerFlag::NotCommitted as u8
        );

        assert_some_eq!(scheduler.start_commit().unwrap().ready(), (0, 0));
        assert_eq!(scheduler.next_to_commit_idx.load(Ordering::Relaxed), 1);
        assert_eq!(
            scheduler.committed_marker[0].load(Ordering::Relaxed),
            CommitMarkerFlag::CommitStarted as u8
        );

        // 交易 1 尚未完成执行，因此返回 `Ok(None)`。
        assert_none!(scheduler.start_commit().unwrap().ready());
        scheduler.next_to_commit_idx.store(0, Ordering::Relaxed);
        // 再次用 index 0 调用会违反 marker 不变量。
        assert_err!(scheduler.start_commit());

        scheduler.next_to_commit_idx.store(3, Ordering::Relaxed);
        // 先检查 execution 状态，因此此处 `start_commit()` 返回 `Ok(None)`。

        assert_none!(scheduler.start_commit().unwrap().ready());

        *scheduler.txn_statuses.get_status_mut(3) = ExecutionStatus::new_for_test(
            StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 5),
            1,
        );
        // 现在 execution 状态已满足，但交易 2 的 marker 还不是 `Committed`，因此报错。
        assert_err!(scheduler.start_commit());
        scheduler.committed_marker[2].store(CommitMarkerFlag::Committed as u8, Ordering::Relaxed);
        assert!(scheduler.txn_statuses.get_status(3).is_stalled());
        assert_eq!(
            scheduler.committed_marker[3].load(Ordering::Relaxed),
            CommitMarkerFlag::NotCommitted as u8
        );
        // 前一 marker 修正后不再报错；即使当前状态仍 stalled，也应允许提交已执行版本。
        assert_some_eq!(scheduler.start_commit().unwrap().ready(), (3, 5));

        scheduler.next_to_commit_idx.store(10, Ordering::Relaxed);
        scheduler.committed_marker[9].store(CommitMarkerFlag::Committed as u8, Ordering::Relaxed);
        assert_none!(scheduler.start_commit().unwrap().ready());
    }

    // 该测试构造一个依赖 DAG：每笔交易最多依赖一个更早交易。第一次 incarnation 执行时会检查依赖交易
    // 是否已记录输出；若尚未记录，则注册一个测试用 abort hook，由后续任意更低 index 的
    // `finish_execution()` 触发。abort 后的重执行再次检查该条件，并断言 v2 算法会保证所有更低 index
    // 的第一次执行都已完成。测试通过 `next_task()` 驱动完整执行，并验证块能提交或按预期停止。
    //
    // 内部会使用多个 seed 重复执行；部分 seed 会在所有交易提交前主动 halt。
    #[test_case(1)]
    #[test_case(2)]
    #[test_case(4)]
    #[test_case(8)]
    #[test_case(16)]
    #[test_case(32)]
    fn dependency_graph_single_reexecution(num_workers: u32) {
        if num_workers as usize > num_cpus::get() {
            // 理想情况下应使用更精细的方式按环境跳过测试：
            // https://users.rust-lang.org/t/how-to-programatically-ignore-a-unit-test/64096/5
            return;
        }

        // TODO：能被 8 整除的 seed 预留为基础 halt 测试。
        for seed in 0..10000 {
            let num_txns: u32 = if seed & 7 == 0 { 1000 } else { 100 };
            let scheduler = SchedulerV2::new(num_txns, num_workers);
            let num_committed = AtomicU32::new(0);
            let num_processed = AtomicU32::new(0);

            let mut r = StdRng::seed_from_u64(seed);
            let txn_deps: Vec<Option<usize>> = (0..num_txns)
                .map(|idx| {
                    let diff: u32 = r.gen_range(0, min(idx, 16) + 1);
                    (diff > 0 && diff <= idx).then_some((idx - diff) as usize)
                })
                .collect();
            let hooks = Mutex::new(BTreeSet::new());
            let hooks_taken: Vec<_> = (0..num_txns).map(|_| AtomicBool::new(false)).collect();
            let observed_executed: Vec<_> = (0..num_txns).map(|_| AtomicBool::new(false)).collect();

            rayon::scope(|s| {
                for _ in 0..num_workers {
                    s.spawn(|_| loop {
                        while scheduler.commit_hooks_try_lock() {
                            while let Some((txn_idx, incarnation)) =
                                scheduler.start_commit().unwrap().ready()
                            {
                                assert!(incarnation < 2);
                                assert!(scheduler.txn_statuses.is_executed(txn_idx));

                                assert_eq!(
                                    scheduler.committed_marker[txn_idx as usize]
                                        .load(Ordering::Relaxed),
                                    CommitMarkerFlag::CommitStarted as u8
                                );
                                scheduler.end_commit(txn_idx).unwrap();

                                if num_committed.fetch_add(1, Ordering::Relaxed) == num_txns / 2
                                    && seed & 7 == 0
                                {
                                    // halt 必须发生在 `end_commit()` 之后，避免 `next_task()` 漏掉
                                    // 已入队的 post-commit 任务。
                                    scheduler.halt();
                                }
                                assert_eq!(
                                    scheduler.committed_marker[txn_idx as usize]
                                        .load(Ordering::Relaxed),
                                    CommitMarkerFlag::Committed as u8
                                );
                            }

                            scheduler.commit_hooks_unlock();
                        }

                        match scheduler.next_task(0).unwrap() {
                            TaskKind::Execute(txn_idx, incarnation) => {
                                assert!(incarnation < 2);

                                hooks_taken[txn_idx as usize].store(true, Ordering::Relaxed);
                                let mut abort_manager =
                                    AbortManager::new(txn_idx, incarnation, &scheduler);

                                // 使当前交易之后的所有测试 hook 失效。
                                invalidate_after_index(
                                    &mut abort_manager,
                                    &mut hooks.lock(),
                                    txn_idx,
                                )
                                .unwrap();

                                let mut dep_ok = true;
                                if let Some(dep_idx) = txn_deps[txn_idx as usize] {
                                    if !scheduler.txn_statuses.ever_executed(dep_idx as u32) {
                                        hooks.lock().insert((txn_idx, incarnation));
                                        if hooks_taken[dep_idx].load(Ordering::Relaxed) {
                                            // 测试 hook 不保证一定被执行，因此这里直接调用 abort。
                                            if assert_ok!(
                                                scheduler.start_abort(txn_idx, incarnation)
                                            ) {
                                                assert_ok!(scheduler.txn_statuses.finish_abort(
                                                    txn_idx,
                                                    incarnation,
                                                    false
                                                ));
                                            }
                                        };
                                        dep_ok = false;
                                    }
                                }

                                if dep_ok {
                                    observed_executed[txn_idx as usize]
                                        .store(true, Ordering::Relaxed);
                                }
                                assert_ok!(scheduler.finish_execution(abort_manager));
                            },
                            TaskKind::PostCommitProcessing(txn_idx) => {
                                num_processed.fetch_add(1, Ordering::Relaxed);

                                assert_eq!(
                                    scheduler.committed_marker[txn_idx as usize]
                                        .load(Ordering::Relaxed),
                                    CommitMarkerFlag::Committed as u8
                                );
                                assert!(scheduler.txn_statuses.is_executed(txn_idx));
                            },
                            TaskKind::NextTask => {},
                            TaskKind::ModuleValidation(_, _, _) => {
                                unreachable!("Module validation task should not be scheduled");
                            },
                            TaskKind::Done => {
                                break;
                            },
                        }
                    });
                }
            });

            let num_committed = num_committed.load(Ordering::Relaxed);
            assert_eq!(num_committed, num_processed.load(Ordering::Relaxed));
            assert_eq!(
                num_committed,
                if seed & 7 != 0 {
                    num_txns
                } else {
                    num_txns / 2 + 1
                }
            );
            for i in 0..num_committed {
                assert!(
                    observed_executed[i as usize].load(Ordering::Relaxed),
                    "Transaction {i} did not observe executed dependency status"
                );

                assert!(scheduler.txn_statuses.is_executed(i));
                assert_eq!(
                    scheduler.committed_marker[i as usize].load(Ordering::Relaxed),
                    CommitMarkerFlag::Committed as u8
                );
                // 最终解除 stall 应传播到所有依赖。
                assert!(!scheduler.aborted_dependencies[i as usize].lock().is_stalled);
            }
        }
    }
}
