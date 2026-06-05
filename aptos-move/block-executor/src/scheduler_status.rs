// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{counters, scheduler_v2::ExecutionQueueManager};
use aptos_infallible::Mutex;
use aptos_mvhashmap::types::{Incarnation, TxnIndex};
use aptos_types::error::{code_invariant_error, PanicError};
use aptos_vm_logging::clear_speculative_txn_logs;
use crossbeam::utils::CachePadded;
use move_core_types::language_storage::ModuleId;
use std::{
    cmp,
    collections::BTreeSet,
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
};

/**
============================== 交易状态生命周期 ==============================

每笔交易状态都包含一个 incarnation 编号（从 0 开始），并按明确生命周期推进：

1. 初始状态：
   - 交易从 `PendingScheduling` 开始，表示它已经可以被 BlockSTMv2 scheduler 选中。
   - scheduler 选择该交易后，会通过 [ExecutionStatuses::start_executing] 把状态转为
     `Executing`。

2. Abort 流程：
   - 如果某个交易 incarnation 读取的数据后来被修改，导致它重新执行时会读到不同值，该
     incarnation 可能被 abort。这表示需要用递增后的 incarnation 重新执行。
   - 在 BlockSTMv2 中，交易可以在执行中被 abort，也可以在执行完成后被 abort。
   - Abort 分为两个阶段：

   a) Start Abort 阶段：
      - [ExecutionStatuses::start_abort] 带 incarnation 编号调用；只有该 incarnation 已开始执行
        且尚未被 abort 时才成功。
      - 它作为多个 abort 尝试的高效 test-and-set 过滤器；一笔交易的多个读取可能分别被不同交易
        invalidated，因此会产生多个 abort 尝试。
      - 早发现可让正在执行的任务立即停止，而不是继续做最终会被丢弃的工作。

   b) Finish Abort 阶段：
      - 成功的 [ExecutionStatuses::start_abort] 必须跟随一次
        [ExecutionStatuses::finish_abort]。
        * 如果状态是 `Executed`，会转为下一 incarnation 的 `PendingScheduling`；当
          start_next_incarnation 为 true 时，会跳过 `PendingScheduling` 直接进入 `Executing`。
        * 如果状态是 `Executing`，会转为 `Aborted`；此时 start_next_incarnation 必须为 false。
      - 当交易 T1 成功 abort 交易 T2（T2 > T1）时：
        * T2 会尽快停止执行；
        * T2 的后续调度可以等到 T1 完成，因为 T1 索引更低、优先级更高；
        * T1 完成后，worker 可以批量处理相关 abort，例如调用
          [ExecutionStatuses::finish_abort]、跟踪依赖并传播 stalls。

3. 执行完成：
   - 执行结束时，对状态调用 [ExecutionStatuses::finish_execution]。
   - 如果原状态是 `Aborted`，会转为下一 incarnation 的 `PendingScheduling`。
   - 如果原状态是 `Executing`，会转为 `Executed`。

状态转换图：

PendingScheduling(i)
    |
    | start_executing
    |
    ↓                       finish_execution
Executing(i) ------------------------------> Executed(i)
    |                                           |
    | start_abort(i) + finish_abort(i)            | start_abort(i) + finish_abort(i)
    |                                           |
    ↓                    finish_execution       ↓
Aborted(i) ------------------------------> PendingScheduling(i+1)

说明：
* [ExecutionStatuses::start_abort] 不直接改变状态，只标记交易需要 abort。真正的状态变化发生在
  [ExecutionStatuses::finish_abort]。两个步骤都完成后，abort 流程才结束。
* [ExecutionStatuses::finish_abort] 可以带 start_next_incarnation = true 调用；此时状态必须为
  Executed，并会直接更新为 Executing，可视作原子地完成 finish_abort 后立即 start_executing。

============================== 交易 Stall 机制 ==============================

在 BlockSTMv2 scheduler 中，交易状态可以处于 stalled：这表示对该状态调用
[ExecutionStatuses::add_stall] 的次数多于 [ExecutionStatuses::remove_stall]。每次成功的
add_stall 都要求最终有一次对应的 remove_stall，且 remove_stall 要在 add_stall 完成之后开始。

stall 机制可以理解为配对括号：`add_stall` 是左括号，`remove_stall` 是右括号。当括号重新平衡
（调用次数相等）时，状态变为 unstalled。

关键点：

1. 目的：
   - 记录交易存在更可能导致重新执行的依赖；
   - 可用于：
     a) 在 stall 移除前避免调度交易重新执行；
     b) 当其他交易执行时观察到依赖，指导后续处理；
   - 通过限制级联 abort，约束乐观并发。

2. 行为：
   - 这是 best-effort 机制，允许并发场景保持灵活性；高优先级交易即使 stalled，也仍可能被重新
     执行。

============================== 方法并发调用说明 ==============================

一般来说，本模块大多数方法可以并发调用，但有以下例外：

1. 每次成功的 [ExecutionStatuses::add_stall] 都必须由一次对应的
   [ExecutionStatuses::remove_stall] 平衡，且后者必须在 add_stall 完成后开始。只要保持该平衡
   性，同一交易状态上可以并发执行多个 add_stall/remove_stall。

2. 多个 [ExecutionStatuses::start_executing] 可被并发尝试，但对同一 incarnation 最多一个会
   成功。成功调用必须对应且仅对应一次 [ExecutionStatuses::finish_execution]；该调用可与
   [ExecutionStatuses::start_abort] 并发。finish_execution 和 start_abort 中只有一个能成功，
   并导致该 incarnation 最终执行一次 [ExecutionStatuses::finish_abort]。过期 incarnation 可能
   仍有多个并发调用。
**/

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SchedulingStatus {
    PendingScheduling,
    /// `Executing` 变体里的 BTreeSet 跟踪交易执行完成后必须校验的 module IDs。多个并发发布
    /// 模块的交易可能在同一个 incarnation 执行期间推迟 validation requirement；这些 requirement
    /// 会合并到同一个 BTreeSet。
    Executing(BTreeSet<ModuleId>),
    Aborted,
    Executed,
}

/// 表示某笔交易在特定 incarnation 上的内部执行状态。
///
/// 它同时跟踪当前状态和 incarnation 编号。incarnation 从 0 开始，每次 abort 后递增，代表该
/// 交易一次独立执行尝试。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StatusWithIncarnation {
    status: SchedulingStatus,
    incarnation: Incarnation,
}

impl StatusWithIncarnation {
    fn new() -> Self {
        Self {
            status: SchedulingStatus::PendingScheduling,
            incarnation: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(status: SchedulingStatus, incarnation: Incarnation) -> Self {
        Self {
            status,
            incarnation,
        }
    }

    fn start_executing(&mut self) -> Option<Incarnation> {
        if self.status == SchedulingStatus::PendingScheduling {
            self.status = SchedulingStatus::Executing(BTreeSet::new());
            return Some(self.incarnation);
        }
        None
    }

    fn incarnation(&self) -> Incarnation {
        self.incarnation
    }

    fn never_started_execution(&self, incarnation: Incarnation) -> bool {
        self.incarnation < incarnation
            || (self.incarnation == incarnation
                && self.status == SchedulingStatus::PendingScheduling)
    }

    fn already_aborted(&self, incarnation: Incarnation) -> bool {
        self.incarnation > incarnation
            || (self.incarnation == incarnation && self.status == SchedulingStatus::Aborted)
    }

    fn pending_scheduling(&self) -> Option<Incarnation> {
        (self.status == SchedulingStatus::PendingScheduling).then_some(self.incarnation)
    }

    fn is_executed(&self) -> bool {
        self.status == SchedulingStatus::Executed
    }

    fn ever_executed(&self) -> bool {
        // incarnation 0 的 Aborted 不视为曾经执行过，因为 Aborted 在 start_abort 时设置，而
        // scheduler 会优先让 incarnation 0 真正完成执行/不被过早 abort，以产生推测写集。
        self.incarnation > 0 || self.status == SchedulingStatus::Executed
    }
}

/// 存在 `AtomicU8` 中的依赖解析 flag，允许无锁读取。
///
/// 这些值表示被其他交易依赖的交易状态。status flag 会在持有状态锁时更新，但读取端可以快速
/// 判断与状态相关的谓词，从而让 scheduler 决定 stall 传播、交易调度和依赖解析。
///
/// DependencyStatus 转换图：
///   +----------------+   ------------------>   +-------------------+
///   |                |     start_executing     |                   |
///   |  ShouldDefer   |                         |  WaitForExecution |
///   |                |   <------------------   |                   |
///   +----------------+      finish_abort       +-------------------+
///      ^        ^               OR                     |
///      |        |         finish_execution             |
///      |        |             (stalled)                |
///      |        |                                 finish_execution
///      |        |                                  (not stalled)
///      |        |                                      |
///      |        |                                      v
///      |        |                              +----------------+
///      |        |                              |                |
///      |        |                              |     IsSafe     |
///      |        |                              |                |
///      |        |                              +----------------+
///      |        |                                     |   ^
///      |        |                                     |   |
///      |        +-------------------------------------+   |
///      |          add_stall (0→1) OR finish_abort         |
///      |                                                  |
///      +--------------------------------------------------+
///                         remove_stall
///                  (1→0 stalls on Executed status)
///
/// 自循环（图中未展示）：ShouldDefer -> ShouldDefer：
/// - 已经 stalled 时继续 add_stall（stall count > 0）
/// - remove_stall 后仍有剩余 stalls（stall count > 1）
///
/// 关键转换：
/// 1. 交易开始执行时，flag 从 ShouldDefer 变为 WaitForExecution。
/// 2. 执行成功完成且交易未 stalled 时，flag 变为 IsSafe。
/// 3. 执行完成但交易仍 stalled，或调用 finish_abort 时，flag 变为 ShouldDefer。
/// 4. 对 flag 为 IsSafe 的已执行交易添加 stall，会把它改为 ShouldDefer。
/// 5. 从已执行交易移除最后一个 stall，会把 flag 从 ShouldDefer 改回 IsSafe。
#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
enum DependencyStatus {
    /// 交易已成功执行且未 stalled。读取该依赖写出的值是安全的。
    IsSafe = 0,
    /// 交易当前正在执行。
    ///
    /// 此时等待执行完成可能更有利，因为可获得更新值，而不是继续使用潜在陈旧数据。这对高优先级
    /// 交易流水线尤其重要，可避免因读取过期值而 abort。
    WaitForExecution = 1,
    /// 以下情况使用该状态：
    /// 1. 交易处于 Aborted 或 PendingScheduling（尚未重新调度）。
    /// 2. 交易已 Executed 但仍 stalled，表示存在活跃依赖链，之前触发过 abort，之后可能再次触发。
    ShouldDefer = 2,
}

impl DependencyStatus {
    fn from_u8(flag: u8) -> Result<Self, PanicError> {
        match flag {
            0 => Ok(Self::IsSafe),
            1 => Ok(Self::WaitForExecution),
            2 => Ok(Self::ShouldDefer),
            _ => Err(code_invariant_error(format!(
                "Invalid dependency status flag: {}",
                flag
            ))),
        }
    }
}

/// 跟踪并管理交易执行状态的核心结构。
///
/// ExecutionStatus 协调交易执行生命周期，处理 abort 与重新执行，管理交易间依赖，并实现
/// stall 机制以减少级联 abort。
///
/// 系统中每笔交易都有自己的 ExecutionStatus 实例，该实例会跨该交易的多次执行尝试
///（incarnations）持续存在。
pub(crate) struct ExecutionStatus {
    /// 保护 incarnation 和内部状态的访问。
    ///
    /// 该 mutex 同步 incarnation 写入、状态变化，以及影响 dependency shortcut 的修改，例如
    /// stall count 在 0 和非 0 之间转换时的更新。
    status_with_incarnation: CachePadded<Mutex<StatusWithIncarnation>>,

    /// 用于跟踪并过滤 abort 尝试的计数器。
    ///
    /// 该计数器单调递增，并在成功 start_abort 时更新。当多个 worker 执行不同交易并分别
    /// invalidate 同一交易的不同读取时，会扇出多个 abort 尝试；该计数器让其中只有一个 worker
    /// 能成功 abort 交易并执行必要处理。
    ///
    /// `Relaxed` 足够：它只是单调的 abort 过滤门闩，不发布交易输出或内部状态内容；真正的状态转移
    /// 仍由 `status_with_incarnation` 的互斥锁校验。
    next_incarnation_to_abort: CachePadded<AtomicU32>,

    /// 将内部状态的一部分摘要成单个可无锁读取的 flag。允许值由 DependencyStatus 定义。
    ///
    /// 该 flag 使用 `Relaxed` 读写，因为它只提供调度启发式 shortcut；若需要修改事实状态，仍必须持有
    /// `status_with_incarnation` 锁。
    dependency_shortcut: CachePadded<AtomicU8>,

    /// 跟踪该交易上的活跃 stalls 数。
    ///
    /// 计数大于 0 时交易视为 stalled。每次 add_stall 递增，每次 remove_stall 递减；当计数回到
    /// 0 时状态变为 unstalled。
    /// add/remove 使用 `SeqCst`，让并发传播路径以单一顺序观察 0 与非 0 的边界；普通查询使用
    /// `Relaxed`，因为它只是读取当前调度状态，不发布数据。
    num_stalls: CachePadded<AtomicU32>,
}

pub(crate) struct ExecutionStatuses {
    statuses: Vec<CachePadded<ExecutionStatus>>,
    /// 管理交易执行队列的接口。
    ///
    /// 根据状态变化把交易加入或移出执行队列。添加/移除 stall 或创建新 incarnation 时会使用它。
    execution_queue_manager: CachePadded<ExecutionQueueManager>,
}

impl ExecutionStatuses {
    pub(crate) fn new(num_txns: TxnIndex) -> Self {
        Self {
            statuses: (0..num_txns)
                .map(|_| CachePadded::new(ExecutionStatus::new()))
                .collect(),
            execution_queue_manager: CachePadded::new(ExecutionQueueManager::new(num_txns)),
        }
    }

    pub(crate) fn get_execution_queue_manager(&self) -> &ExecutionQueueManager {
        &self.execution_queue_manager
    }

    /// 给交易添加一个 stall，表示它存在可能导致重新执行的依赖。
    ///
    /// 例如 txn i 先前曾被 txn j abort；当 txn j 再次被 abort 后，可对 txn i 调用该方法。原因是
    /// txn j 可能再次 abort txn i，因此更保守的做法是等 txn j 完成后再重新执行 txn i。
    ///
    /// 交易 stalled 后，如果它处于 PendingScheduling，会被移出执行队列；如果处于 Executed，
    /// dependency shortcut 会从 SAFE 更新为 DEFER。
    ///
    /// # 返回
    /// - `Ok(true)`：本次调用把状态从 unstalled 改为 stalled（num_stalls 0 -> 1）。
    /// - `Ok(false)`：交易原本已 stalled，或发生并发竞争导致本次不是首次 stall。
    /// - `Err(PanicError)`：状态非法或不一致。
    ///
    /// # 注意
    /// 每个成功的 add_stall 都必须由一个对应的 remove_stall 平衡，且 remove_stall 要在 add_stall
    /// 完成后开始。
    pub(crate) fn add_stall(&self, txn_idx: TxnIndex) -> Result<bool, PanicError> {
        let status = &self.statuses[txn_idx as usize];
        if status.num_stalls.fetch_add(1, Ordering::SeqCst) == 0 {
            // 为非监控类 shortcut 修改获取写锁。
            let status_guard = status.status_with_incarnation.lock();

            let dependency_status =
                DependencyStatus::from_u8(status.dependency_shortcut.load(Ordering::Relaxed))?;

            match (status_guard.pending_scheduling(), dependency_status) {
                (Some(0), DependencyStatus::ShouldDefer) => {
                    // 添加 stall 要求 scheduler_v2 已把它记录到 aborted dependencies 中；这只会在
                    // 成功 abort 后发生，而成功 abort 必须递增该状态的 incarnation。
                    return Err(code_invariant_error("0-th incarnation in add_stall"));
                },
                (Some(_), DependencyStatus::ShouldDefer) => {
                    self.execution_queue_manager.remove_from_schedule(txn_idx);
                    // shortcut 不受影响。
                },
                (Some(_), DependencyStatus::IsSafe | DependencyStatus::WaitForExecution) => {
                    return Err(code_invariant_error(
                        "Inconsistent status and dependency shortcut in add_stall",
                    ));
                },
                (None, DependencyStatus::IsSafe) => {
                    // 不会在未来错误时间更新 IsSafe dependency status（即 ABA 问题）：设置 IsSafe
                    // 必须在 status 锁下观察到 num_stalls = 0；而对应 remove_stall 开始前不可能
                    // 观察到这一点，remove_stall 又必须在 add_stall 完成后开始。
                    status
                        .dependency_shortcut
                        .store(DependencyStatus::ShouldDefer as u8, Ordering::Relaxed);
                },
                (None, DependencyStatus::WaitForExecution | DependencyStatus::ShouldDefer) => {
                    // Executing 或 aborted：shortcut 不受影响。
                },
            }

            return Ok(true);
        }
        Ok(false)
    }

    /// 从交易上移除一个 stall，可能允许它重新执行。
    ///
    /// 这是 add_stall 的配对操作。当 stall 数降为 0 时，交易变为 unstalled；如果它处于
    /// PendingScheduling，则可以重新调度执行。
    ///
    /// # 返回
    /// - `Ok(true)`：本次调用把状态从 stalled 改为 unstalled（num_stalls 1 -> 0）。
    /// - `Ok(false)`：本次调用后交易仍然 stalled。
    /// - `Err`：移除 stall 出错，例如没有匹配的 add_stall。
    pub(crate) fn remove_stall(&self, txn_idx: TxnIndex) -> Result<bool, PanicError> {
        let status = &self.statuses[txn_idx as usize];
        let prev_num_stalls = status.num_stalls.fetch_sub(1, Ordering::SeqCst);

        if prev_num_stalls == 0 {
            return Err(code_invariant_error(
                "remove_stall called when num_stalls == 0",
            ));
        }

        if prev_num_stalls == 1 {
            // 为非监控类 shortcut 修改获取写锁。
            let status_guard = status.status_with_incarnation.lock();

            // num_stalls 更新不在该锁保护下，因此需要重新检查；否则另一个 add_stall 可能已经递增
            // 计数。
            if status.is_stalled() {
                return Ok(false);
            }

            if let Some(incarnation) = status_guard.pending_scheduling() {
                if incarnation == 0 {
                    // scheduler 逻辑保证的不变量：成功 remove_stall 必须对应一次 add_stall；而
                    // incarnation 0 不可能被 add_stall。
                    return Err(code_invariant_error("0-th incarnation in remove_stall"));
                }
                self.execution_queue_manager
                    .add_to_schedule(incarnation == 1, txn_idx);
            } else if status_guard.is_executed() {
                // TODO(BlockSMTv2): 支持等待后，如果内部状态为 executed，需要通知等待中的 worker。

                // 状态是 Executed，因此 dependency status 不能是 WaitForExecution；finish_execution
                // 只会设置 ShouldDefer 或 IsSafe。
                status.swap_dependency_status_any(
                    &[DependencyStatus::ShouldDefer, DependencyStatus::IsSafe],
                    DependencyStatus::IsSafe,
                    "remove_stall",
                )?;
            }

            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn prepare_for_block_epilogue(
        &self,
        block_epilogue_idx: TxnIndex,
    ) -> Result<Incarnation, PanicError> {
        let status = &self.statuses[block_epilogue_idx as usize];
        let status_guard = &mut *status.status_with_incarnation.lock();
        let incarnation = status_guard.incarnation();

        match status_guard.status {
            SchedulingStatus::Executing(_) => {
                return Err(code_invariant_error(
                    "Block epilogue txn must not be executing",
                ));
            },
            SchedulingStatus::Aborted | SchedulingStatus::Executed => {
                // 对同一个 incarnation，start_abort 是幂等的。
                self.start_abort(block_epilogue_idx, incarnation)?;
                self.to_pending_scheduling(
                    block_epilogue_idx,
                    status_guard,
                    incarnation + 1,
                    false,
                );
            },
            SchedulingStatus::PendingScheduling => {},
        }

        self.to_executing(block_epilogue_idx, status_guard)?
            .ok_or_else(|| {
                code_invariant_error(format!(
                    "Expected PendingScheduling Status for block epilogue idx {}",
                    block_epilogue_idx
                ))
            })
    }

    /// 尝试把交易从 PendingScheduling 转换到 Executing。
    ///
    /// scheduler 选择某笔交易执行时调用该方法。只有当前状态确实是 PendingScheduling 时才会成功。
    ///
    /// # 返回
    /// - `Ok(Some(incarnation))`：转换成功，并返回 incarnation 编号。
    /// - `Ok(None)`：交易不处于 PendingScheduling。
    /// - `Err(PanicError)`：dependency status 更新期间发生错误。
    pub(crate) fn start_executing(
        &self,
        txn_idx: TxnIndex,
    ) -> Result<Option<Incarnation>, PanicError> {
        let status_guard = &mut *self.statuses[txn_idx as usize]
            .status_with_incarnation
            .lock();
        self.to_executing(txn_idx, status_guard)
    }

    /// 尝试把某个交易 incarnation 标记为需要 abort。
    ///
    /// 这是两阶段 abort 的第一步。它作为 abort 尝试的高效 test-and-set 过滤器，保证某个
    /// incarnation 只有一个 worker 能成功发起 abort。
    ///
    /// # 参数
    /// - `incarnation`：要 abort 的 incarnation 编号。
    ///
    /// # 返回
    /// - `Ok(true)`：本次调用成功把 incarnation 标记为 abort。
    /// - `Ok(false)`：该 incarnation 已经被标记为 abort。
    /// - `Err`：提供的 incarnation 非法，例如大于当前值。
    pub(crate) fn start_abort(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<bool, PanicError> {
        // `Relaxed` 的 RMW 只负责为同一 incarnation 选出唯一成功 abort 的 worker；
        // 后续 `finish_abort()` 会在状态锁下验证并执行真正状态转移。
        let prev_value = self.statuses[txn_idx as usize]
            .next_incarnation_to_abort
            .fetch_max(incarnation + 1, Ordering::Relaxed);
        match incarnation.cmp(&prev_value) {
            cmp::Ordering::Less => Ok(false),
            cmp::Ordering::Equal => {
                // 递增 abort 计数器，并清理被 abort 执行产生的推测日志。
                counters::SPECULATIVE_ABORT_COUNT.inc();
                clear_speculative_txn_logs(txn_idx as usize);

                Ok(true)
            },
            cmp::Ordering::Greater => Err(code_invariant_error(format!(
                "Try abort incarnation {} > self.next_incarnation_to_abort = {}",
                incarnation, prev_value,
            ))),
        }
    }

    /// 标记交易执行已完成。
    ///
    /// 交易执行结束时调用，无论执行成功还是执行期间已被 abort。它根据当前状态更新交易：
    /// - Executing -> Executed（执行成功）。
    /// - Aborted -> incarnation 递增后的 PendingScheduling（准备重新执行）。
    ///
    /// # 参数
    /// - `finished_incarnation`：刚完成执行的 incarnation。
    ///
    /// # 返回
    /// - `Ok(Some(deferred module validation requirements))`：记录 finish 时执行仍有效；没有
    ///   requirement 时集合为空。具体来说：
    ///   - 从 Executing 转到 Executed 时返回 `Ok(Some(requirements))`。
    ///   - 从 Aborted 转到 PendingScheduling 时返回 `Ok(None)`。
    /// - `Err`：当前状态不允许 finish execution。
    pub(crate) fn finish_execution(
        &self,
        txn_idx: TxnIndex,
        finished_incarnation: Incarnation,
    ) -> Result<Option<BTreeSet<ModuleId>>, PanicError> {
        // TODO(BlockSMTv2): 支持等待 worker 后，在这里处理唤醒延迟。

        let status = &self.statuses[txn_idx as usize];
        let status_guard = &mut *status.status_with_incarnation.lock();

        // 交易 incarnation 只能在前一 incarnation 同时完成 finish_execution 和 start_abort 后递增。
        // 但 finish_execution 每个 incarnation 只会调用一次，因此这里的 incarnation 必须匹配。
        if status_guard.incarnation() != finished_incarnation {
            return Err(code_invariant_error(format!(
                "Finish execution of incarnation {}, but inner status {:?}",
                finished_incarnation, status_guard,
            )));
        }

        match status_guard.status {
            SchedulingStatus::Executing(_) => {
                let requirements = if let SchedulingStatus::Executing(requirements) =
                    std::mem::replace(&mut status_guard.status, SchedulingStatus::Executed)
                {
                    requirements
                } else {
                    unreachable!("In Executing variant match arm");
                };

                let new_status_flag = if status.is_stalled() {
                    DependencyStatus::ShouldDefer
                } else {
                    DependencyStatus::IsSafe
                };
                status.swap_dependency_status_any(
                    &[DependencyStatus::WaitForExecution],
                    new_status_flag,
                    "finish_execution",
                )?;

                Ok(Some(requirements))
            },
            SchedulingStatus::Aborted => {
                self.to_pending_scheduling(txn_idx, status_guard, finished_incarnation + 1, true);
                Ok(None)
            },
            SchedulingStatus::PendingScheduling | SchedulingStatus::Executed => {
                Err(code_invariant_error(format!(
                    "Status update to Executed failed, previous inner status {:?}",
                    status_guard
                )))
            },
        }
    }

    /// 完成某个交易 incarnation 的 abort，是两阶段 abort 的第二步。
    ///
    /// 它必须在成功 [ExecutionStatuses::start_abort] 后调用，并更新交易状态：
    /// - Executing -> Aborted。
    /// - Executed -> 当 start_next_incarnation 为 false 时，进入 incarnation 递增后的
    ///   PendingScheduling；为 true 时，直接 Executed -> Executing。
    /// start_next_incarnation 为 true 表示调用方想立即开始下一 incarnation，不经过中间的
    /// PendingScheduling，也不经过 ExecutionQueueManager。这对提交交易时的重执行很有用，否则
    /// remove_stall 等路径可能把重执行分配给另一个 worker。
    ///
    /// # 参数
    /// - `aborted_incarnation`：正在 abort 的 incarnation。
    /// - `start_next_incarnation`：为 true 时，状态必须是 Executed，否则返回不变量错误 /
    ///   PanicError。此时会在持有状态锁期间直接开始下一 incarnation。
    ///
    /// # 返回
    /// - `Ok(())`：abort 成功完成。
    /// - `Err`：abort 无法完成，例如 incarnation 或状态不匹配。
    pub(crate) fn finish_abort(
        &self,
        txn_idx: TxnIndex,
        aborted_incarnation: Incarnation,
        start_next_incarnation: bool,
    ) -> Result<(), PanicError> {
        let status = &self.statuses[txn_idx as usize];
        let new_incarnation = aborted_incarnation + 1;
        // 这里只确认调用方已经通过 `start_abort()` 的单调门闩；不依赖该原子发布其它数据。
        // 随后的状态检查和修改在 `status_with_incarnation` 锁内完成。
        if status.next_incarnation_to_abort.load(Ordering::Relaxed) != new_incarnation {
            // 调用方必须已经成功执行 start_abort；在这里完成 abort 前，更高 incarnation 不能开始。
            return Err(code_invariant_error(format!(
                "Finish abort of incarnation {}, self.next_incarnation_to_abort = {}",
                aborted_incarnation,
                status.next_incarnation_to_abort.load(Ordering::Relaxed),
            )));
        }

        {
            let status_guard = &mut *status.status_with_incarnation.lock();
            if status_guard.already_aborted(aborted_incarnation)
                || status_guard.never_started_execution(aborted_incarnation)
            {
                return Err(code_invariant_error(format!(
                    "Finish abort of incarnation {}, but inner status {:?}",
                    aborted_incarnation, status_guard
                )));
            }

            match status_guard.status {
                SchedulingStatus::Executing(_) => {
                    if start_next_incarnation {
                        return Err(code_invariant_error(format!(
                            "Finish abort for txn_idx: {} incarnation: {} w. start_next_incarnation \
                            expected Executed Status, got Executing",
                            txn_idx, aborted_incarnation
                        )));
                    }

                    // incarnation 已 abort，模块 validation requirements 不再相关。
                    status_guard.status = SchedulingStatus::Aborted;
                    status.swap_dependency_status_any(
                        &[DependencyStatus::WaitForExecution],
                        DependencyStatus::ShouldDefer,
                        "finish_abort",
                    )?;
                },
                SchedulingStatus::Executed => {
                    self.to_pending_scheduling(
                        txn_idx,
                        status_guard,
                        new_incarnation,
                        !start_next_incarnation,
                    );
                    if start_next_incarnation {
                        let started_incarnation = self.to_executing(txn_idx, status_guard)?;
                        if Some(aborted_incarnation + 1) != started_incarnation {
                            return Err(code_invariant_error(format!(
                                "Finish abort started incarnation {:?} != expected {}",
                                txn_idx,
                                aborted_incarnation + 1
                            )));
                        }
                    }
                },
                SchedulingStatus::PendingScheduling | SchedulingStatus::Aborted => {
                    return Err(code_invariant_error(format!(
                        "Status update to Aborted failed, previous inner status {:?}",
                        status_guard
                    )));
                },
            }
        }

        Ok(())
    }

    /// 检查某个 incarnation 是否已经标记为 abort。
    ///
    /// 常见用途是在执行中检查当前 incarnation 是否因读取被 push invalidation 而并发标记为 abort。
    /// 如果是，executor 可以提前返回并丢弃结果。
    #[inline]
    pub(crate) fn already_started_abort(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> bool {
        // 执行中轮询只需要看到 abort 门闩是否已越过当前 incarnation。`Relaxed` 不发布输出；
        // 即使读到稍旧值，后续 finish 路径仍会在状态锁下处理一致性。
        self.statuses[txn_idx as usize]
            .next_incarnation_to_abort
            .load(Ordering::Relaxed)
            > incarnation
    }

    /// 检查交易是否已准备好调度且未 stalled。scheduler 用它判断交易是否应进入执行考虑范围。
    pub(crate) fn pending_scheduling_and_not_stalled(&self, txn_idx: TxnIndex) -> bool {
        let status = &self.statuses[txn_idx as usize];
        let guard = status.status_with_incarnation.lock();
        guard.pending_scheduling().is_some() && !status.is_stalled()
    }

    /// 检查 dependency status 是否为 IsSafe。
    ///
    /// scheduler 移除先前传播的 stall 信号时会使用它。由于 stall 机制本身是 best-effort，使用
    /// 这个无锁 shortcut 是安全的。
    pub(crate) fn shortcut_executed_and_not_stalled(&self, txn_idx: usize) -> bool {
        let status = &self.statuses[txn_idx];
        status.dependency_shortcut.load(Ordering::Relaxed) == DependencyStatus::IsSafe as u8
    }

    pub(crate) fn ever_executed(&self, txn_idx: TxnIndex) -> bool {
        self.statuses[txn_idx as usize]
            .status_with_incarnation
            .lock()
            .ever_executed()
    }

    pub(crate) fn is_executed(&self, txn_idx: TxnIndex) -> bool {
        self.statuses[txn_idx as usize]
            .status_with_incarnation
            .lock()
            .is_executed()
    }

    pub(crate) fn incarnation(&self, txn_idx: TxnIndex) -> Incarnation {
        self.statuses[txn_idx as usize]
            .status_with_incarnation
            .lock()
            .incarnation()
    }

    // 如果交易正在执行或已执行，当更低索引交易提交了模块发布时，它可能需要 module validation。
    // validation requirement 绑定到返回的特定 incarnation；如果该 incarnation 在执行 validation
    // 前已 abort，就可以安全跳过。交易执行中时，读集只保存在本地，其他 worker 无法校验；此时
    // boolean 为 true，表示调用方可能要调用
    // [ExecutionStatuses::add_module_validation_requirement]，把 requirement 记录到执行完成后处理。
    // 如果 incarnation 已经执行完成，boolean 为 false，调用方可直接处理。
    //
    // # 返回
    // - `Some((incarnation, is_executing))`：交易需要 module validation。
    // - `None`：交易不处于 executing/executed。
    pub(crate) fn requires_module_validation(
        &self,
        txn_idx: TxnIndex,
    ) -> Option<(Incarnation, bool)> {
        let status = &self.statuses[txn_idx as usize];
        let status_guard = status.status_with_incarnation.lock();

        match status_guard.status {
            SchedulingStatus::Executing(_) => Some((status_guard.incarnation(), true)),
            SchedulingStatus::Executed => Some((status_guard.incarnation(), false)),
            SchedulingStatus::PendingScheduling | SchedulingStatus::Aborted => None,
        }
    }

    /// 如果交易正在执行，但已有模块发布要求校验其 module reads，则把 requirement 记录到状态中，
    /// 等执行完成后处理；abort 会清除这些 requirement。
    ///
    /// # 参数
    /// - `txn_idx`：交易索引。
    /// - `incarnation`：incarnation 编号。
    /// - `requirements`：需要校验的 module IDs。
    ///
    /// # 返回
    /// - `Ok(Some(true))`：requirements 已被延后。
    /// - `Ok(Some(false))`：requirements 未延后，必须由调用方（即专用 worker）处理，因为执行已完成。
    /// - `Ok(None)`：requirements 不再相关，因为对应 incarnation 已经 abort。
    /// - `Err`：不变量冲突，例如试图校验未来 incarnation。
    pub(crate) fn defer_module_validation(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        requirements: &BTreeSet<ModuleId>,
    ) -> Result<Option<bool>, PanicError> {
        let status = &self.statuses[txn_idx as usize];
        let mut status_guard = status.status_with_incarnation.lock();

        if status_guard.incarnation() < incarnation {
            return Err(code_invariant_error(format!(
                "Deferring module validation for txn_idx: {} incarnation: {} < incarnation to validate {}",
                txn_idx, status_guard.incarnation(), incarnation
            )));
        }
        if status_guard.incarnation() > incarnation {
            // 更高 incarnation 已经创建，无需处理。
            return Ok(None);
        }

        match &mut status_guard.status {
            SchedulingStatus::PendingScheduling => Err(code_invariant_error(format!(
                "Deferring module validation for txn_idx: {} incarnation: {} is pending scheduling",
                txn_idx,
                status_guard.incarnation()
            ))),
            SchedulingStatus::Executing(stored_requirements) => {
                // 如有需要，可把 clone 移出临界区。
                stored_requirements.extend(requirements.iter().cloned());
                Ok(Some(true))
            },
            SchedulingStatus::Executed => Ok(Some(false)),
            SchedulingStatus::Aborted => {
                // 已经 abort，无需处理。
                Ok(None)
            },
        }
    }
}

// 私有接口。
impl ExecutionStatuses {
    // 将内部状态更新为带新 incarnation 的 PendingScheduling，同时把 dependency shortcut 更新为
    // ShouldDefer。调用方必须持有 InnerStatus 锁；这一点由 &mut 参数约束。
    fn to_pending_scheduling(
        &self,
        txn_idx: TxnIndex,
        status_guard: &mut StatusWithIncarnation,
        new_incarnation: Incarnation,
        add_to_schedule: bool,
    ) {
        let status = &self.statuses[txn_idx as usize];
        // 更新内部状态。
        status_guard.status = SchedulingStatus::PendingScheduling;
        status_guard.incarnation = new_incarnation;

        // 在锁保护下更新 shortcut。
        status
            .dependency_shortcut
            .store(DependencyStatus::ShouldDefer as u8, Ordering::Relaxed);

        if add_to_schedule && !status.is_stalled() {
            // 需要把交易调度为重新执行。如果当前 stalled，则调度延后到 remove_stall。
            self.execution_queue_manager
                .add_to_schedule(new_incarnation == 1, txn_idx);
        }
    }

    fn to_executing(
        &self,
        txn_idx: TxnIndex,
        status_guard: &mut StatusWithIncarnation,
    ) -> Result<Option<Incarnation>, PanicError> {
        let status = &self.statuses[txn_idx as usize];
        let ret = status_guard.start_executing();
        if ret.is_some() {
            // 状态为 PendingScheduling 时，dependency status 应是 WaitForExecution（默认值或在
            // abort 持锁期间设置）。
            status.swap_dependency_status_any(
                &[DependencyStatus::ShouldDefer],
                DependencyStatus::WaitForExecution,
                "start_executing",
            )?;
        }
        Ok(ret)
    }
}

impl ExecutionStatus {
    pub(crate) fn new() -> Self {
        Self {
            status_with_incarnation: CachePadded::new(Mutex::new(StatusWithIncarnation::new())),
            next_incarnation_to_abort: CachePadded::new(AtomicU32::new(0)),
            dependency_shortcut: CachePadded::new(AtomicU8::new(
                DependencyStatus::ShouldDefer as u8,
            )),
            num_stalls: CachePadded::new(AtomicU32::new(0)),
        }
    }

    /// 对 dependency status 执行原子 swap，并检查旧值是否属于预期集合。
    ///
    /// 本实现中，所有 status 更新都应在持有 InnerStatus 锁时完成；确保这一点是调用方责任。
    /// 这里使用 `Relaxed`，因为该 atomic 只是锁保护状态的无锁摘要，不发布额外数据；正确性同步
    /// 来自 InnerStatus 的互斥锁和状态机约束。
    ///
    /// # 参数
    /// - `expected_values`：当前 status flag 允许的旧值集合。
    /// - `new_value`：要设置的新 status flag。
    /// - `context`：用于错误消息的调用上下文。
    ///
    /// # 返回
    /// - `Ok(prev)`：swap 成功，并返回旧值。
    /// - `Err(PanicError)`：旧值不属于预期集合。
    fn swap_dependency_status_any(
        &self,
        expected_values: &[DependencyStatus],
        new_value: DependencyStatus,
        context: &'static str,
    ) -> Result<DependencyStatus, PanicError> {
        let prev = DependencyStatus::from_u8(
            self.dependency_shortcut
                .swap(new_value as u8, Ordering::Relaxed),
        )?;
        // 如有需要，可通过优化 expected values 表示来避免这次查找。
        if !expected_values.contains(&prev) {
            return Err(code_invariant_error(format!(
                "Incorrect dependency status in {}: expected one of {:?}, found {:?}",
                context, expected_values, prev,
            )));
        }
        Ok(prev)
    }

    pub(crate) fn is_stalled(&self) -> bool {
        // 这是调度状态的快速读取；0/非 0 边界由 add/remove 的 `SeqCst` 更新维护，
        // 本读取不承担数据发布或锁外状态修改职责。
        self.num_stalls.load(Ordering::Relaxed) > 0
    }
}

// 测试接口。
#[cfg(test)]
impl ExecutionStatuses {
    pub(crate) fn new_for_test(
        execution_queue_manager: ExecutionQueueManager,
        statuses: Vec<ExecutionStatus>,
    ) -> Self {
        Self {
            statuses: statuses.into_iter().map(CachePadded::new).collect(),
            execution_queue_manager: CachePadded::new(execution_queue_manager),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.statuses.len()
    }

    pub(crate) fn get_status_mut(&mut self, txn_idx: TxnIndex) -> &mut ExecutionStatus {
        &mut self.statuses[txn_idx as usize]
    }

    pub(crate) fn get_status(&self, txn_idx: TxnIndex) -> &ExecutionStatus {
        &self.statuses[txn_idx as usize]
    }
}

#[cfg(test)]
impl ExecutionStatus {
    pub(crate) fn new_for_test(
        status_with_incarnation: StatusWithIncarnation,
        num_stalls: u32,
    ) -> Self {
        let incarnation = status_with_incarnation.incarnation();
        let shortcut = match status_with_incarnation.status {
            SchedulingStatus::PendingScheduling | SchedulingStatus::Aborted => {
                DependencyStatus::ShouldDefer
            },
            SchedulingStatus::Executing(_) => DependencyStatus::WaitForExecution,
            SchedulingStatus::Executed => {
                if num_stalls == 0 {
                    DependencyStatus::IsSafe
                } else {
                    DependencyStatus::ShouldDefer
                }
            },
        };
        Self {
            status_with_incarnation: CachePadded::new(Mutex::new(status_with_incarnation)),
            next_incarnation_to_abort: CachePadded::new(AtomicU32::new(incarnation)),
            dependency_shortcut: CachePadded::new(AtomicU8::new(shortcut as u8)),
            num_stalls: CachePadded::new(AtomicU32::new(num_stalls)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use claims::{assert_err, assert_none, assert_ok, assert_ok_eq, assert_some_eq};
    use test_case::test_case;

    fn assert_simple_status_state(
        status: &ExecutionStatus,
        exp_num_stalls: u32,
        exp_incarnation: Incarnation,
        exp_dependency_shortcut: u8,
    ) {
        assert_eq!(
            status.status_with_incarnation.lock().incarnation,
            exp_incarnation
        );
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), exp_num_stalls);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            exp_dependency_shortcut
        );
        assert_eq!(
            status.next_incarnation_to_abort.load(Ordering::Relaxed),
            exp_incarnation
        );
        // TODO(BlockSMTv2): 支持等待和依赖解析后，在这里补充测试。
    }

    fn check_after_finish_and_abort(
        statuses: &ExecutionStatuses,
        txn_idx: TxnIndex,
        expected_incarnation: Incarnation,
        stall_before_finish: bool,
    ) {
        let status = &statuses.statuses[txn_idx as usize];
        assert_eq!(
            status.status_with_incarnation.lock().status,
            SchedulingStatus::PendingScheduling
        );
        assert_simple_status_state(
            status,
            if stall_before_finish { 1 } else { 0 },
            expected_incarnation,
            DependencyStatus::ShouldDefer as u8,
        );

        if stall_before_finish {
            assert_ok_eq!(statuses.remove_stall(txn_idx), true);
        }
        statuses
            .execution_queue_manager
            .assert_execution_queue(&vec![txn_idx]);
    }

    #[test_case(false)]
    #[test_case(true)]
    fn status_cycle_with_finish_and_resolve(stall_before_finish: bool) {
        let txn_idx = 0;
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new(),
            ]);
        let status = statuses.get_status(txn_idx);

        assert_eq!(
            status.status_with_incarnation.lock().status,
            SchedulingStatus::PendingScheduling
        );
        assert_simple_status_state(status, 0, 0, DependencyStatus::ShouldDefer as u8);

        // 与 start 兼容；与 abort 和 finish 不兼容。
        for i in [0, 2] {
            assert_err!(statuses.finish_execution(txn_idx, i));
            assert_err!(statuses.finish_abort(txn_idx, i, false));
        }
        assert_some_eq!(statuses.start_executing(txn_idx).unwrap(), 0);

        assert_eq!(
            status.status_with_incarnation.lock().status,
            SchedulingStatus::Executing(BTreeSet::new())
        );
        assert_simple_status_state(status, 0, 0, DependencyStatus::WaitForExecution as u8);

        // 只与 finish(0) 和 finish_abort(0) 兼容；这里测试 finish。
        assert_none!(statuses.start_executing(txn_idx).unwrap());
        assert_err!(statuses.finish_abort(txn_idx, 1, false));
        assert_err!(statuses.finish_execution(txn_idx, 1));
        if stall_before_finish {
            assert_ok_eq!(statuses.add_stall(txn_idx), true);
        }
        assert_ok!(statuses.finish_execution(txn_idx, 0));

        assert_eq!(
            status.status_with_incarnation.lock().status,
            SchedulingStatus::Executed
        );
        assert_simple_status_state(
            status,
            if stall_before_finish { 1 } else { 0 },
            0,
            if stall_before_finish {
                DependencyStatus::ShouldDefer as u8
            } else {
                DependencyStatus::IsSafe as u8
            },
        );

        // 只与 abort(0) 兼容。
        assert_none!(statuses.start_executing(txn_idx).unwrap());
        assert_err!(statuses.finish_execution(txn_idx, 0));
        assert_err!(statuses.finish_execution(txn_idx, 1));
        assert_err!(statuses.finish_abort(txn_idx, 1, false));

        statuses
            .execution_queue_manager
            .assert_execution_queue(&vec![]);
        assert_ok_eq!(statuses.start_abort(txn_idx, 0), true);
        assert_ok!(statuses.finish_abort(txn_idx, 0, false));
        if stall_before_finish {
            // 不重新调度，延后到 remove_stall。
            statuses
                .execution_queue_manager
                .assert_execution_queue(&vec![]);
        }

        assert_ok_eq!(statuses.start_abort(txn_idx, 0), false);
        check_after_finish_and_abort(&statuses, txn_idx, 1, stall_before_finish);
    }

    #[test_case(false)]
    #[test_case(true)]
    fn status_cycle_with_abort_and_resolve(stall_before_finish: bool) {
        let txn_idx = 0;
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new(),
            ]);
        let status = statuses.get_status(txn_idx);

        *status.status_with_incarnation.lock() =
            StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 5);
        status.next_incarnation_to_abort.store(5, Ordering::Relaxed);
        assert_simple_status_state(status, 0, 5, DependencyStatus::ShouldDefer as u8);

        // 与 start 兼容；与 abort 和 finish 不兼容。
        for i in 0..5 {
            // 过期调用。
            assert_ok_eq!(statuses.start_abort(txn_idx, i), false);
            assert_err!(statuses.finish_abort(txn_idx, i, false));
            // 要到达 incarnation 5，之前必须已经调用过。
            assert_err!(statuses.finish_execution(txn_idx, i));
            // incarnation 5 尚未开始执行前，这些调用不可能成立。
            assert_err!(statuses.finish_execution(txn_idx, 5 + i));
            assert_err!(statuses.finish_abort(txn_idx, 5 + i, false));
        }
        assert_some_eq!(statuses.start_executing(txn_idx).unwrap(), 5);

        assert_eq!(
            *status.status_with_incarnation.lock(),
            StatusWithIncarnation::new_for_test(SchedulingStatus::Executing(BTreeSet::new()), 5)
        );
        assert_simple_status_state(status, 0, 5, DependencyStatus::WaitForExecution as u8);

        // 只与 finish(5) 和 finish_abort(5) 兼容；这里测试 abort。
        assert_none!(statuses.start_executing(txn_idx).unwrap());
        assert_ok_eq!(statuses.start_abort(txn_idx, 4), false);
        assert_err!(statuses.finish_abort(txn_idx, 4, false));
        assert_err!(statuses.finish_execution(txn_idx, 4));
        assert_err!(statuses.finish_execution(txn_idx, 6));
        assert_err!(statuses.finish_abort(txn_idx, 6, false));

        assert_eq!(status.next_incarnation_to_abort.load(Ordering::Relaxed), 5);
        assert_ok_eq!(statuses.start_abort(txn_idx, 5), true);
        assert_eq!(status.next_incarnation_to_abort.load(Ordering::Relaxed), 6);
        assert_ok!(statuses.finish_abort(txn_idx, 5, false));
        assert_eq!(status.next_incarnation_to_abort.load(Ordering::Relaxed), 6);
        assert_eq!(status.status_with_incarnation.lock().incarnation(), 5);
        // finish_execution 尚未发生，因此不会重新调度。
        statuses
            .execution_queue_manager
            .assert_execution_queue(&vec![]);

        assert_eq!(
            *status.status_with_incarnation.lock(),
            StatusWithIncarnation::new_for_test(SchedulingStatus::Aborted, 5)
        );
        // 只与 finish_execution(5) 兼容。
        assert_none!(statuses.start_executing(txn_idx).unwrap());
        assert_ok_eq!(statuses.start_abort(txn_idx, 5), false);
        assert_err!(statuses.finish_abort(txn_idx, 5, false));
        assert_err!(statuses.finish_execution(txn_idx, 4));
        assert_err!(statuses.finish_execution(txn_idx, 6));
        assert_err!(statuses.finish_abort(txn_idx, 6, false));

        if stall_before_finish {
            assert_ok_eq!(statuses.add_stall(txn_idx), true);
        }
        // 从 aborted 状态 finish execution，必须返回 Ok(false)。
        assert_ok_eq!(statuses.start_abort(txn_idx, 5), false);
        assert_err!(statuses.finish_abort(txn_idx, 5, false));
        assert_none!(statuses.finish_execution(txn_idx, 5).unwrap());
        assert_eq!(status.status_with_incarnation.lock().incarnation(), 6);

        check_after_finish_and_abort(&statuses, 0, 6, stall_before_finish);
    }

    #[test]
    fn status_with_incarnation() {
        let status = StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 5);
        assert_eq!(status.incarnation(), 5);
        assert!(!status.is_executed());
        assert_some_eq!(status.pending_scheduling(), 5);
        assert!(status.already_aborted(4));
        assert!(status.already_aborted(1));
        assert!(!status.already_aborted(5));
        assert!(status.never_started_execution(5));
        assert!(status.never_started_execution(6));
        assert!(!status.never_started_execution(0));
        assert!(!status.never_started_execution(4));

        let status =
            StatusWithIncarnation::new_for_test(SchedulingStatus::Executing(BTreeSet::new()), 6);
        assert_eq!(status.incarnation(), 6);
        assert!(!status.is_executed());
        assert_none!(status.pending_scheduling());
        assert!(status.already_aborted(5));
        assert!(status.already_aborted(0));
        assert!(!status.already_aborted(6));
        assert!(status.never_started_execution(7));
        assert!(!status.never_started_execution(6));
        assert!(!status.never_started_execution(0));

        let status = StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 7);
        assert_eq!(status.incarnation(), 7);
        assert!(status.is_executed());
        assert_none!(status.pending_scheduling());
        assert!(status.already_aborted(6));
        assert!(status.already_aborted(2));
        assert!(!status.already_aborted(7));
        assert!(status.never_started_execution(8));
        assert!(!status.never_started_execution(7));
        assert!(!status.never_started_execution(0));

        let status = StatusWithIncarnation::new_for_test(SchedulingStatus::Aborted, 8);
        assert_eq!(status.incarnation(), 8);
        assert!(!status.is_executed());
        assert_none!(status.pending_scheduling());
        assert!(status.already_aborted(8));
        assert!(status.already_aborted(3));
        assert!(!status.already_aborted(9));
        assert!(status.never_started_execution(9));
        assert!(!status.never_started_execution(8));
        assert!(!status.never_started_execution(1));
    }

    #[test]
    fn stall_executed_status() {
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 5),
                    0,
                ),
            ]);
        let executed_status = statuses.get_status(0);

        // 断言 new_for_test 提供了正确初始状态。
        executed_status
            .dependency_shortcut
            .store(DependencyStatus::IsSafe as u8, Ordering::Relaxed);
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 0);

        assert_ok_eq!(statuses.add_stall(0), true);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 1);

        // 对已经 stalled 的状态继续添加 stall，应返回 false。
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 4);

        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 2);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_ok_eq!(statuses.remove_stall(0), true);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::IsSafe as u8
        );
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 0);

        assert_ok_eq!(statuses.add_stall(0), true);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 1);
        assert_ok_eq!(statuses.remove_stall(0), true);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::IsSafe as u8
        );
        assert_ok_eq!(statuses.add_stall(0), true);
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_eq!(
            executed_status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        assert_eq!(executed_status.num_stalls.load(Ordering::Relaxed), 2);
        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_ok_eq!(statuses.remove_stall(0), true);
        assert_err!(statuses.remove_stall(0));
    }

    #[test_case(false)]
    #[test_case(true)]
    fn stall_executing_or_aborted(executing: bool) {
        let (status, expected_flag) = if executing {
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        5,
                    ),
                    0,
                ),
                DependencyStatus::WaitForExecution as u8,
            )
        } else {
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Aborted, 5),
                    0,
                ),
                DependencyStatus::ShouldDefer as u8,
            )
        };

        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![status]);
        let status = statuses.get_status(0);

        // add_stalls 正常工作，但不改变 dependency shortcut flag。
        assert_ok_eq!(statuses.add_stall(0), true);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            expected_flag
        );
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 1);
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_ok_eq!(statuses.add_stall(0), false);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 3);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            expected_flag
        );

        // remove_stalls 正常工作，但不改变 dependency shortcut flag。
        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_ok_eq!(statuses.remove_stall(0), false);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 1);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            expected_flag
        );
        assert_ok_eq!(statuses.remove_stall(0), true);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 0);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            expected_flag
        );

        assert_err!(statuses.remove_stall(0));
    }

    #[test]
    fn add_remove_stall_simple_scheduling() {
        let executed_once_max_idx = 1;
        let statuses = ExecutionStatuses::new_for_test(
            ExecutionQueueManager::new_for_test(executed_once_max_idx),
            vec![
                ExecutionStatus::new(),
                ExecutionStatus::new(),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    1,
                ),
            ],
        );
        let manager = &statuses.get_execution_queue_manager();

        assert_err!(statuses.add_stall(0));
        assert_err!(statuses.add_stall(1));
        assert_ok_eq!(statuses.remove_stall(2), true);
        // 不重新调度：new incarnation = 1 且 idx > executed_once_max_idx。
        manager.assert_execution_queue(&vec![]);

        manager.add_to_schedule(false, 2);
        manager.assert_execution_queue(&vec![2]);
        assert_ok_eq!(statuses.add_stall(2), true);
        manager.assert_execution_queue(&vec![]);
    }

    #[test_case(1, 9)]
    #[test_case(1, 10)]
    #[test_case(2, 8)]
    #[test_case(2, 12)]
    #[test_case(2, 10)]
    fn stall_pending_scheduling(incarnation: Incarnation, txn_idx: TxnIndex) {
        let mut statuses = ExecutionStatuses::new_for_test(
            ExecutionQueueManager::new_for_test(10),
            (0..20).map(|_| ExecutionStatus::new()).collect(),
        );

        *statuses.get_status_mut(txn_idx) = ExecutionStatus::new_for_test(
            StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, incarnation),
            0,
        );
        let manager = &statuses.get_execution_queue_manager();
        let status = &statuses.get_status(txn_idx);

        // add_stalls 正常工作，但不改变 dependency shortcut flag。
        manager.add_to_schedule(false, txn_idx);
        manager.assert_execution_queue(&vec![txn_idx]);
        assert_ok_eq!(statuses.add_stall(txn_idx), true);
        manager.assert_execution_queue(&vec![]);

        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 1);
        assert_ok_eq!(statuses.add_stall(txn_idx), false);
        assert_ok_eq!(statuses.add_stall(txn_idx), false);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 3);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );

        // remove_stalls 正常工作，但不改变 dependency shortcut flag。
        assert_ok_eq!(statuses.remove_stall(txn_idx), false);
        assert_ok_eq!(statuses.remove_stall(txn_idx), false);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 1);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        manager.assert_execution_queue(&vec![]);

        // remove_stalls 使用相似但反向的测试流程。
        assert_ok_eq!(statuses.remove_stall(txn_idx), true);
        assert_eq!(status.num_stalls.load(Ordering::Relaxed), 0);
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
        manager.assert_execution_queue(&vec![txn_idx]);
        assert_err!(statuses.remove_stall(txn_idx));
    }

    fn set_shortcut_to_safe_or_provided(
        status: &ExecutionStatus,
        case: bool,
        provided_shortcut: u8,
    ) {
        status.dependency_shortcut.store(
            if case {
                DependencyStatus::IsSafe as u8
            } else {
                provided_shortcut
            },
            Ordering::Relaxed,
        );
    }

    #[test_case(false)]
    #[test_case(true)]
    fn set_executing_flag_err(case: bool) {
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new(),
            ]);
        let status = &statuses.get_status(0);
        // 故意破坏不变量：不把状态从 PendingScheduling 改走，却更新 dependency shortcut flag。
        set_shortcut_to_safe_or_provided(status, case, DependencyStatus::WaitForExecution as u8);
        assert_err!(statuses.start_executing(0));
    }

    #[test_case(true)]
    #[test_case(false)]
    fn to_pending_scheduling(add_to_schedule: bool) {
        let mut statuses = ExecutionStatuses::new_for_test(
            ExecutionQueueManager::new_for_test(10),
            (0..20).map(|_| ExecutionStatus::new()).collect(),
        );

        // 这些状态下交易不应被重新调度：
        // - 已 stalled；
        // - new_incarnation = 1 且 idx > 10。
        for (status, txn_idx) in [
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 0),
                    1,
                ),
                9u32,
            ),
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 0),
                    0,
                ),
                12u32,
            ),
        ] {
            *statuses.get_status_mut(txn_idx) = status;
            let status = &statuses.get_status(txn_idx);
            assert!(!statuses.pending_scheduling_and_not_stalled(txn_idx));
            assert_eq!(status.status_with_incarnation.lock().incarnation(), 0);

            statuses.to_pending_scheduling(
                txn_idx,
                &mut status.status_with_incarnation.lock(),
                1,
                add_to_schedule,
            );

            assert_eq!(status.status_with_incarnation.lock().incarnation(), 1);
            assert_eq!(
                status.dependency_shortcut.load(Ordering::Relaxed),
                DependencyStatus::ShouldDefer as u8
            );
            assert_eq!(
                statuses.pending_scheduling_and_not_stalled(txn_idx),
                !status.is_stalled()
            );
            statuses
                .get_execution_queue_manager()
                .assert_execution_queue(&vec![]);
        }

        // 最后这些情况应被调度：
        // - new incarnation > 1 且 idx < 10；
        // - new incarnation > 1 且 idx > 10；
        // - new incarnation = 1 且 idx = 10。
        let mut expected_queue = vec![];
        for (status, txn_idx) in [
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 5),
                    0,
                ),
                8u32,
            ),
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 5),
                    0,
                ),
                13u32,
            ),
            (
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 0),
                    0,
                ),
                10u32,
            ),
        ] {
            *statuses.get_status_mut(txn_idx) = status;
            let status = &statuses.get_status(txn_idx);
            // 复核 new_for_test 提供的预期状态。
            assert!(statuses.is_executed(txn_idx));
            assert_eq!(
                status.dependency_shortcut.load(Ordering::Relaxed),
                DependencyStatus::IsSafe as u8
            );
            assert!(!statuses.pending_scheduling_and_not_stalled(txn_idx));

            let new_incarnation = status.next_incarnation_to_abort.load(Ordering::Relaxed) + 1;
            statuses.to_pending_scheduling(
                txn_idx,
                &mut status.status_with_incarnation.lock(),
                new_incarnation,
                add_to_schedule,
            );

            assert_eq!(
                status.status_with_incarnation.lock().incarnation(),
                new_incarnation
            );
            assert_eq!(
                status.dependency_shortcut.load(Ordering::Relaxed),
                DependencyStatus::ShouldDefer as u8
            );
            assert_eq!(
                statuses.pending_scheduling_and_not_stalled(txn_idx),
                !status.is_stalled()
            );

            if add_to_schedule {
                expected_queue.push(txn_idx);
            }
            statuses
                .get_execution_queue_manager()
                .assert_execution_queue(&expected_queue);
        }
    }

    #[test_case(DependencyStatus::IsSafe)]
    #[test_case(DependencyStatus::ShouldDefer)]
    fn assert_finish_execution_status(dependency_status: DependencyStatus) {
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new(),
            ]);
        let status = &statuses.get_status(0);
        // 转换到 Executing 状态。
        assert_some_eq!(statuses.start_executing(0).unwrap(), 0);
        // 破坏不变量：只重置 dependency shortcut flag。
        status
            .dependency_shortcut
            .store(dependency_status as u8, Ordering::Relaxed);

        assert_err!(statuses.finish_execution(0, 0));
    }

    #[test]
    fn remove_stall_err_senarios() {
        let mut statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new(),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 1),
                    0,
                ),
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::PendingScheduling, 0),
                    1,
                ),
            ]);

        for wrong_shortcut in [DependencyStatus::WaitForExecution as u8, 100] {
            *statuses.get_status_mut(0) = ExecutionStatus::new_for_test(
                StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 0),
                2,
            );

            // remove_stall 按预期成功。
            assert_ok_eq!(statuses.remove_stall(0), false);
            assert_eq!(statuses.get_status(0).num_stalls.load(Ordering::Relaxed), 1);

            statuses
                .get_status_mut(0)
                .dependency_shortcut
                .store(wrong_shortcut, Ordering::Relaxed);
            // 原本会成功的正常 removal 现在应返回错误。
            assert_err!(statuses.remove_stall(0));
        }

        // txn 1 的 stalls 数为 0。
        assert_err!(statuses.remove_stall(1));
        // txn 2 是 incarnation 0，应返回错误。
        assert_err!(statuses.remove_stall(2));
    }

    #[test]
    fn remove_stall_recheck() {
        // Executed 且 stalled 的状态。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, 0),
                    1,
                ),
            ]);
        let status = &statuses.get_status(0);

        rayon::scope(|s| {
            // 获取锁以阻塞 remove_stall 调用。
            let guard = status.status_with_incarnation.lock();

            s.spawn(|_| {
                // 主线程稍后递增 stall count，因此这里返回 false。
                assert_ok_eq!(statuses.remove_stall(0), false);
            });

            while status.num_stalls.load(Ordering::Relaxed) != 0 {}
            status.num_stalls.fetch_add(1, Ordering::Relaxed);
            drop(guard);
        });

        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::ShouldDefer as u8
        );
    }

    #[test]
    fn defer_module_validation_scenarios() {
        use move_core_types::{account_address::AccountAddress, identifier::Identifier};

        let txn_idx = 0;
        let incarnation = 1;

        // 创建若干测试 module IDs。
        let module_id1 = ModuleId::new(AccountAddress::ZERO, Identifier::new("module1").unwrap());
        let module_id2 = ModuleId::new(AccountAddress::ZERO, Identifier::new("module2").unwrap());

        let requirements1 = BTreeSet::from([module_id1.clone()]);
        let requirements2 = BTreeSet::from([module_id2.clone()]);
        let merged_requirements = BTreeSet::from([module_id1.clone(), module_id2.clone()]);

        // 场景 1：Executing 状态，应延后 requirements（Ok(Some(true))）。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        incarnation,
                    ),
                    0,
                ),
            ]);
        // 添加 requirements。
        assert_some_eq!(
            statuses
                .defer_module_validation(txn_idx, incarnation, &requirements1)
                .unwrap(),
            true
        );
        assert_some_eq!(
            statuses
                .defer_module_validation(txn_idx, incarnation, &requirements2)
                .unwrap(),
            true
        );
        // finish execution 应返回两个 requirements。
        let returned_requirements = assert_ok!(statuses.finish_execution(txn_idx, incarnation));
        assert_some_eq!(returned_requirements, merged_requirements);

        // 场景 2：Executed 状态，不应延后（Ok(Some(false))）。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, incarnation),
                    0,
                ),
            ]);

        assert_some_eq!(
            statuses
                .defer_module_validation(txn_idx, incarnation, &requirements1)
                .unwrap(),
            false
        );

        // 场景 3：PendingScheduling 状态，应返回错误。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::PendingScheduling,
                        incarnation,
                    ),
                    0,
                ),
            ]);
        assert_err!(statuses.defer_module_validation(txn_idx, incarnation, &requirements1));

        // 场景 4：Aborted 状态，应返回 None。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Aborted, incarnation),
                    0,
                ),
            ]);
        assert_none!(statuses
            .defer_module_validation(txn_idx, incarnation, &requirements1)
            .unwrap());

        // 场景 5：未来 incarnation，应返回错误。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        incarnation,
                    ),
                    0,
                ),
            ]);

        assert_err!(statuses.defer_module_validation(txn_idx, incarnation + 1, &requirements1));

        // 场景 6：过去 incarnation，应返回 None。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        incarnation + 1,
                    ),
                    0,
                ),
            ]);
        assert_none!(statuses
            .defer_module_validation(txn_idx, incarnation, &requirements1)
            .unwrap());

        // 场景 7：先添加 requirements 再 abort，finish_execution 应返回 None。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        incarnation,
                    ),
                    0,
                ),
            ]);
        // 添加一个 requirement。
        assert_some_eq!(
            statuses
                .defer_module_validation(txn_idx, incarnation, &requirements1)
                .unwrap(),
            true
        );
        // start/finish abort 后再 finish execution：应返回 None（已 abort）。
        assert_ok_eq!(statuses.start_abort(txn_idx, incarnation), true);
        assert_ok!(statuses.finish_abort(txn_idx, incarnation, false));
        assert_ok_eq!(statuses.finish_execution(txn_idx, incarnation), None);
    }

    #[test]
    fn finish_abort_with_start_next_incarnation() {
        let txn_idx = 0;
        let incarnation = 1;

        // 场景 1：状态为 Executing 且 start_next_incarnation=true 时应出错。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(
                        SchedulingStatus::Executing(BTreeSet::new()),
                        incarnation,
                    ),
                    0,
                ),
            ]);
        statuses
            .get_status(txn_idx)
            .next_incarnation_to_abort
            .store(incarnation + 1, Ordering::Relaxed);

        // Executing 状态下 start_next_incarnation=true 应返回错误。
        assert_err!(statuses.finish_abort(txn_idx, incarnation, true));

        // 场景 2：Executed 状态且 start_next_incarnation=true 时应转换到 Executing。
        let statuses =
            ExecutionStatuses::new_for_test(ExecutionQueueManager::new_for_test(1), vec![
                ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(SchedulingStatus::Executed, incarnation),
                    0,
                ),
            ]);
        let status = statuses.get_status(txn_idx);
        status
            .next_incarnation_to_abort
            .store(incarnation + 1, Ordering::Relaxed);

        // execution queue 初始应为空。
        statuses
            .execution_queue_manager
            .assert_execution_queue(&vec![]);

        // 应成功并转换到 Executing。
        assert_ok!(statuses.finish_abort(txn_idx, incarnation, true));

        // 验证状态已用下一 incarnation 转换到 Executing。
        let status_guard = status.status_with_incarnation.lock();
        assert_eq!(status_guard.incarnation(), incarnation + 1);
        match &status_guard.status {
            SchedulingStatus::Executing(requirements) => {
                assert!(requirements.is_empty());
            },
            _ => panic!("Expected Executing status, got {:?}", status_guard.status),
        }

        // 验证没有向 execution queue 添加内容（add_to_schedule=false）。
        statuses
            .execution_queue_manager
            .assert_execution_queue(&vec![]);

        // 验证 dependency shortcut 为 WaitForExecution。
        assert_eq!(
            status.dependency_shortcut.load(Ordering::Relaxed),
            DependencyStatus::WaitForExecution as u8
        );
    }
}
