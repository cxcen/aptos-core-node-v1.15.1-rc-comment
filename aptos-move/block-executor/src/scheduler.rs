// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Block-STM v1 调度器。
//!
//! 本模块维护一个块内所有交易的推测执行状态、校验波次、读写依赖等待队列和顺序提交游标。
//! 调用方是并行执行 worker：worker 反复从 `Scheduler::next_task()` 获取执行或校验任务，
//! 在 VM 执行、读集校验、abort、commit hook 完成后再把结果回报给调度器。
//!
//! 安全性和活性依赖以下不变量：
//! - `txn_status` 中同一交易的 execution/validation 状态必须按固定锁顺序更新，避免
//!   `finish_execution()`、`finish_abort()` 与 `try_commit()` 之间产生提交前漏校验。
//! - `execution_idx` 和 `validation_idx` 只是任务分发游标；真正的状态转移仍由每个交易的锁保护。
//! - 依赖等待通过 `Condvar` 连接正在执行的 worker 与后续唤醒任务，`halt()` 必须释放所有等待者，
//!   否则块级回退或截断会留下永久挂起的 worker。
//! - 原子游标使用的 `SeqCst`/`Acquire`/`Release` 只协调调度可见性，不替代交易状态锁中的互斥修改。

use crate::explicit_sync_wrapper::ExplicitSyncWrapper;
use aptos_infallible::Mutex;
use aptos_mvhashmap::types::{Incarnation, TxnIndex};
use aptos_types::error::{code_invariant_error, PanicError};
use concurrent_queue::{ConcurrentQueue, PopError};
use crossbeam::utils::CachePadded;
use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use std::{
    cmp::{max, min},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Condvar,
    },
};

const TXN_IDX_MASK: u64 = (1 << 32) - 1;

pub type Wave = u32;

#[derive(Debug)]
pub struct ArmedLock {
    // 低位表示互斥状态：`1` 为未加锁，`0` 为已加锁。
    // 第二位表示任务状态：`1` 为已有待协调工作，`0` 为暂无工作。
    locked: AtomicU64,
}

impl ArmedLock {
    pub fn new() -> Self {
        Self {
            locked: AtomicU64::new(3),
        }
    }

    // 只有同时满足“未加锁”和“已 armed”时才获取成功；Acquire 让获取者观察到
    // 之前 `arm()`/`unlock()` 使用 Release 发布的提交协调状态。
    pub fn try_lock(&self) -> bool {
        self.locked
            .compare_exchange_weak(3, 0, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    pub fn unlock(&self) {
        // Release 发布本轮提交协调对共享队列的处理结果；失败路径没有读取共享数据，
        // 因此 `compare_exchange_weak` 的失败序和这里无关。
        self.locked.fetch_or(1, Ordering::Release);
    }

    pub fn arm(&self) {
        // Release 保证设置“有工作”标志前的入队或状态更新，对后续 `try_lock()`
        // 成功的协调者可见。
        self.locked.fetch_or(2, Ordering::Release);
    }
}

#[derive(Debug)]
pub enum DependencyStatus {
    // 依赖交易尚未完成新的执行结果，等待中的 worker 必须继续阻塞。
    Unresolved,
    // 依赖已经解析，等待中的交易应重新读取并继续执行。
    Resolved,
    // 块级并行执行已经停止，等待者必须立即退出当前推测执行。
    ExecutionHalted,
}
type DependencyCondvar = Arc<(Mutex<DependencyStatus>, Condvar)>;

// `wait_for_dependency()` 的返回值，区分“需要等待”“已经解析”和“执行已停止”三种控制流。
#[derive(Debug)]
pub enum DependencyResult {
    Dependency(DependencyCondvar),
    Resolved,
    ExecutionHalted,
}

/// 执行任务的两种形态。
///
/// `Execution` 表示 worker 需要从头执行某个交易 incarnation；`Wakeup` 不产生新的 VM
/// 执行任务，而是唤醒先前因读依赖进入 `Suspended` 的 worker。`Wakeup` 持有依赖
/// `Condvar` 的 `Arc`，因此所有权只覆盖唤醒同步对象，不覆盖交易输入或输出。
#[derive(Debug, Clone)]
pub enum ExecutionTaskType {
    Execution,
    Wakeup(DependencyCondvar),
}

/// 并行 worker 从调度器取得的任务类型。
///
/// `ExecutionTask` 和 `ValidationTask` 都携带交易 index 与 incarnation，用于防止旧任务把
/// 新 incarnation 的状态错误覆盖；`Retry` 表示当前没有可抢占的任务但调度器尚未结束；
/// `Done` 表示所有可返回的工作都已完成或块执行已被 `halt()` 截断。
#[derive(Debug)]
pub enum SchedulerTask {
    /// 交易执行任务，包含版本号以及该任务是否只是唤醒因依赖等待而挂起的 worker。
    ExecutionTask(TxnIndex, Incarnation, ExecutionTaskType),
    /// 读集校验任务，`Wave` 标识本次校验必须覆盖的全局校验波次。
    ValidationTask(TxnIndex, Incarnation, Wave),
    /// 暂无任务可执行，调用方应让出或稍后再次轮询。
    Retry,
    /// 调度器已经结束，不应再期待新的执行或校验任务。
    Done,
}

/////////////////////////////// ExecutionStatus 说明 ///////////////////////////////
/// 单笔交易在 Block-STM v1 中的执行状态机。
///
/// 每个状态都携带最新 incarnation。`incarnation = i` 表示同一交易第 `i` 次推测执行；
/// incarnation 单调递增，调度器借此防止旧的校验或 abort 结果覆盖新的执行尝试。
///
/// - `Ready`：当前 incarnation 已可执行。调度器必须最终创建且只创建一个对应的执行任务，
///   并在交出任务时把状态切到 `Executing`。其中 `Execution` 表示真正的 VM 执行；
///   `Wakeup` 表示某个早先挂起的 worker 的读依赖已经解决，调用方只需通过保存的
///   `DependencyCondvar` 唤醒它。
/// - `Executing`：worker 正在执行。正常完成后进入 `Executed`；如果读取到尚未稳定的低序号
///   交易输出，则进入 `Suspended`，等待依赖交易完成后再回到 `Ready`。
/// - `Executed`：输出已写入多版本结构，可被后续交易读取，也可被调度器安排校验。
///   校验失败会触发 abort，并且同一 `(txn_idx, incarnation)` 最多只有一个线程能把状态切到
///   `Aborting`。
/// - `Committed`：顺序提交游标已经越过该交易；调度器不再追踪它的重校验任务。
/// - `ExecutionHalted`：块级并行执行已经被提前停止。此状态可能来自模块读写冲突、
///   资源组序列化错误、`SkipRest`、区块 gas 限制或所有交易已提交。某些状态检查函数会把它
///   作为可接受的终止态，因为正在退出的 worker 仍需要完成共享数据结构清理。
///
/// 状态转换图：
///
/// ```text
/// Ready(i)                                                                               ---
///    |  try_incarnate (incarnate successfully)                                             |
///    |                                                                                     |
///    ↓         suspend (waiting on dependency)                resume                       |
/// Executing(i) -----------------------------> Suspended(i) ------------> Ready(i)          |
///    |                                                                                     | halt_transaction_execution
///    |  finish_execution                                                                   |-----------------> ExecutionHalted
///    ↓                                                                                     |
/// Executed(i) (pending for (re)validations) ---------------------------> Committed(i)      |
///    |                                                                                     |
///    |  try_abort (abort successfully)                                                     |
///    ↓                finish_abort                                                         |
/// Aborting(i) ---------------------------------------------------------> Ready(i+1)      ---
///
/// ```
#[derive(Debug)]
enum ExecutionStatus {
    Ready(Incarnation, ExecutionTaskType),
    Executing(Incarnation, ExecutionTaskType),
    Suspended(Incarnation, DependencyCondvar),
    Executed(Incarnation),
    // TODO[agg_v2](cleanup)：考虑重命名为 `Finalized`、`ReadyToCommit` 或
    // `CommitReady`。状态进入这里后，后续顺序提交不再由执行状态机细粒度跟踪。
    Committed(Incarnation),
    Aborting(Incarnation),
    // `ExecutionHalted` 中的 bool 记录“共享数据结构收尾是否已经安全完成”。
    // 这主要服务于 block epilogue：当块被截断，最终 epilogue 可能位于 `num_txns`
    // 之前的某个 index；此时即使并发 `halt()` 已经发生，已经开始修改共享结构的控制流也必须
    // 走完必要的清理。
    //
    // - 若 halt 观察到 `Aborting`，对应线程仍必须在标记 estimate 后调用 `finish_abort()`。
    // - 若 halt 观察到 `Executing`，对应线程仍必须在记录输入/输出后调用 `finish_execution()`，
    //   以便清理旧写集或把输出标记为 estimate。
    //
    // `set_aborted_status()` 与 `set_executed_status()` 会把该标志恢复为 `true`。如果 halt
    // 发生时状态仍处于 `Aborting`/`Executing`，或输出写入共享结构前已经发现 halted，则标志会先
    // 置为 `false`，防止 epilogue 在清理未完成时继续。
    ExecutionHalted(bool),
}

impl PartialEq for ExecutionStatus {
    fn eq(&self, other: &Self) -> bool {
        use ExecutionStatus::*;
        match (self, other) {
            (
                &Ready(ref a, ExecutionTaskType::Execution),
                &Ready(ref b, ExecutionTaskType::Execution),
            )
            | (
                &Executing(ref a, ExecutionTaskType::Execution),
                &Executing(ref b, ExecutionTaskType::Execution),
            )
            | (
                &Ready(ref a, ExecutionTaskType::Wakeup(_)),
                &Ready(ref b, ExecutionTaskType::Wakeup(_)),
            )
            | (
                &Executing(ref a, ExecutionTaskType::Wakeup(_)),
                &Executing(ref b, ExecutionTaskType::Wakeup(_)),
            )
            | (&Suspended(ref a, _), &Suspended(ref b, _))
            | (&Executed(ref a), &Executed(ref b))
            | (&Committed(ref a), &Committed(ref b))
            | (&Aborting(ref a), &Aborting(ref b)) => a == b,
            _ => false,
        }
    }
}

/////////////////////////////// ValidationStatus 说明 ///////////////////////////////
/// 单笔交易的读集校验状态。
///
/// `Wave` 是全局校验波次：当某个交易的输出变化可能影响后缀交易时，调度器会降低
/// `validation_idx` 并增加 wave。worker 随后按照该 wave 对后缀交易做重校验，提交逻辑只允许
/// 通过足够新 wave 的交易进入 `Committed`。
///
/// 三个字段分别表示：
/// - `max_triggered_wave`：该交易 index 处触发过的最大 wave。每当 `validation_idx`
///   被降低到该位置时更新，初始值为 `0`。
/// - `maybe_max_validated_wave`：该交易成功完成过的最大校验 wave；`None` 表示尚无成功校验。
/// - `required_wave`：该交易提交前必须至少通过的 wave。它覆盖 `finish_execution()` 的优化路径：
///   如果本次执行只需要校验自身而不需要重校验整个后缀，也仍能用该字段表达提交门槛。
///
/// `validation_idx` 的高 32 位存放 wave，低 32 位存放当前需要校验的最小交易 index；
/// `commit_state` 中的 wave 表示顺序提交游标要求的下界。`try_commit()` 只用
/// `max_triggered_wave` 推进 `commit_state.wave`，不会用当前交易的 `required_wave` 推进全局下界，
/// 因为 `required_wave` 只约束单笔交易，而 `max_triggered_wave` 代表对所有更高 index 的后缀校验要求。
///
/// wave 更新规则：
/// 1. 降低 `validation_idx` 时递增 `validation_idx.wave`，并更新目标交易的
///    `max_triggered_wave`。
/// 2. 交易执行完成且位于当前 `validation_idx` 之前时，更新该交易的 `required_wave`。
/// 3. 交易校验成功时，更新 `maybe_max_validated_wave`。
/// 4. 尝试提交已执行交易时，用该交易的 `max_triggered_wave` 更新 `commit_state.wave`。
/// 5. 当 `maybe_max_validated_wave >= max(commit_state.wave, required_wave)` 时，该交易可提交。
#[derive(Debug)]
struct ValidationStatus {
    max_triggered_wave: Wave,
    required_wave: Wave,
    maybe_max_validated_wave: Option<Wave>,
}

impl ValidationStatus {
    pub fn new() -> Self {
        ValidationStatus {
            max_triggered_wave: 0,
            required_wave: 0,
            maybe_max_validated_wave: None,
        }
    }
}

pub trait TWaitForDependency {
    fn wait_for_dependency(
        &self,
        txn_idx: TxnIndex,
        dep_txn_idx: TxnIndex,
    ) -> Result<DependencyResult, PanicError>;
}

pub struct Scheduler {
    /// 块内需要调度的交易数量，创建后不可变。
    num_txns: TxnIndex,

    /// `i -> Vec<j>` 记录依赖交易 `i` 的更高 index 交易。
    ///
    /// 当 `i` 的下一次 incarnation 完成后，这些等待者会被唤醒并重新执行。每个桶由自己的
    /// `Mutex` 保护；等待者插入与完成者取走依赖列表必须使用同一把锁，避免丢失唤醒。
    txn_dependency: Vec<CachePadded<Mutex<Vec<TxnIndex>>>>,
    /// 每笔交易最新的执行状态与校验状态。
    ///
    /// 外层 `CachePadded` 降低高并发 worker 更新相邻交易时的伪共享；同一交易内约定先取
    /// validation 状态锁，再取 execution 状态锁。
    txn_status: Vec<CachePadded<(RwLock<ExecutionStatus>, RwLock<ValidationStatus>)>>,

    /// 顺序提交游标，以及下一笔交易提交前必须满足的校验 wave 下界。
    ///
    /// `ExplicitSyncWrapper` 表示调用方通过调度器自身的同步协议保证独占访问；它不是通用并发容器。
    commit_state: CachePadded<ExplicitSyncWrapper<(TxnIndex, Wave)>>,

    // 每个 worker 决定任务时都会读取 execution 和 validation 两个游标，并且可能选择任意一种任务。
    // 如果把两个游标分别 padding，真实缓存失效流量可能比伪共享收益更大；因此当前把它们放在两个
    // 已 padding 成员之间。TODO：如果后续让 worker 固定偏好执行或校验任务，需要重新评估该取舍。
    /// 需要尝试执行的最小交易 index。
    ///
    /// worker 通过 `fetch_add` 抢占一个 index，然后在该交易状态仍为 `Ready` 时创建执行任务。
    /// abort 或依赖解析会用 `fetch_min` 把游标降回更小 index，使对应交易重新获得调度机会。
    execution_idx: AtomicU32,
    /// 校验调度游标，高 32 位是 `Wave`，低 32 位是需要尝试校验的最小交易 index。
    ///
    /// worker 使用 CAS 抢占一个 `(index, wave)`，只有交易状态仍为 `Executed` 时才真正返回
    /// `ValidationTask`。abort 或写集扩大会降低低位 index 并递增 wave，表示固定串行顺序下的后缀
    /// 交易需要重新证明读集仍然有效。
    validation_idx: AtomicU64,

    /// 块级完成标记。
    ///
    /// 正常路径由 `try_commit()` 在提交完所有交易时设置；提前停止路径由 `halt()` 设置。
    /// `next_task()` 以 Acquire 读取该标记，看到 `true` 后不再分发新工作。
    done_marker: CachePadded<AtomicBool>,

    /// 记录是否已经发生过提前停止。
    ///
    /// `Relaxed` 读取只用于快速观测和日志路径；真正让 worker 退出的是 `done_marker` 与交易状态锁。
    has_halted: CachePadded<AtomicBool>,

    /// 顺序 commit hook 的轻量协调锁。
    ///
    /// 它只决定哪个 worker 负责推进提交队列，不保护交易状态本身。
    queueing_commits_lock: CachePadded<ArmedLock>,

    /// 已经通过顺序提交门槛、等待外层执行器运行 commit hook 的交易队列。
    commit_queue: ConcurrentQueue<u32>,
}

/// `Scheduler` 的公开接口。
impl Scheduler {
    pub fn new(num_txns: TxnIndex) -> Self {
        // 空块由上层提前返回，不应创建没有任何可调度交易的 scheduler。
        assert!(num_txns > 0, "No scheduler needed for 0 transactions");

        Self {
            num_txns,
            txn_dependency: (0..num_txns)
                .map(|_| CachePadded::new(Mutex::new(Vec::new())))
                .collect(),
            txn_status: (0..num_txns)
                .map(|_| {
                    CachePadded::new((
                        RwLock::new(ExecutionStatus::Ready(0, ExecutionTaskType::Execution)),
                        RwLock::new(ValidationStatus::new()),
                    ))
                })
                .collect(),
            commit_state: CachePadded::new(ExplicitSyncWrapper::new((0, 0))),
            execution_idx: AtomicU32::new(0),
            validation_idx: AtomicU64::new(0),
            done_marker: CachePadded::new(AtomicBool::new(false)),
            has_halted: CachePadded::new(AtomicBool::new(false)),
            queueing_commits_lock: CachePadded::new(ArmedLock::new()),
            commit_queue: ConcurrentQueue::<u32>::bounded(num_txns as usize),
        }
    }

    pub fn add_to_commit_queue(&self, txn_idx: u32) {
        self.commit_queue
            .push(txn_idx)
            .expect("Pushing to the commit_queue should never fail");
    }

    pub fn pop_from_commit_queue(&self) -> Result<u32, PopError> {
        self.commit_queue.pop()
    }

    pub fn queueing_commits_mark_done(&self) {
        self.queueing_commits_lock.unlock()
    }

    pub fn queueing_commits_arm(&self) {
        self.queueing_commits_lock.arm()
    }

    pub fn should_coordinate_commits(&self) -> bool {
        self.queueing_commits_lock.try_lock()
    }

    /// 尝试按原始交易顺序推进一个提交位置。
    ///
    /// 成功时返回刚进入 `Committed` 的 `(TxnIndex, Incarnation)`；失败表示当前提交游标处的交易
    /// 还缺少执行、重校验或状态锁。该函数只推进调度状态，真实的 VM 输出提交和 commit hook
    /// 由调用方在拿到返回值后处理。
    pub fn try_commit(&self) -> Option<(TxnIndex, Incarnation)> {
        let mut commit_state = self.commit_state.acquire();
        let (commit_idx, commit_wave) = commit_state.dereference_mut();

        if *commit_idx == self.num_txns {
            return None;
        }

        let validation_status = self.txn_status[*commit_idx as usize].1.read();

        // 已持有 validation 状态读锁，后续读取的 wave 与该交易校验状态一致。
        if let Some(status) = self.txn_status[*commit_idx as usize]
            .0
            .try_upgradable_read()
        {
            // 已获得可升级的 execution 状态读锁；只有确认可提交时才升级为写锁。
            if let ExecutionStatus::Executed(incarnation) = *status {
                // 当前交易已经执行完成，并且状态在锁保护下不会被并发 abort 覆盖。

                // `commit_state.wave` 只吸收 `max_triggered_wave`：它代表降低
                // `validation_idx` 时产生的后缀校验要求。`required_wave` 只约束当前交易，
                // 不应提升所有后续交易的全局提交门槛。
                *commit_wave = max(*commit_wave, validation_status.max_triggered_wave);
                if let Some(validated_wave) = validation_status.maybe_max_validated_wave {
                    if validated_wave >= max(*commit_wave, validation_status.required_wave) {
                        let mut status_write = RwLockUpgradableReadGuard::upgrade(status);
                        // 升级为写锁后再切换为 `Committed`，保证同一 incarnation 不会再被 abort。
                        *status_write = ExecutionStatus::Committed(incarnation);

                        *commit_idx += 1;
                        if *commit_idx == self.num_txns {
                            // SeqCst 发布“所有交易已提交”的全局事实，让所有 worker 以单一顺序观察结束。
                            self.done_marker.store(true, Ordering::SeqCst);
                        }
                        return Some((*commit_idx - 1, incarnation));
                    }
                }
            }

            // 当前交易至少还需要重校验，也可能需要重新执行；完成方会重新 arm commit 协调。
            // 这里同时持有 validation 与 execution 状态锁，因此判断不会与状态转移交错。
            return None;
        }

        // 未能拿到 execution 状态锁，重新 arm 让稍后的协调者再尝试提交。
        self.queueing_commits_arm();

        None
    }

    #[cfg(test)]
    /// 返回当前提交游标和提交 wave，供单元测试断言内部状态。
    pub fn commit_state(&self) -> (TxnIndex, u32) {
        let commit_state = self.commit_state.dereference();
        (commit_state.0, commit_state.1)
    }

    pub(crate) fn prepare_for_block_epilogue(
        &self,
        block_epilogue_idx: TxnIndex,
    ) -> Result<Incarnation, PanicError> {
        if block_epilogue_idx == self.num_txns {
            return Ok(0);
        }

        let mut status = self.txn_status[block_epilogue_idx as usize].0.write();
        if let ExecutionStatus::ExecutionHalted(safely_finished) = *status {
            if !safely_finished {
                return Err(code_invariant_error(format!(
                    "Status at block epilogue txn {} not safely finished after ExecutionHalted but not finished",
                    block_epilogue_idx
                )));
            }
        } else {
            return Err(code_invariant_error(format!(
                "Status {:?} at block epilogue txn {} not ExecutionHalted",
                &*status, block_epilogue_idx
            )));
        }

        *status = ExecutionStatus::Ready(1, ExecutionTaskType::Execution);
        Ok(1)
    }

    /// 尝试 abort 指定交易版本，通常由校验失败路径调用。
    ///
    /// 只有状态仍为 `Executed(incarnation)` 时才会切到 `Aborting(incarnation)` 并返回 `true`。
    /// incarnation 单调递增，因此同一个版本不可能被多个 worker 成功 abort；失败返回值表示该版本
    /// 已被其他线程处理、已经提交或已经进入新的 incarnation。
    pub fn try_abort(&self, txn_idx: TxnIndex, incarnation: Incarnation) -> bool {
        // 直接获取 execution 状态写锁。这里理论上可以先获取可升级读锁再升级，但单个 index
        // 的竞争通常很低，直接写锁更简单，也避免升级路径带来的额外开销。
        let mut status = self.txn_status[txn_idx as usize].0.write();

        if *status == ExecutionStatus::Executed(incarnation) {
            *status = ExecutionStatus::Aborting(incarnation);
            true
        } else {
            false
        }
    }

    /// 为 worker 返回下一个可执行任务。
    ///
    /// 调度优先比较 execution 与 validation 游标：如果较低 index 已经执行过，优先校验以推动提交；
    /// 否则继续分发执行任务。`Acquire` 读取保证能观察到其他 worker 用 `SeqCst`/锁发布的游标降低，
    /// 但任务是否仍有效最终由每笔交易状态锁确认。
    pub fn next_task(&self) -> SchedulerTask {
        loop {
            if self.done() {
                // 完成标记已发布，不再分发任务。
                return SchedulerTask::Done;
            }

            let (idx_to_validate, wave) =
                Self::unpack_validation_idx(self.validation_idx.load(Ordering::Acquire));

            let idx_to_execute = self.execution_idx.load(Ordering::Acquire);

            let prefer_validate = idx_to_validate < min(idx_to_execute, self.num_txns)
                && !self.never_executed(idx_to_validate);

            if !prefer_validate && idx_to_execute >= self.num_txns {
                return SchedulerTask::Retry;
            }

            if prefer_validate {
                if let Some((txn_idx, incarnation, wave)) =
                    self.try_validate_next_version(idx_to_validate, wave)
                {
                    return SchedulerTask::ValidationTask(txn_idx, incarnation, wave);
                }
            }

            if idx_to_execute < self.num_txns {
                if let Some((txn_idx, incarnation, execution_task_type)) =
                    self.try_execute_next_version()
                {
                    return SchedulerTask::ExecutionTask(txn_idx, incarnation, execution_task_type);
                }
            }
        }
    }

    pub fn finish_validation(&self, txn_idx: TxnIndex, wave: Wave) {
        let mut validation_status = self.txn_status[txn_idx as usize].1.write();
        validation_status.maybe_max_validated_wave = Some(
            validation_status
                .maybe_max_validated_wave
                .map_or(wave, |prev_wave| max(prev_wave, wave)),
        );
    }

    fn wake_dependencies_after_execution(&self, txn_idx: TxnIndex) -> Result<(), PanicError> {
        let txn_deps: Vec<TxnIndex> = {
            let mut stored_deps = self.txn_dependency[txn_idx as usize].lock();
            // 在依赖桶锁内取走列表，确保不会与新的等待者插入交错丢失。
            std::mem::take(&mut stored_deps)
        };

        // 逐个把等待者恢复为可执行，并记录最小 index 以便降低执行游标。
        let mut min_dep = None;
        for dep in txn_deps {
            self.resume(dep)?;

            if min_dep.is_none() || min_dep.is_some_and(|min_dep| min_dep > dep) {
                min_dep = Some(dep);
            }
        }
        if let Some(execution_target_idx) = min_dep {
            // SeqCst 确保所有 worker 以一致顺序观察执行游标回退，已解析依赖的交易不会被永久跳过。
            self.execution_idx
                .fetch_min(execution_target_idx, Ordering::SeqCst);
        }
        Ok(())
    }

    /// 完成一次交易执行后的调度收尾。
    ///
    /// 该函数把交易状态切到 `Executed`、唤醒依赖它的挂起交易，并按输出变化决定校验范围：
    /// - `revalidate_suffix = true` 表示本次写集可能影响更高 index 交易，必须降低 `validation_idx`
    ///   来创建新的后缀校验 wave。
    /// - 否则若当前交易自身仍位于校验游标之前，则直接把当前交易的校验任务交还给调用方，减少一次
    ///   队列抢占。
    ///
    /// validation 状态写锁在整个过程中保持，防止交易刚切到 `Executed` 就被提交路径用旧 wave 观察到。
    pub fn finish_execution(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        revalidate_suffix: bool,
    ) -> Result<SchedulerTask, PanicError> {
        // 在整个 `finish_execution()` 中持有 validation 写锁，尤其要覆盖 execution 状态更新。
        // 这样可以保证校验任务不会在 `required_wave` 等字段更新前观察到 `Executed`。锁粒度也许可以
        // 缩小，但该路径对正确性的说明更清晰，且同一 index 的并发读写并非主要性能瓶颈。
        let mut validation_status = self.txn_status[txn_idx as usize].1.write();
        self.set_executed_status(txn_idx, incarnation)?;

        self.wake_dependencies_after_execution(txn_idx)?;

        let (cur_val_idx, mut cur_wave) =
            Self::unpack_validation_idx(self.validation_idx.load(Ordering::Acquire));

        // 当前交易已经位于校验游标之前，需要为它安排一个足够新的校验 wave。
        if cur_val_idx > txn_idx {
            if revalidate_suffix {
                // 本次执行不仅要求校验自身，还要求重校验所有更高 index 的交易。
                // 当前触发条件是该 incarnation 写入了相对上一次完成 incarnation 的新路径。
                if let Some(wave) = self.decrease_validation_idx(txn_idx + 1) {
                    cur_wave = wave;
                };
            }
            // 记录当前交易提交前必须通过的最小 wave。
            validation_status.required_wave = cur_wave;
            return Ok(SchedulerTask::ValidationTask(
                txn_idx,
                incarnation,
                cur_wave,
            ));
        }

        Ok(SchedulerTask::Retry)
    }

    /// 唤醒指定交易的依赖者，并降低校验游标以重校验后缀交易。
    ///
    /// 调用方必须已经拥有该交易版本的排他处理权；该路径用于先跳过降低校验游标、随后在输出完成时统一
    /// 触发后缀校验的优化场景。
    pub fn wake_dependencies_and_decrease_validation_idx(
        &self,
        txn_idx: TxnIndex,
    ) -> Result<(), PanicError> {
        // 调用方已保证当前交易不会被其他 worker 并发收尾。
        self.wake_dependencies_after_execution(txn_idx)?;

        // invalidation 当时因为会立即重新执行而跳过了降低校验游标，这里在执行收尾后无条件补上。
        self.decrease_validation_idx(txn_idx + 1);

        Ok(())
    }

    /// 完成一次成功 abort 后的调度收尾。
    ///
    /// 该函数把 `Aborting(incarnation)` 切回 `Ready(incarnation + 1)`，降低后缀校验游标，
    /// 并在合适时把重新执行任务直接返还给当前 worker，避免仅为当前 index 回退全局 execution 游标。
    pub fn finish_abort(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<SchedulerTask, PanicError> {
        {
            // 先获取并保持 validation 写锁，再设置 aborted 状态和降低校验游标。否则本线程可能在把
            // execution 状态切回 `Ready` 后被挂起，其他线程完成重执行并提交 `txn_idx` 甚至
            // `txn_idx + 1`，而 `max_triggered_wave` 还没来得及更新。
            //
            // 约定始终先拿 validation 状态锁，再拿 execution 状态锁；该顺序让
            // `finish_execution()` 与 `try_commit()` 的正确性推导保持一致。
            let _validation_status = self.txn_status[txn_idx as usize].1.write();

            self.set_aborted_status(txn_idx, incarnation)?;

            // 只调度更高 index 的交易做校验；当前交易必须先以新 incarnation 重新执行。
            self.decrease_validation_idx(txn_idx + 1);

            // 到这里 wave 已发布，可以释放 validation 锁。
        }

        // 当前交易必须重新执行；如果 execution 游标已经更小，后续 worker 自然会抢到它。
        if self.execution_idx.load(Ordering::Acquire) > txn_idx {
            // 优化：若 execution 游标已经越过当前 index，直接尝试创建新 incarnation 并把任务返还给
            // 当前 worker，避免把游标降回去导致中间 index 产生无效抢占。若创建失败，说明其他线程已
            // 抢到了重新执行任务。
            if let Some((new_incarnation, execution_task_type)) = self.try_incarnate(txn_idx) {
                return Ok(SchedulerTask::ExecutionTask(
                    txn_idx,
                    new_incarnation,
                    execution_task_type,
                ));
            }
        }

        Ok(SchedulerTask::Retry)
    }

    /// 提前停止 Block-STM 调度，即使仍有未完成任务。
    ///
    /// `halt()` 会设置 `done_marker`，并把所有可能挂起在依赖 `Condvar` 上的 worker 唤醒。当前触发
    /// 场景包括：
    /// 1. 发布模块的交易与其他交易存在即使在推测执行中也无法接受的读写交集。
    /// 2. 资源组序列化错误。
    /// 3. 某笔交易返回 VM `Abort`。
    /// 4. 某笔交易返回 VM `SkipRest`。
    /// 5. 已提交前缀超过 `PER_BLOCK_GAS_LIMIT`。
    /// 6. 所有交易都已提交。
    ///
    /// 前三类会让块执行返回错误并回退到顺序执行；后三类返回已经提交前缀的执行输出。
    pub(crate) fn halt(&self) -> bool {
        // 首个把 `done_marker` 置为 true 的线程负责释放所有依赖条件变量，帮助仍在读依赖上等待的
        // worker 退出。SeqCst 让所有停止观察在同一全局顺序中发生。
        if !self.done_marker.swap(true, Ordering::SeqCst) {
            for txn_idx in 0..self.num_txns {
                self.halt_transaction_execution(txn_idx);
            }
        }

        !self.has_halted.swap(true, Ordering::SeqCst)
    }

    #[inline]
    pub(crate) fn has_halted(&self) -> bool {
        // `has_halted` 只回答“是否曾经触发提前停止”，用于错误/中断快路径判断；
        // worker 真正停止分发任务依赖 `done_marker` 和交易状态锁，因此这里的 `Relaxed`
        // 不参与数据正确性同步。
        self.has_halted.load(Ordering::Relaxed)
    }
}

impl TWaitForDependency for Scheduler {
    /// 注册 `txn_idx` 对更低 index 交易 `dep_txn_idx` 的读依赖。
    ///
    /// 若返回 `Dependency`，调度器保证 `dep_txn_idx` 后续完成执行时会恢复 `txn_idx`，并创建对应
    /// 唤醒任务；调用方随后应等待返回的条件变量。若返回 `Resolved`，依赖在注册窗口内已经解析，
    /// 调用方必须重新读取导致依赖的位置并继续当前执行。若返回 `ExecutionHalted`，块级并行执行已停止，
    /// 当前交易应放弃推测执行。
    #[allow(clippy::literal_string_with_formatting_args)]
    fn wait_for_dependency(
        &self,
        txn_idx: TxnIndex,
        dep_txn_idx: TxnIndex,
    ) -> Result<DependencyResult, PanicError> {
        if txn_idx <= dep_txn_idx || dep_txn_idx >= self.num_txns {
            return Err(code_invariant_error(
                "In wait_for_dependency: {txn_idx} > {dep_txn_idx}, num txns = {self.num_txns}",
            ));
        }

        // 调用方通常刚刚观察到读依赖，因此这里不做额外的预检查，而是在依赖桶锁内再次确认状态。

        // 为这条依赖创建专用条件变量；所有权通过 `Arc` 在等待者和唤醒任务之间共享。
        let dep_condvar = Arc::new((Mutex::new(DependencyStatus::Unresolved), Condvar::new()));

        let mut stored_deps = self.txn_dependency[dep_txn_idx as usize].lock();

        // 这里在持有 dependency mutex 时调用 `is_executed()` 和 `suspend()`，它们会获取另一把
        // status 锁。这是 scheduler 中唯一同时持有多把锁的位置；所有这种获取都集中在这里并保持同一
        // 顺序，因此不会形成环形等待。

        if self.is_executed(dep_txn_idx, true).is_some() {
            // `dep_txn_idx` 已经执行完成或提交，依赖已经解析。为了避免留下永远不会被唤醒的陈旧依赖，
            // 必须在这里返回而不是把 `txn_idx` 插入依赖列表。

            // 当前仍持有 dependency mutex，并读取了 status 锁；这种锁顺序只在这里出现，且总是从高
            // index 的等待者指向低 index 的依赖交易。
            return Ok(DependencyResult::Resolved);
        }

        // 若块执行已停止，`suspend()` 会返回 false。同步依赖 `txn_status` 的锁：
        // 停止线程会先把每笔交易状态改成 `ExecutionHalted`，再通知对应条件变量。因此等待者若看到
        // `ExecutionHalted` 可以直接返回；若尚未看到，停止线程稍后仍会负责通知它。
        if !self.suspend(txn_idx, dep_condvar.clone())? {
            return Ok(DependencyResult::ExecutionHalted);
        }

        // 仍持有依赖桶锁，因此可以安全插入。`dep_txn_idx` 的 `finish_execution()` 后续会获取同一把
        // 锁并取走整个列表。
        stored_deps.push(txn_idx);

        // `stored_deps` 在作用域结束处解锁。

        Ok(DependencyResult::Dependency(dep_condvar))
    }
}

/// `Scheduler` 的内部状态转移工具。
impl Scheduler {
    /// `Scheduler::halt()` 的 per-transaction 收尾逻辑。
    ///
    /// 它把交易状态替换为 `ExecutionHalted`，并在该交易有 worker 正阻塞于依赖条件变量时发送通知。
    /// 调用保证是：一旦 `halt_transaction_execution(txn_idx)` 返回，就不会再有执行 `txn_idx` 的
    /// worker 永久停在某个读依赖上。
    ///
    /// 正确性要点：
    /// 1. 状态会被替换成 `ExecutionHalted`，且该状态不会再回到普通执行流。
    /// 2. `wait_for_dependency(txn_idx, ..)` 只有在 `suspend()` 成功后才会返回可等待的
    ///    `Condvar`；成功意味着当时状态不是 `ExecutionHalted`，并已被设置为
    ///    `Suspended(_, Condvar)`。
    /// 3. `Suspended` 只能变成携带同一 `Condvar` 的 `Ready`/`Executing`，除非
    ///    `ExecutionTaskType::Wakeup` 已经实际唤醒等待线程。
    /// 4. 唤醒路径会先拿 `Condvar` 内部锁，把状态改成 `ExecutionHalted` 或 `Resolved`，
    ///    再调用 `notify_one()`，因此等待“状态不再是 `Unresolved`”的线程总能被释放。
    fn halt_transaction_execution(&self, txn_idx: TxnIndex) {
        let mut status = self.txn_status[txn_idx as usize].0.write();

        // 总是先替换状态，防止新的执行/等待路径在 halt 期间继续进入普通状态机。
        match std::mem::replace(&mut *status, ExecutionStatus::ExecutionHalted(true)) {
            ExecutionStatus::Suspended(_, condvar)
            | ExecutionStatus::Ready(_, ExecutionTaskType::Wakeup(condvar))
            | ExecutionStatus::Executing(_, ExecutionTaskType::Wakeup(condvar)) => {
                // 条件变量锁必须是最内层锁，避免与 status/dependency 锁形成反向嵌套。
                let (lock, cvar) = &*condvar;

                let mut lock = lock.lock();
                *lock = DependencyStatus::ExecutionHalted;
                cvar.notify_one();
            },
            ExecutionStatus::Executing(_, _) | ExecutionStatus::Aborting(_) => {
                // 若 worker 仍处于执行或 abort 收尾中，把 `safely_finished` 置为 false；
                // 只有对应的 `finish_execution()` 或 `finish_abort()` 能在完成共享结构清理后恢复。
                *status = ExecutionStatus::ExecutionHalted(false);
            },
            _ => (),
        }
    }

    fn unpack_validation_idx(validation_idx: u64) -> (TxnIndex, Wave) {
        (
            (validation_idx & TXN_IDX_MASK) as TxnIndex,
            (validation_idx >> 32) as Wave,
        )
    }

    fn pack_into_validation_index(idx: TxnIndex, wave: Wave) -> u64 {
        (idx as u64) | ((wave as u64) << 32)
    }

    fn next_validation_index(idx: u64) -> u64 {
        idx + 1
    }

    /// 降低全局校验游标并在需要时创建新的校验 wave。
    ///
    /// `target_idx` 通常是发生变化交易的下一位，因此允许等于 `num_txns` 但不能更大。
    /// 成功降低时使用 `SeqCst` 让所有 worker 以一致顺序观察 wave 递增；闭包中的 Acquire 失败序
    /// 只需要重新读取最新游标，不承担数据发布职责。
    fn decrease_validation_idx(&self, target_idx: TxnIndex) -> Option<Wave> {
        // 调用方只传入 `txn_idx + 1`，因此可等于 `num_txns`，但严格大于说明调用方越界。
        assert!(target_idx <= self.num_txns);
        if target_idx == self.num_txns {
            return None;
        }

        if let Ok(prev_val_idx) =
            self.validation_idx
                .fetch_update(Ordering::SeqCst, Ordering::Acquire, |val_idx| {
                    let (txn_idx, wave) = Self::unpack_validation_idx(val_idx);
                    if txn_idx > target_idx {
                        let mut validation_status = self.txn_status[target_idx as usize].1.write();
                        // 更新后缀交易需要通过的最小 wave。这里取 max 是防御性处理，避免较慢线程用
                        // 旧 wave 覆盖较新值；当前所有调用者都会持有前一交易的 validation 写锁，
                        // 理论上已经足以避免这种覆盖。
                        validation_status.max_triggered_wave =
                            max(validation_status.max_triggered_wave, wave + 1);

                        Some(Self::pack_into_validation_index(target_idx, wave + 1))
                    } else {
                        None
                    }
                })
        {
            let (_, wave) = Self::unpack_validation_idx(prev_val_idx);
            // 返回的是新 wave；`prev_val_idx` 中的 wave 是降低前的旧值。
            Some(wave + 1)
        } else {
            None
        }
    }

    /// 尝试把一笔交易从 `Ready` 切到 `Executing` 并取得该 incarnation 的执行权。
    ///
    /// 只有状态正好为 `Ready(incarnation)` 时才返回 `Some`；状态更新在交易 execution 锁内完成，
    /// 因此同一版本最多只有一个 worker 能成功 incarnate。失败表示交易已经被其他 worker 抢走、
    /// 仍在等待依赖、已执行或已停止。
    fn try_incarnate(&self, txn_idx: TxnIndex) -> Option<(Incarnation, ExecutionTaskType)> {
        if txn_idx >= self.num_txns {
            return None;
        }

        // 直接拿写锁简化状态转移；同一交易 index 的竞争通常很低，可升级读锁的收益不足以抵消复杂度。
        let mut status = self.txn_status[txn_idx as usize].0.write();
        if let ExecutionStatus::Ready(incarnation, execution_task_type) = &*status {
            let ret: (u32, ExecutionTaskType) = (*incarnation, (*execution_task_type).clone());
            *status = ExecutionStatus::Executing(*incarnation, (*execution_task_type).clone());
            Some(ret)
        } else {
            None
        }
    }

    /// 读取交易是否已经产生可供依赖解析或校验使用的执行结果。
    ///
    /// `include_committed = true` 用在依赖等待路径：已提交交易也能解析读依赖，因此视为 executed。
    /// `include_committed = false` 用在校验调度路径：已经提交的交易不再需要创建新的校验任务。
    fn is_executed(&self, txn_idx: TxnIndex, include_committed: bool) -> Option<Incarnation> {
        let status = self.txn_status[txn_idx as usize].0.read();
        match *status {
            ExecutionStatus::Executed(incarnation) => Some(incarnation),
            ExecutionStatus::Committed(incarnation) => {
                if include_committed {
                    // 对依赖解析而言，已提交交易的输出已经稳定，可视为 executed。
                    Some(incarnation)
                } else {
                    // 对校验调度而言，已提交交易不再需要重新排队校验。
                    None
                }
            },
            _ => None,
        }
    }

    /// 判断交易是否从未完成过任何 incarnation。
    ///
    /// 只有第 `0` 次执行仍处于 `Ready`、`Executing` 或 `Suspended` 时返回 `true`。该判断用于避免在
    /// 低 index 交易尚未产生初始写集前，对更高 index 做无意义校验。
    fn never_executed(&self, txn_idx: TxnIndex) -> bool {
        let status = self.txn_status[txn_idx as usize].0.read();
        matches!(
            *status,
            ExecutionStatus::Ready(0, _)
                | ExecutionStatus::Executing(0, _)
                | ExecutionStatus::Suspended(0, _)
        )
    }

    /// 抢占一个校验 index，并在交易确实可校验时返回任务版本。
    ///
    /// 与 execution 游标不同，这里使用 CAS 而不是简单 `fetch_add`。原因是调用方在进入前只做了
    /// “低 index 是否已经执行过”的快照判断；如果两个 worker 基于同一快照同时递增游标，可能越过
    /// 一个仍未初次执行的交易并产生冗余校验。CAS 让游标推进和快照中的 `(idx, wave)` 对齐。
    fn try_validate_next_version(
        &self,
        idx_to_validate: TxnIndex,
        wave: Wave,
    ) -> Option<(TxnIndex, Incarnation, Wave)> {
        let curr_validation_idx = Self::pack_into_validation_index(idx_to_validate, wave);
        let next_validation_idx = Self::next_validation_index(curr_validation_idx);
        if self
            .validation_idx
            .compare_exchange(
                curr_validation_idx,
                next_validation_idx,
                Ordering::SeqCst,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // 成功抢占 `idx_to_validate`。只有该交易当前仍是可校验的已执行状态时，才返回版本和 wave。
            return self
                .is_executed(idx_to_validate, false)
                .map(|incarnation| (idx_to_validate, incarnation, wave));
        }

        None
    }

    /// 抢占一个执行 index，并在交易仍为 `Ready` 时创建执行任务。
    ///
    /// `fetch_add(SeqCst)` 给所有 worker 一个一致的抢占顺序；抢到越界 index 或交易状态已经不是
    /// `Ready` 时返回 `None`。真正的“同一版本只执行一次”由 `try_incarnate()` 内的交易状态锁保证。
    fn try_execute_next_version(&self) -> Option<(TxnIndex, Incarnation, ExecutionTaskType)> {
        let idx_to_execute = self.execution_idx.fetch_add(1, Ordering::SeqCst);

        if idx_to_execute >= self.num_txns {
            return None;
        }

        // 成功从 `Ready` 切到 `Executing` 时返回执行任务版本；否则说明该 index 当前不可执行。
        self.try_incarnate(idx_to_execute)
            .map(|(incarnation, execution_task_type)| {
                (idx_to_execute, incarnation, execution_task_type)
            })
    }

    /// 把正在执行的交易挂起到指定依赖条件变量上。
    ///
    /// 返回 `true` 表示状态已从 `Executing` 切到 `Suspended`，调用方随后可以等待条件变量；
    /// 返回 `false` 表示块执行已经停止，调用方必须退出当前推测执行。
    fn suspend(
        &self,
        txn_idx: TxnIndex,
        dep_condvar: DependencyCondvar,
    ) -> Result<bool, PanicError> {
        let mut status = self.txn_status[txn_idx as usize].0.write();
        match *status {
            ExecutionStatus::Executing(incarnation, _) => {
                *status = ExecutionStatus::Suspended(incarnation, dep_condvar);
                Ok(true)
            },
            ExecutionStatus::ExecutionHalted(_) => Ok(false),
            _ => Err(code_invariant_error(format!(
                "Unexpected status {:?} in suspend",
                &*status,
            ))),
        }
    }

    /// 在依赖解析后把挂起交易恢复为 `Ready`。
    ///
    /// 调用方必须确保交易当前处于 `Suspended`，且保存的 `DependencyCondvar` 仍属于同一次等待。
    /// 如果交易已经被 halt，恢复操作退化为空操作。
    fn resume(&self, txn_idx: TxnIndex) -> Result<(), PanicError> {
        let mut status = self.txn_status[txn_idx as usize].0.write();
        match &*status {
            ExecutionStatus::Suspended(incarnation, dep_condvar) => {
                *status = ExecutionStatus::Ready(
                    *incarnation,
                    ExecutionTaskType::Wakeup(dep_condvar.clone()),
                );
                Ok(())
            },
            ExecutionStatus::ExecutionHalted(_) => Ok(()),
            _ => Err(code_invariant_error(format!(
                "Unexpected status {:?} in resume",
                &*status,
            ))),
        }
    }

    /// 把交易状态从 `Executing(incarnation)` 切到 `Executed(incarnation)`。
    ///
    /// 如果并发 `halt()` 已经把状态改成 `ExecutionHalted(false)`，本函数只把安全收尾标志恢复为
    /// `true`，表示调用方已经完成输出记录和共享结构清理。
    fn set_executed_status(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<(), PanicError> {
        let mut status = self.txn_status[txn_idx as usize].0.write();
        match &mut *status {
            ExecutionStatus::Executing(stored_incarnation, _)
                if *stored_incarnation == incarnation =>
            {
                *status = ExecutionStatus::Executed(incarnation);
                Ok(())
            },
            ExecutionStatus::ExecutionHalted(safely_finished) => {
                *safely_finished = true;
                // 执行已停止，但当前 worker 已完成必要收尾。
                Ok(())
            },
            _ => Err(code_invariant_error(format!(
                "Expected Executing incarnation {incarnation}, got {:?}",
                &*status,
            ))),
        }
    }

    /// 成功 abort 后，把交易切回下一次 incarnation 的 `Ready`。
    ///
    /// 如果并发 `halt()` 已经发生，本函数只恢复安全收尾标志，表示 estimate 标记和依赖清理已经完成。
    fn set_aborted_status(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<(), PanicError> {
        let mut status = self.txn_status[txn_idx as usize].0.write();
        match &mut *status {
            ExecutionStatus::Aborting(stored_incarnation) if *stored_incarnation == incarnation => {
                *status = ExecutionStatus::Ready(incarnation + 1, ExecutionTaskType::Execution);
                Ok(())
            },
            ExecutionStatus::ExecutionHalted(safely_finished) => {
                *safely_finished = true;
                // 执行已停止，但 abort 收尾已经完成。
                Ok(())
            },
            _ => Err(code_invariant_error(format!(
                "Expected Aborting incarnation {incarnation}, got {:?}",
                &*status,
            ))),
        }
    }

    /// 检查块级完成标记。
    ///
    /// 正常完成由 `try_commit()` 设置，提前停止由 `halt()` 设置。Acquire 与设置侧的
    /// `SeqCst` 配合，确保 worker 看到完成后不会继续基于旧游标分发任务。
    fn done(&self) -> bool {
        self.done_marker.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use claims::{assert_err, assert_matches, assert_ok, assert_ok_eq, assert_some};

    #[test]
    fn scheduler_halt() {
        let s = Scheduler::new(5);
        assert!(!s.done());
        assert!(s.halt());
        assert!(s.done());
        assert!(!s.halt());
    }

    #[test]
    fn scheduler_halt_status() {
        let s = Scheduler::new(5);
        for i in 0..5 {
            s.try_incarnate(i);
        }
        let dep_arc = |wait_result| -> DependencyCondvar {
            match wait_result {
                Ok(DependencyResult::Dependency(dep_arc)) => dep_arc,
                _ => unreachable!("Must return a dependency {:?}", wait_result),
            }
        };

        let dep_1 = dep_arc(s.wait_for_dependency(1, 0));
        let dep_2 = dep_arc(s.wait_for_dependency(2, 0));
        // 检查非法依赖 index 在状态正确时仍会返回错误。
        assert_err!(s.wait_for_dependency(3, 3));
        assert_err!(s.wait_for_dependency(6, 5));
        let dep_3 = dep_arc(s.wait_for_dependency(3, 0));
        assert_ok!(s.resume(2));
        assert_ok!(s.resume(3));
        assert_some!(s.try_incarnate(3));

        assert_matches!(&*dep_1.0.lock(), DependencyStatus::Unresolved);
        assert_matches!(&*dep_2.0.lock(), DependencyStatus::Unresolved);
        assert_matches!(&*dep_3.0.lock(), DependencyStatus::Unresolved);
        s.halt();
        assert_matches!(&*dep_1.0.lock(), DependencyStatus::ExecutionHalted);
        assert_matches!(&*dep_2.0.lock(), DependencyStatus::ExecutionHalted);
        assert_matches!(&*dep_3.0.lock(), DependencyStatus::ExecutionHalted);

        assert_ok_eq!(
            s.suspend(
                1,
                Arc::new((Mutex::new(DependencyStatus::Unresolved), Condvar::new()))
            ),
            false
        );
    }

    #[test]
    fn scheduler_panic_error() {
        let s = Scheduler::new(2);
        assert_err!(s.suspend(
            0,
            Arc::new((Mutex::new(DependencyStatus::Unresolved), Condvar::new()))
        ));
        assert_err!(s.resume(0));
        assert_err!(s.set_executed_status(0, 0));
        assert_err!(s.set_aborted_status(0, 0));
        assert_err!(s.wait_for_dependency(1, 0));
    }
}
