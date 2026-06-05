// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Block-STM v2 的冷校验要求管理。
//!
//! 普通读写冲突通过 push validation 处理，但模块发布会影响全局代码缓存和模块解析结果；
//! 这些读取不在普通资源读集里逐项注册。`ColdValidationRequirements` 维护“某次顺序提交发布了模块后，
//! 哪些已经执行或正在执行的后续交易还必须重新检查 module read set”的状态。
//!
//! 该模块由 `SchedulerV2` 调用：
//! - 顺序 commit hook 中调用 `record_requirements()` 记录新发布模块影响的交易区间。
//! - dedicated worker 通过 `get_validation_requirement_to_process()` 拉取低频校验任务。
//! - 校验完成或被延迟到执行 worker 后，通过 `validation_requirement_processed()` /
//!   `deferred_requirements_completed()` 解除提交阻塞。
//! - `is_commit_blocked()` 在提交下一笔交易前快速判断是否仍有未处理要求。
//!
//! 不变量：
//! - 当前实现最多只允许一个 pending requirement；该假设依赖记录只发生在顺序 commit hook 内。
//! - `min_idx_with_unprocessed_validation_requirement` 是提交阻塞的粗粒度水位，deferred 状态数组
//!   是单交易精确阻塞条件。
//! - 原子字段使用 `Relaxed`，因为记录、激活和处理的互斥关系由 `pending_requirements` 锁、
//!   dedicated worker 所有权以及顺序 commit hook 锁保证。

use crate::{explicit_sync_wrapper::ExplicitSyncWrapper, scheduler_status::ExecutionStatuses};
use aptos_infallible::Mutex;
use aptos_mvhashmap::types::{Incarnation, TxnIndex};
use aptos_types::error::{code_invariant_error, PanicError};
use crossbeam::utils::CachePadded;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicU32, Ordering},
};

// Block-STM v2 不像 v1 那样按 wave 独立调度普通校验任务；普通校验在写入或状态变化时按需触发。
// 全局代码缓存是例外：它有意不支持 push validation，因为多数区块没有模块发布，给常见读路径记录
// 每次模块访问会带来额外成本。模块在交易 commit 时才对其他 worker 可见，因此已经执行或正在执行的
// 后续交易必须额外校验 module read set。
//
// 高层流程是：任一时刻最多一个 dedicated worker 负责某个交易区间的模块冷校验。区间从发布模块的
// 已提交交易之后开始，到第一个从未被调度执行的交易之前结束。遍历该区间只需要访问交易状态数组，
// 可在顺序 commit hook 之外完成，从而缩短串行临界区。遍历完成后，dedicated worker 根据距离已提交前缀
// 的阈值决定何时处理校验任务；过远的任务可能在对应交易被更高 incarnation 重执行后自然过期。
//
// 如果新的区间被记录，模块要求会合并。严格来说这可能让某些交易多校验一个模块，但实现更简单，
// 且该低频路径预计不是性能瓶颈。
//
// `ColdValidationRequirements<R>` 对 requirement 类型泛型化，便于测试，也为未来把 VM 中其他罕见缓存
// invalidation 卸载到 dedicated path 留出空间。TODO(BlockSTMv2)：可探索 VM 缓存场景，
// 当缓存 invalidation 很少且每次访问都记录 push validation 不划算时复用该机制。
//
// 重要：当前实现只保存一个 pending requirement。该简化依赖要求只在顺序 commit hook 中记录。
// 记录后 `min_idx_with_unprocessed_validation_requirement` 会降低，使下一笔提交被
// `is_commit_blocked()` 阻塞，从而防止第一个 pending 被激活和处理前再次记录。如果未来允许执行路径
// 或其他并发来源记录 requirement，`pending_requirements` 必须改回 Vec，并重新审视
// `activate_pending_requirements()` 中的起始 index 不变量。

// active requirements 只作用于 `versions` map 中列出的交易 index 及其对应 incarnation。
#[derive(Debug)]
struct ActiveRequirements<R: Clone + Ord> {
    requirements: BTreeSet<R>,
    // `txn_idx -> (incarnation, is_executing)` 表示该交易版本提交前必须完成额外冷校验。
    // 记录时目标 incarnation 必须处于 `Executing` 或 `Executed`；否则新的 incarnation 会自然看到
    // 更新后的模块信息，不需要额外校验。`is_executing` 用来区分是否需要在处理时再次检查目标是否仍在执行。
    //
    // 该 bool 也有轻微性能意义：若记录时已经 `Executed`，处理要求时无需再拿状态锁确认是否仍在执行；
    // 若记录时是 `Executing`，必须重新检查，以决定校验是否应延迟给执行该交易的 worker。
    versions: BTreeMap<TxnIndex, (Incarnation, bool)>,
}

// pending requirement 保存某笔已提交交易记录的 requirement 集合。它先由 commit worker 写入，
// 再由 dedicated worker 激活到 active requirements。
//
// `from_idx` 闭区间起点，`to_idx` 开区间终点。
#[derive(Debug)]
struct PendingRequirement<R: Clone + Ord> {
    requirements: BTreeSet<R>,
    from_idx: TxnIndex,
    to_idx: TxnIndex,
}

/// dedicated worker 取出的单笔冷校验要求。
///
/// `is_deferred = true` 表示记录 requirement 时该交易仍在执行。如果派发时同一 incarnation 仍在执行，
/// 校验应延迟到该执行结束，由执行该交易的 worker 负责完成。需要优化时，可以缓存
/// `Arc<BTreeSet<R>>` 并把共享指针传给执行 worker，避免在状态锁下克隆集合。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidationRequirement<'a, R: Clone + Ord> {
    pub(crate) requirements: &'a BTreeSet<R>,
    pub(crate) is_deferred: bool,
}

impl<'a, R: Clone + Ord> ValidationRequirement<'a, R> {
    fn new(active_reqs: &'a mut ActiveRequirements<R>, is_executing: bool) -> Self {
        Self {
            requirements: &active_reqs.requirements,
            is_deferred: is_executing,
        }
    }
}

/// 模块冷校验要求的状态机。
///
/// 主要接口：
/// 1. `record_requirements()`：在交易顺序 commit hook 中记录新发布模块带来的校验要求。
/// 2. `get_validation_requirement_to_process()`：当要求存在且优先级足够高时，返回 dedicated worker
///    应处理的下一项任务。
/// 3. `validation_requirement_processed()`：报告刚处理过的任务结果；调用必须紧跟对应的取任务调用。
/// 4. `is_commit_blocked()`：供 scheduler 判断下一笔交易是否仍被未满足要求阻塞。

#[derive(Debug)]
pub(crate) struct ColdValidationRequirements<R: Clone + Ord> {
    num_txns: u32,
    /// dedicated worker 的 ID；没有已记录要求时为 `u32::MAX`。
    ///
    /// 这里的“已记录”包括 pending 但尚未激活的要求。该字段被多个 worker 在 `next_task()` 中读取；
    /// 更新发生在顺序 commit hook 或 pending 锁保护下，`Relaxed` 只承担标志读取，不承载数据同步。
    dedicated_worker_id: CachePadded<AtomicU32>,

    /// 仍有未处理冷校验要求的最小交易 index。
    ///
    /// 该水位阻止 index 不小于它的交易提交；无未处理要求时为 `u32::MAX`。它会在三类场景更新：
    /// 1. 新要求记录时降低到 `calling_txn_idx + 1`。
    /// 2. dedicated worker 处理要求后推进到剩余 active requirement 的最小 index，跳过无要求的 gap。
    /// 3. 所有要求处理完后重置为 `u32::MAX`。
    ///
    /// 该水位本身不足以判断某交易可提交：低于水位的交易还可能有 deferred requirement，
    /// 需要结合 `deferred_requirements_status` 精确检查。字段使用 cache padding 和 Relaxed 读取，
    /// 因为提交路径频繁访问；更新在 `pending_requirements` 锁下与记录/激活动作保持原子性。
    min_idx_with_unprocessed_validation_requirement: CachePadded<AtomicU32>,
    /// 每笔交易 deferred requirement 的精确状态。
    ///
    /// 上面的最小 index 水位覆盖“从记录到被 dedicated worker 取出”的阶段；若取出时目标交易仍在执行，
    /// requirement 会被延迟到该交易执行完成后处理。编码方式为：高位保存受影响 incarnation，低两位表示：
    /// - `00`：默认值，该 incarnation 不受影响。
    /// - `01`：requirement 已延迟，等待交易执行结束。
    /// - `10`：requirement 已完成。
    /// - `11`：不可达。
    deferred_requirements_status: Vec<CachePadded<AtomicU32>>,

    /// 尚未激活的模块发布要求。
    ///
    /// 当某交易提交并发布模块时，这里保存 requirement 集合，以及可能受影响的交易区间
    /// `[from_idx, to_idx)`。若当时没有 dedicated worker，记录者会成为 dedicated worker。
    /// pending 要求稍后被激活成 active requirements，从而避免在顺序 commit hook 内遍历整段区间。
    ///
    /// 当前最多只允许一个 pending：`record_requirements()` 设置最小阻塞 index 后，下一笔提交会被
    /// `is_commit_blocked()` 阻塞，直到该 pending 被激活和处理。
    pending_requirements: CachePadded<Mutex<Option<PendingRequirement<R>>>>,

    /// active requirements 由 dedicated worker 访问，频率较低，因此不额外 cache padding。
    ///
    /// `ValidationRequirement` 会借用其中的 requirement 集合；调用顺序必须保证这些借用不会跨越
    /// 会清空 active 集合的处理完成路径。
    active_requirements: ExplicitSyncWrapper<ActiveRequirements<R>>,
}

impl<R: Clone + Ord> ColdValidationRequirements<R> {
    pub(crate) fn new(num_txns: u32) -> Self {
        Self {
            num_txns,
            dedicated_worker_id: CachePadded::new(AtomicU32::new(u32::MAX)),
            min_idx_with_unprocessed_validation_requirement: CachePadded::new(AtomicU32::new(
                u32::MAX,
            )),
            deferred_requirements_status: (0..num_txns)
                .map(|_| CachePadded::new(AtomicU32::new(0)))
                .collect(),
            pending_requirements: CachePadded::new(Mutex::new(None)),
            active_requirements: ExplicitSyncWrapper::new(ActiveRequirements {
                requirements: BTreeSet::new(),
                versions: BTreeMap::new(),
            }),
        }
    }

    /// 记录一次模块发布带来的冷校验要求。
    ///
    /// # 调用约束
    ///
    /// 只能在顺序 commit hook 中调用，也就是持有 `queueing_commits_lock` 时调用。当前
    /// “最多一个 pending requirement” 的不变量依赖这个约束：本函数降低
    /// `min_idx_with_unprocessed_validation_requirement` 后，`is_commit_blocked()` 会阻止后续提交，
    /// 也就阻止下一次记录，直到当前 pending 被激活并处理。
    ///
    /// 如果未来允许从 commit 路径之外记录要求，`Option<PendingRequirement>` 必须恢复为
    /// `Vec<PendingRequirement>`，并放宽 `activate_pending_requirements()` 的起始 index 检查。
    ///
    /// 记录区间为 `(calling_txn_idx, min_never_scheduled_idx)`。不小于
    /// `min_never_scheduled_idx` 的交易此前从未被调度，之后执行时会自然观察到已发布模块，
    /// 因此不需要冷校验。`requirements` 不能为空；空集合没有阻塞提交的意义。
    pub(crate) fn record_requirements(
        &self,
        worker_id: u32,
        calling_txn_idx: TxnIndex,
        min_never_scheduled_idx: TxnIndex,
        requirements: BTreeSet<R>,
    ) -> Result<(), PanicError> {
        if min_never_scheduled_idx > self.num_txns || min_never_scheduled_idx <= calling_txn_idx {
            return Err(code_invariant_error(format!(
                "Invalid min_never_scheduled_idx = {} for calling_txn_idx = {} and num_txns = {}",
                min_never_scheduled_idx, calling_txn_idx, self.num_txns
            )));
        }

        if calling_txn_idx + 1 == std::cmp::min(self.num_txns, min_never_scheduled_idx) {
            // 影响区间为空：所有可能受影响交易都在 `min_never_scheduled_idx` 之前。
            return Ok(());
        }

        if requirements.is_empty() {
            return Err(code_invariant_error(format!(
                "Empty requirements to record for calling_txn_idx = {}",
                calling_txn_idx
            )));
        }

        let mut pending_reqs = self.pending_requirements.lock();
        if pending_reqs.is_some() {
            return Err(code_invariant_error(format!(
                "Pending requirement already exists when recording for calling_txn_idx = {}",
                calling_txn_idx
            )));
        }
        *pending_reqs = Some(PendingRequirement {
            requirements,
            from_idx: calling_txn_idx + 1,
            to_idx: min_never_scheduled_idx,
        });

        // 记录 pending 时的原子字段更新在 `pending_requirements` 锁下完成，避免与激活路径 drain
        // 交错。为了保持不变量简单，相关更新，包括 `validation_requirement_processed()` 中的推进，
        // 也复用同一把锁。
        let _ = self.dedicated_worker_id.compare_exchange(
            u32::MAX,
            worker_id,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        let prev_min_idx = self
            .min_idx_with_unprocessed_validation_requirement
            .swap(calling_txn_idx + 1, Ordering::Relaxed);
        if prev_min_idx <= calling_txn_idx {
            // 若已有更低或相等的未处理水位，`calling_txn_idx` 本不可能提交到这里；否则说明提交阻塞
            // 或 pending 激活不变量被破坏。
            return Err(code_invariant_error(format!(
                "Recording validation requirements, min idx = {} <= calling_txn_idx = {}",
                prev_min_idx, calling_txn_idx
            )));
        }

        Ok(())
    }

    pub(crate) fn is_dedicated_worker(&self, worker_id: u32) -> bool {
        self.dedicated_worker_id.load(Ordering::Relaxed) == worker_id
    }

    /// dedicated worker 拉取下一项可处理的冷校验要求。
    ///
    /// 若调用者不是 dedicated worker，直接返回 `None`。否则该函数会先激活 pending requirement：
    /// 对仍在执行的交易标记 deferred，对已执行交易转入 active requirements。随后只要最低 index
    /// 的 active requirement 不超过 `idx_threshold`，就返回它。逐项 drain 的目的有两个：
    /// 实现更简单，并且可在低 index 校验完成后尽快解除提交阻塞。
    ///
    /// 调用方可先检查 `is_dedicated_worker()`，避免在不是 dedicated worker 时计算阈值。
    pub(crate) fn get_validation_requirement_to_process<'a>(
        &self,
        worker_id: u32,
        idx_threshold: TxnIndex,
        statuses: &ExecutionStatuses,
    ) -> Result<Option<(TxnIndex, Incarnation, ValidationRequirement<'a, R>)>, PanicError> {
        if !self.is_dedicated_worker(worker_id) {
            return Ok(None);
        }

        self.activate_pending_requirements(statuses)?;

        // 激活 pending 后可能发现区间内没有交易需要校验，于是清空要求并重置 dedicated worker。
        // 即使并发 `record_requirements()` 随后重新分配 dedicated worker，也不可能分配给当前正在执行
        // 这里的 worker，因此重新检查可可靠识别 reset。
        if !self.is_dedicated_worker(worker_id) {
            return Ok(None);
        }

        // drain 后，其他 worker 可能并发记录新的 pending 并降低全局最小未处理水位。
        // 因此选择 active requirement 时必须以 `active_requirements.versions` 为准，而不是全局水位。
        let active_reqs = self.active_requirements.dereference();
        let (min_active_requirement_idx, (incarnation, is_executing)) =
            active_reqs.versions.first_key_value().ok_or_else(|| {
                // dedicated worker 在方法开始时存在，且只有它自己能重置；active 为空说明不变量损坏。
                code_invariant_error(
                    "Empty active requirements in get_validation_requirement_to_process",
                )
            })?;

        if *min_active_requirement_idx <= idx_threshold {
            return Ok(Some((
                *min_active_requirement_idx,
                *incarnation,
                ValidationRequirement::new(
                    self.active_requirements.dereference_mut(),
                    *is_executing,
                ),
            )));
        }

        Ok(None)
    }

    /// 报告刚处理完的一项 active requirement。
    ///
    /// 调用者必须是 dedicated worker，并且调用顺序必须与
    /// `get_validation_requirement_to_process()` 交替。处理 requirement 有两种含义：
    /// - 已完成实际冷校验。
    /// - 如果目标交易仍在执行，则已把 requirement 延迟给执行该交易的 worker。
    ///
    /// `validation_still_needed = true` 表示走第二种 deferred 路径，提交仍需等目标执行 worker 完成。
    /// 返回值为 `true` 表示这是最后一项 requirement，dedicated worker 已被释放。
    pub(crate) fn validation_requirement_processed(
        &self,
        worker_id: u32,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        validation_still_needed: bool,
    ) -> Result<bool, PanicError> {
        if !self.is_dedicated_worker(worker_id) {
            return Err(code_invariant_error(format!(
                "Worker {} is not the dedicated worker in validation_requirement_processed",
                worker_id
            )));
        }

        let active_reqs = self.active_requirements.dereference_mut();
        let min_idx = active_reqs.versions.keys().min().ok_or_else(|| {
            code_invariant_error(format!(
                "Active requirements are empty in validation_requirement_processed for idx = {}",
                txn_idx
            ))
        })?;
        if *min_idx != txn_idx {
            return Err(code_invariant_error(format!(
                "min idx in recorded versions = {} != validated idx = {}",
                *min_idx, txn_idx
            )));
        }
        let required_incarnation = active_reqs.versions.remove(&txn_idx);
        if required_incarnation.is_none_or(|(req_incarnation, _)| req_incarnation != incarnation) {
            return Err(code_invariant_error(format!(
                "Required incarnation {:?} != validated incarnation {} in validation_requirement_processed",
                required_incarnation, incarnation
            )));
        }
        if validation_still_needed {
            // 下方可能先更新 deferred 状态，再推进最小未处理水位；提交检查的读取顺序相反，
            // 因此只要看到水位已经变高，就也会看到这里递增后的 deferred 编码，即使使用 Relaxed。
            //
            // 使用 `fetch_max` 是因为真正执行交易的 worker 可能先报告 deferred requirement 已完成；
            // 当前 dedicated worker 随后再设置阻塞状态时不能把完成状态覆盖回阻塞。
            self.deferred_requirements_status[txn_idx as usize]
                .fetch_max(blocked_incarnation_status(incarnation), Ordering::Relaxed);
        }

        self.advance_min_unprocessed_idx(active_reqs);

        Ok(active_reqs.versions.is_empty())
    }

    pub(crate) fn deferred_requirements_completed(
        &self,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<(), PanicError> {
        let new_status = unblocked_incarnation_status(incarnation);
        self.deferred_requirements_status[txn_idx as usize]
            .fetch_max(new_status, Ordering::Relaxed);
        Ok(())
    }

    /// 判断指定交易版本是否仍被冷校验阻塞。
    ///
    /// 正确性依赖调用的 `txn_idx` 单调递增；Block-STM v2 只在检查下一笔可提交交易时调用该函数，
    /// 满足该假设。
    pub(crate) fn is_commit_blocked(&self, txn_idx: TxnIndex, incarnation: Incarnation) -> bool {
        // 读取顺序很重要：记录路径按相反顺序写入。这里先检查给定 index 及以下是否仍有未调度/未激活要求，
        // 再检查该交易是否有已调度但尚未完成的 deferred requirement。
        self.min_idx_with_unprocessed_validation_requirement
            .load(Ordering::Relaxed)
            <= txn_idx
            || self.deferred_requirements_status[txn_idx as usize].load(Ordering::Relaxed)
                == blocked_incarnation_status(incarnation)
    }
}

fn blocked_incarnation_status(incarnation: Incarnation) -> u32 {
    (incarnation << 2) | 1
}

fn unblocked_incarnation_status(incarnation: Incarnation) -> u32 {
    (incarnation << 2) | 2
}

// 内部辅助接口。
impl<R: Clone + Ord> ColdValidationRequirements<R> {
    /// 把最小未处理水位同步到 active versions 的最小 index。
    ///
    /// 如果 active 为空，则把水位设为 `u32::MAX`，清空 requirements 并释放 dedicated worker。
    /// 只有 pending 为空时才更新；若 pending 非空，并发记录可能已经降低水位，当前 worker 不能覆盖它。
    ///
    /// 返回 `Some(prev_min)` 表示完成了 swap；返回 `None` 表示因 pending 非空跳过。
    fn advance_min_unprocessed_idx(&self, active_reqs: &mut ActiveRequirements<R>) -> Option<u32> {
        let new_min = active_reqs
            .versions
            .keys()
            .min()
            .copied()
            .unwrap_or(u32::MAX);
        let pending_reqs = self.pending_requirements.lock();
        if pending_reqs.is_some() {
            return None;
        }
        let prev_min = self
            .min_idx_with_unprocessed_validation_requirement
            .swap(new_min, Ordering::Relaxed);
        if new_min == u32::MAX {
            active_reqs.requirements.clear();
            self.dedicated_worker_id.store(u32::MAX, Ordering::Relaxed);
        }
        Some(prev_min)
    }

    // drain 并激活 pending requirements。激活后将最小未处理水位推进到第一个 active version，
    // 跳过没有要求的 gap；如果没有 active requirement，则重置为 `u32::MAX`。
    fn activate_pending_requirements(
        &self,
        statuses: &ExecutionStatuses,
    ) -> Result<(), PanicError> {
        let pending_req = {
            let mut guard = self.pending_requirements.lock();
            match guard.take() {
                Some(req) => req,
                None => return Ok(()),
            }
        };

        let starting_idx = pending_req.from_idx;
        let ending_idx = pending_req.to_idx;
        if starting_idx >= ending_idx || ending_idx > self.num_txns {
            return Err(code_invariant_error(format!(
                "Invariant broken, starting idx {} >= ending idx {} or ending idx > num_txns {}",
                starting_idx, ending_idx, self.num_txns
            )));
        }

        let new_versions: BTreeMap<TxnIndex, (Incarnation, bool)> = (starting_idx..ending_idx)
            .filter_map(|txn_idx| {
                statuses
                    .requires_module_validation(txn_idx)
                    .map(|(incarnation, is_executing)| (txn_idx, (incarnation, is_executing)))
            })
            .collect();

        let active_reqs = self.active_requirements.dereference_mut();
        active_reqs.requirements.extend(pending_req.requirements);
        active_reqs.versions.extend(new_versions);

        // 将最小未处理水位推进到第一个 active version，或在 active 为空时重置为 `u32::MAX`。
        // 这一步必须跳过激活时处于 `PendingScheduling`/`Aborted` 且未进入 active versions 的 gap，
        // 否则水位会停在 `starting_idx` 并无意义地阻塞 gap 交易提交。
        //
        // 重要不变量：当 pending 为空，也就是没有并发记录时，旧水位必须等于 `starting_idx`。
        // 原因是：
        // 1. `record_requirements()` 通过 swap 把水位设为 `from_idx`；当前最多一个 pending，
        //    第二次记录会被 `is_commit_blocked()` 阻塞，直到第一次完成。
        // 2. 从记录到这里没有其他写者能改变水位：dedicated worker 正在此处运行，pending 也为空。
        //
        // 如果未来支持多个 requirement，只要新的 `from_idx` 仍随顺序提交单调不降，该不变量仍成立。
        // 若 requirement 可从非 commit 并发来源以非单调 index 到达，则需要删除该检查或放宽为
        // `prev_min <= starting_idx`。
        if let Some(prev_min) = self.advance_min_unprocessed_idx(active_reqs) {
            if prev_min != starting_idx {
                return Err(code_invariant_error(format!(
                    "activate_pending_requirements: prev min_unprocessed {} != starting_idx {}",
                    prev_min, starting_idx
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler_status::{ExecutionStatus, SchedulingStatus, StatusWithIncarnation};
    use claims::{assert_err, assert_none, assert_ok, assert_ok_eq, assert_some, assert_some_eq};

    // 测试用 requirement 类型，简化断言。
    type TestRequirement = u32;

    // 创建默认 `ExecutionStatuses` 的测试辅助函数。
    fn create_mock_execution_statuses(num_txns: u32) -> ExecutionStatuses {
        let mut statuses = Vec::new();
        for _ in 0..num_txns {
            statuses.push(ExecutionStatus::new());
        }
        ExecutionStatuses::new_for_test(
            crate::scheduler_v2::ExecutionQueueManager::new_for_test(num_txns),
            statuses,
        )
    }

    // 创建带指定交易状态的 `ExecutionStatuses` 测试辅助函数。
    fn create_execution_statuses_with_txns(
        num_txns: u32,
        mut txn_configs: BTreeMap<TxnIndex, (SchedulingStatus, Incarnation)>,
    ) -> ExecutionStatuses {
        let mut statuses = Vec::new();
        for i in 0..num_txns {
            // 若该交易有专门配置，则使用测试状态覆盖默认状态。
            if let Some((status, incarnation)) = txn_configs.remove(&i) {
                statuses.push(ExecutionStatus::new_for_test(
                    StatusWithIncarnation::new_for_test(status, incarnation),
                    0, // `num_stalls`
                ));
            } else {
                statuses.push(ExecutionStatus::new());
            }
        }
        ExecutionStatuses::new_for_test(
            crate::scheduler_v2::ExecutionQueueManager::new_for_test(num_txns),
            statuses,
        )
    }

    fn test_active_requirements_empty(requirements: &ColdValidationRequirements<TestRequirement>) {
        assert_eq!(
            requirements
                .active_requirements
                .dereference()
                .requirements
                .len(),
            0
        );
        assert_eq!(
            requirements
                .active_requirements
                .dereference()
                .versions
                .len(),
            0
        );
    }

    #[test]
    fn test_new_cold_validation_requirements() {
        let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
        let statuses = create_mock_execution_statuses(10);

        // 初始状态不应有 dedicated worker。
        for id in 0..10 {
            assert!(!requirements.is_dedicated_worker(id));
            assert_none!(requirements
                .get_validation_requirement_to_process(id, 10, &statuses)
                .unwrap());
        }

        // 初始状态下没有交易应被阻塞。
        for i in 0..10 {
            assert!(!requirements.is_commit_blocked(i, 0));
            assert!(!requirements.is_commit_blocked(i, 1));
        }
    }

    #[test]
    fn test_incarnation_status_encoding() {
        for incarnation in 0..100 {
            assert_eq!(blocked_incarnation_status(incarnation), 4 * incarnation + 1);
            assert_eq!(
                unblocked_incarnation_status(incarnation),
                4 * incarnation + 2
            );
        }
    }

    #[test]
    fn test_no_qualifying_transactions() {
        let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
        let statuses = create_execution_statuses_with_txns(
            10,
            [
                (4, (SchedulingStatus::PendingScheduling, 1)),
                (5, (SchedulingStatus::Aborted, 1)),
                (6, (SchedulingStatus::Aborted, 1)),
                (7, (SchedulingStatus::PendingScheduling, 1)),
            ]
            .into_iter()
            .collect(),
        );

        // 记录一项 requirement。
        requirements
            .record_requirements(1, 3, 9, BTreeSet::from([100]))
            .unwrap();
        assert!(requirements.is_dedicated_worker(1));

        // 区间内没有符合条件的交易，因此不应返回校验要求。
        assert_none!(requirements
            .get_validation_requirement_to_process(1, 20, &statuses)
            .unwrap());

        // 没有可处理要求时应释放 dedicated worker。
        assert!(!requirements.is_dedicated_worker(1));
    }

    mod record_requirements_tests {
        use super::*;

        #[test]
        fn test_record_requirements_basic() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
            let worker_id = 1;
            let calling_txn_idx = 3;
            let min_not_scheduled_idx = 7;
            let test_requirements = BTreeSet::from([100, 200, 300]);

            let result = requirements.record_requirements(
                worker_id,
                calling_txn_idx,
                min_not_scheduled_idx,
                test_requirements,
            );

            assert!(result.is_ok());
            assert!(requirements.is_dedicated_worker(worker_id));
            // 要求应先记录为 pending。
            assert!(requirements.pending_requirements.lock().is_some());
            test_active_requirements_empty(&requirements);

            // 其他 worker 不应被视为 dedicated。
            assert!(!requirements.is_dedicated_worker(0));
            assert!(!requirements.is_dedicated_worker(2));

            // `calling_txn_idx + 1` 之后的交易应被阻塞。
            for i in calling_txn_idx + 1..10 {
                assert!(requirements.is_commit_blocked(i, 0));
                // pending 水位阻塞适用于所有 incarnation。
                assert!(requirements.is_commit_blocked(i, 1));
            }

            // 影响区间之外的交易不应被阻塞。
            assert!(!requirements.is_commit_blocked(0, 0));
            assert!(!requirements.is_commit_blocked(calling_txn_idx, 0));
        }

        #[test]
        fn test_record_requirements_edge_cases() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);

            // 相邻 index 形成空影响区间。
            let result = requirements.record_requirements(5, 5, 6, BTreeSet::from([100]));
            assert!(result.is_ok());

            // 最后一笔交易发布模块不会影响后续交易。
            let result = requirements.record_requirements(0, 9, 10, BTreeSet::from([100]));
            assert!(result.is_ok());

            assert!(requirements.pending_requirements.lock().is_none());
            test_active_requirements_empty(&requirements);

            // 空影响区间不应分配 dedicated worker。
            assert!(!requirements.is_dedicated_worker(0));
            assert!(!requirements.is_dedicated_worker(5));
        }

        #[test]
        fn test_record_requirements_error_conditions() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);

            // `min_not_scheduled_idx > num_txns` 是非法输入。
            assert_err!(requirements.record_requirements(0, 5, 15, BTreeSet::from([100])));

            // `min_not_scheduled_idx <= calling_txn_idx` 没有合法影响区间。
            assert_err!(requirements.record_requirements(0, 5, 5, BTreeSet::from([100])));
            assert_err!(requirements.record_requirements(0, 5, 4, BTreeSet::from([100])));

            assert_ok!(requirements.record_requirements(0, 1, 5, BTreeSet::from([100])));
            // 第一个 pending 尚未处理完时，第二次记录必须失败。
            assert_err!(requirements.record_requirements(0, 1, 5, BTreeSet::from([100])));

            // 空 requirement 集合应被拒绝；这里使用新实例避免 pending 干扰。
            let requirements2 = ColdValidationRequirements::<TestRequirement>::new(10);
            assert_err!(requirements2.record_requirements(0, 1, 5, BTreeSet::new()));
        }
    }

    mod dedicated_worker_tests {
        use super::*;

        #[test]
        fn test_dedicated_worker_assignment() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);

            // 初始状态没有 dedicated worker。
            assert!(!requirements.is_dedicated_worker(0));
            assert!(!requirements.is_dedicated_worker(1));

            // 第一个记录 requirement 的 worker 成为 dedicated worker。
            assert_ok!(requirements.record_requirements(5, 2, 8, BTreeSet::from([100])));
            assert!(requirements.is_dedicated_worker(5));
            assert!(!requirements.is_dedicated_worker(3));

            // 第一个 pending 尚未处理完时，第二次记录必须失败。
            assert_err!(requirements.record_requirements(3, 1, 9, BTreeSet::from([200])));
            assert!(requirements.is_dedicated_worker(5)); // 仍然是 worker 5。
            assert!(!requirements.is_dedicated_worker(3));
        }

        #[test]
        fn test_dedicated_worker_reset() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
            let statuses = create_execution_statuses_with_txns(
                10,
                [
                    (4, (SchedulingStatus::Executed, 1)),
                    (5, (SchedulingStatus::Executed, 2)),
                ]
                .into_iter()
                .collect(),
            );

            // 记录 requirement。
            requirements
                .record_requirements(1, 3, 7, BTreeSet::from([100]))
                .unwrap();
            assert!(requirements.is_dedicated_worker(1));
            test_active_requirements_empty(&requirements);

            // 逐项获取并处理 requirement。
            assert_some_eq!(
                requirements
                    .get_validation_requirement_to_process(1, 4, &statuses)
                    .unwrap(),
                (4, 1, ValidationRequirement {
                    requirements: &BTreeSet::from([100]),
                    is_deferred: false
                })
            );
            assert!(!requirements
                .validation_requirement_processed(1, 4, 1, false)
                .unwrap());

            assert!(requirements.is_dedicated_worker(1));
            assert_some_eq!(
                requirements
                    .get_validation_requirement_to_process(1, 10, &statuses)
                    .unwrap(),
                (5, 2, ValidationRequirement {
                    requirements: &BTreeSet::from([100]),
                    is_deferred: false
                })
            );
            assert!(requirements
                .validation_requirement_processed(1, 5, 2, false)
                .unwrap());

            // 所有 requirement 处理完成后应释放 dedicated worker。
            assert!(!requirements.is_dedicated_worker(1));
        }
    }

    mod validation_requirement_processing_tests {
        use super::*;

        #[test]
        fn test_get_validation_requirement_to_process() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);

            let txn_configs: BTreeMap<TxnIndex, (SchedulingStatus, Incarnation)> = [
                (2, (SchedulingStatus::Executing(BTreeSet::new()), 3)),
                (3, (SchedulingStatus::Executed, 1)),
                (5, (SchedulingStatus::Executed, 2)),
                (6, (SchedulingStatus::Executing(BTreeSet::new()), 1)),
                (7, (SchedulingStatus::Executed, 2)),
            ]
            .into_iter()
            .collect();
            let statuses = create_execution_statuses_with_txns(10, txn_configs.clone());

            // 记录 requirement。
            assert_ok!(requirements.record_requirements(1, 2, 7, BTreeSet::from([100, 200])));

            let btree_reqs = BTreeSet::from([100, 200]);

            // `calling_txn_idx = 2` 且 `min_not_scheduled_idx = 7`，因此只有交易 3、5、6 会有要求。
            for (txn_idx, (status, incarnation)) in txn_configs.into_iter() {
                if txn_idx == 2 || txn_idx == 7 {
                    continue;
                }

                // 未报告 processed 之前，重复调用应返回同一项 requirement。
                for _ in 0..2 {
                    // 获取校验要求。
                    assert_some_eq!(
                        requirements
                            .get_validation_requirement_to_process(1, 10, &statuses)
                            .unwrap(),
                        (
                            txn_idx,
                            incarnation,
                            if status == SchedulingStatus::Executed {
                                ValidationRequirement {
                                    requirements: &btree_reqs,
                                    is_deferred: false,
                                }
                            } else {
                                ValidationRequirement {
                                    requirements: &btree_reqs,
                                    is_deferred: true,
                                }
                            }
                        )
                    );
                }

                assert!(requirements.is_commit_blocked(txn_idx, incarnation));

                assert_ok_eq!(
                    requirements.validation_requirement_processed(1, txn_idx, incarnation, false),
                    txn_idx == 6
                );

                assert!(!requirements.is_commit_blocked(txn_idx, incarnation));
            }

            // 所有 requirement 已处理完成。
            assert!(!requirements.is_dedicated_worker(1));
            test_active_requirements_empty(&requirements);
        }

        #[test]
        fn test_get_validation_requirement_to_process_threshold() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
            let statuses = create_execution_statuses_with_txns(
                10,
                [(7, (SchedulingStatus::Executed, 1))].into_iter().collect(),
            );

            // 记录 requirement。
            assert_ok!(requirements.record_requirements(1, 3, 9, BTreeSet::from([100])));

            // 阈值较低时不应取出 index 更高的 requirement。
            assert_none!(requirements
                .get_validation_requirement_to_process(1, 6, &statuses)
                .unwrap()); // 因阈值限制返回 `None`。

            // 阈值足够高时可以取出 requirement。
            assert_some!(requirements
                .get_validation_requirement_to_process(1, 7, &statuses)
                .unwrap());
        }

        #[test]
        fn test_validation_requirement_processed_deferred() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);
            let statuses = create_execution_statuses_with_txns(
                10,
                [(4, (SchedulingStatus::Executing(BTreeSet::new()), 1))]
                    .into_iter()
                    .collect(),
            );

            // 记录并激活 requirement。
            assert_ok!(requirements.record_requirements(1, 3, 7, BTreeSet::from([100])));
            assert_ok!(requirements.activate_pending_requirements(&statuses));

            // 直接按 deferred 处理；该测试不需要先调用 get。
            assert_ok!(requirements.validation_requirement_processed(1, 4, 1, true));

            // deferred 未完成前仍应阻塞提交。
            assert!(requirements.is_commit_blocked(4, 1));
            // 更高 incarnation 不应被旧 deferred 状态阻塞。
            assert!(!requirements.is_commit_blocked(4, 2));

            // 完成 deferred requirement 后应解除阻塞。
            assert_ok!(requirements.deferred_requirements_completed(4, 1));

            assert!(!requirements.is_commit_blocked(4, 1));
        }

        #[test]
        fn test_validation_requirement_processed_error_conditions() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(10);

            assert_err!(requirements.validation_requirement_processed(2, 4, 1, false));
            assert_err!(requirements.validation_requirement_processed(1, 6, 2, true));
            assert_err!(requirements.validation_requirement_processed(1, 5, 1, false));

            let statuses = create_execution_statuses_with_txns(
                10,
                [(7, (SchedulingStatus::Executed, 1))].into_iter().collect(),
            );
            requirements
                .record_requirements(1, 3, 8, BTreeSet::from([100]))
                .unwrap();
            assert_some_eq!(
                requirements
                    .get_validation_requirement_to_process(1, 10, &statuses)
                    .unwrap(),
                (7, 1, ValidationRequirement {
                    requirements: &BTreeSet::from([100]),
                    is_deferred: false
                })
            );
            // worker ID、交易 index 或 incarnation 不匹配都应失败。
            assert_err!(requirements.validation_requirement_processed(2, 7, 1, false));
            assert_err!(requirements.validation_requirement_processed(1, 6, 1, false));
            assert_err!(requirements.validation_requirement_processed(1, 8, 1, false));
            assert_err!(requirements.validation_requirement_processed(1, 7, 2, true));
        }
    }

    mod multiple_requirements_tests {
        use super::*;

        #[test]
        fn test_second_record_while_pending_fails() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(20);

            assert!(requirements.pending_requirements.lock().is_none());
            assert_ok!(requirements.record_requirements(1, 10, 15, BTreeSet::from([500])));
            assert!(requirements.pending_requirements.lock().is_some());

            // 第一个 pending 仍存在时，第二次记录必须失败。
            assert_err!(requirements.record_requirements(2, 5, 12, BTreeSet::from([300])));
        }

        #[test]
        fn test_sequential_record_activate_cycles() {
            let requirements = ColdValidationRequirements::<TestRequirement>::new(15);
            let statuses = create_execution_statuses_with_txns(
                15,
                [
                    (6, (SchedulingStatus::Executed, 1)),
                    (9, (SchedulingStatus::Executing(BTreeSet::new()), 2)),
                ]
                .into_iter()
                .collect(),
            );

            // 第一轮记录、激活、处理。
            assert_ok!(requirements.record_requirements(1, 5, 10, BTreeSet::from([100, 200])));
            assert!(requirements.is_dedicated_worker(1));

            // 获取并处理两个 active version：6 和 9。
            assert_some_eq!(
                requirements
                    .get_validation_requirement_to_process(1, 20, &statuses)
                    .unwrap(),
                (6, 1, ValidationRequirement {
                    requirements: &BTreeSet::from([100, 200]),
                    is_deferred: false
                })
            );
            assert_ok!(requirements.validation_requirement_processed(1, 6, 1, false));

            assert_some_eq!(
                requirements
                    .get_validation_requirement_to_process(1, 20, &statuses)
                    .unwrap(),
                (9, 2, ValidationRequirement {
                    requirements: &BTreeSet::from([100, 200]),
                    is_deferred: true
                })
            );
            assert_ok!(requirements.validation_requirement_processed(1, 9, 2, true));
            test_active_requirements_empty(&requirements);

            // 所有 requirement 处理完后 dedicated worker 被释放。
            assert!(!requirements.is_dedicated_worker(1));

            // pending 已清空，因此第二轮记录可以成功。
            assert_ok!(requirements.record_requirements(2, 10, 15, BTreeSet::from([300])));
            assert!(requirements.is_dedicated_worker(2));
        }
    }
}
