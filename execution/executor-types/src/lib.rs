// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
#![forbid(unsafe_code)]

use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_scratchpad::SparseMerkleTree;
use aptos_storage_interface::state_store::state_view::cached_state_view::CachedStateView;
use aptos_types::{
    account_config::{
        randomness_event::RANDOMNESS_GENERATED_EVENT_MOVE_TYPE_TAG, NEW_EPOCH_EVENT_MOVE_TYPE_TAG,
        NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG,
    },
    block_executor::{config::BlockExecutorConfigFromOnchain, partitioner::ExecutableBlock},
    contract_event::ContractEvent,
    dkg::{chunky_dkg::CHUNKY_DKG_START_EVENT_MOVE_TYPE_TAG, DKG_START_EVENT_MOVE_TYPE_TAG},
    jwks::OBSERVED_JWK_UPDATED_MOVE_TYPE_TAG,
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_key::StateKey,
    transaction::{
        PersistedAuxiliaryInfo, Transaction, TransactionInfo, TransactionListWithProofV2,
        TransactionOutputListWithProofV2, Version,
    },
    write_set::WriteSet,
};
pub use error::{ExecutorError, ExecutorResult};
pub use ledger_update_output::LedgerUpdateOutput;
use state_compute_result::StateComputeResult;
use std::{
    collections::BTreeSet,
    ops::Deref,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

mod error;
pub mod execution_output;
mod ledger_update_output;
mod metrics;
pub mod planned;
pub mod state_checkpoint_output;
pub mod state_compute_result;
pub mod transactions_with_output;

/// 状态同步 chunk 执行器的公共边界。
///
/// `ChunkExecutorTrait` 由 state sync 调用，输入来自已验证的
/// `LedgerInfoWithSignatures` 和对应证明。实现方会在内部暂存执行输出、
/// state checkpoint 与 ledger update，直到 `commit_chunk()` 被调用才把结果提交到存储。
///
/// 重要语义：
/// - `enqueue_*` 只推进内存中的待提交状态，不等价于数据库提交。
/// - `update_ledger()` 独立计算 transaction accumulator，供后续 commit 使用。
/// - `reset()` 必须以存储中最新 committed 状态为准，丢弃未提交的中间缓存。
/// - `finish()` 释放 SMT 等大对象；调用后实现方不应再依赖旧的缓存状态。
pub trait ChunkExecutorTrait: Send + Sync {
    /// 校验交易证明与目标 ledger info，并在校验通过后执行 chunk、更新 ledger。
    ///
    /// 这是测试和 fuzzing 场景使用的组合接口，等价于依次调用
    /// `enqueue_chunk_by_execution()` 与 `update_ledger()`。调用方仍然需要之后显式
    /// `commit_chunk()`，否则输出只停留在 executor 的待提交状态中。
    #[cfg(any(test, feature = "fuzzing"))]
    fn execute_chunk(
        &self,
        txn_list_with_proof: TransactionListWithProofV2,
        // 目标 `LedgerInfo` 已由调用方独立验证；交易证明都以该版本为边界。
        verified_target_li: &LedgerInfoWithSignatures,
        epoch_change_li: Option<&LedgerInfoWithSignatures>,
    ) -> Result<()> {
        self.enqueue_chunk_by_execution(txn_list_with_proof, verified_target_li, epoch_change_li)?;

        self.update_ledger()
    }

    /// 与 `execute_chunk()` 类似，但直接应用已证明的交易输出。
    ///
    /// 该路径用于 state sync 下载输出而不是重新执行交易的模式。它仍然只生成待提交
    /// 结果，不会绕过 `update_ledger()` 或后续 `commit_chunk()` 的版本检查。
    #[cfg(any(test, feature = "fuzzing"))]
    fn apply_chunk(
        &self,
        txn_output_list_with_proof: TransactionOutputListWithProofV2,
        // 目标 `LedgerInfo` 已由调用方独立验证；输出证明都以该版本为边界。
        verified_target_li: &LedgerInfoWithSignatures,
        epoch_change_li: Option<&LedgerInfoWithSignatures>,
    ) -> Result<()> {
        self.enqueue_chunk_by_transaction_outputs(
            txn_output_list_with_proof,
            verified_target_li,
            epoch_change_li,
        )?;

        self.update_ledger()
    }

    /// 校验交易证明并执行 chunk，生成后续 chunk 可以继续叠加的 state checkpoint。
    ///
    /// 该阶段只计算状态树相关输出，不计算顶层 transaction accumulator。这样 state sync
    /// 可以把“执行/应用状态”和“账本累加器更新”拆开调度：前者依赖状态视图，后者依赖
    /// 已排序的交易信息。失败时实现方必须保留可 reset 的边界，不能提交半成品。
    fn enqueue_chunk_by_execution(
        &self,
        txn_list_with_proof: TransactionListWithProofV2,
        // 目标 `LedgerInfo` 已由调用方独立验证；交易证明都以该版本为边界。
        verified_target_li: &LedgerInfoWithSignatures,
        epoch_change_li: Option<&LedgerInfoWithSignatures>,
    ) -> Result<()>;

    /// 直接应用交易输出并生成 state checkpoint。
    ///
    /// 调用方提供的是输出证明而不是交易执行输入，因此实现方不能重新解释 VM 语义，只能把
    /// 已证明输出接入同一套 state checkpoint/ledger update 流程。
    fn enqueue_chunk_by_transaction_outputs(
        &self,
        txn_output_list_with_proof: TransactionOutputListWithProofV2,
        // 目标 `LedgerInfo` 已由调用方独立验证；输出证明都以该版本为边界。
        verified_target_li: &LedgerInfoWithSignatures,
        epoch_change_li: Option<&LedgerInfoWithSignatures>,
    ) -> Result<()>;

    /// 基于已暂存的执行输出计算 transaction accumulator，准备进入数据库提交阶段。
    ///
    /// 该调用不会修改共识确认的 ledger info；它只把 chunk 的交易信息折叠到内存中的累加器
    /// 扩展里，供 `commit_chunk()` 形成 `ChunkToCommit`。
    fn update_ledger(&self) -> Result<()>;

    /// 提交此前执行或应用的 chunk，并返回需要广播给节点组件的通知。
    ///
    /// 提交成功后，mempool、event subscription、state sync 等组件可以消费返回值中的事件
    /// 与交易列表。提交失败时调用方不能假定 executor 的缓存仍可继续推进，通常需要 reset
    /// 或按实现方约定恢复。
    fn commit_chunk(&self) -> Result<ChunkCommitNotification>;

    /// 以存储中已提交状态为准重置 chunk executor。
    ///
    /// 这会丢弃尚未 commit 的执行输出、checkpoint 和 accumulator 中间状态，用于 state
    /// sync 重新选择流、处理错误或与 consensus 交接后的恢复。
    fn reset(&self) -> Result<()>;

    /// 释放内部 SMT 等缓存占用的内存。
    ///
    /// `finish()` 是生命周期收尾动作，通常在 state sync 交回 consensus 或关闭 executor
    /// 时调用。它不提交数据，也不改变存储版本，只让内部大对象尽快 drop。
    fn finish(&self);
}

/// state snapshot 增量的内存表示。
///
/// 该结构把某个版本的 SMT 与对应 JMT 更新一起传递给调用方。它拥有 `smt` 和更新列表，因此
/// 可以跨越 executor 内部锁边界移动；但语义上仍绑定到 `version`，不能和其他版本的状态摘要
/// 混用。
pub struct StateSnapshotDelta {
    /// 该增量对应的账本版本。
    pub version: Version,
    /// 调用方接收所有权的稀疏 Merkle 树快照。
    pub smt: SparseMerkleTree,
    /// 需要写入 JMT 的节点更新，元素中包含节点 hash 以及对应的状态 key。
    pub jmt_updates: Vec<(HashValue, (HashValue, StateKey))>,
}

/// 共识 block 执行器的公共边界。
///
/// `BlockExecutorTrait` 由 consensus/pipeline 调用，用 block id 构建一棵可回滚的执行树。
/// 执行阶段只在内存中扩展 block tree；`pre_commit_block()` 会把乐观结果交给存储预提交；
/// `commit_ledger()` 收到带签名的最终 ledger info 后才推进数据库 committed 版本。
pub trait BlockExecutorTrait: Send + Sync {
    /// 返回当前已提交根 block id。
    ///
    /// 该值来自 executor 的根节点，而不是刚执行完成的最新叶子；调用方不能据此判断某个
    /// 未提交分支已经被共识确认。
    fn committed_block_id(&self) -> HashValue;

    /// 从存储重新读取最新 committed block，并重建内部缓存和 block tree。
    ///
    /// reset 会丢弃所有未提交分支，用于 state sync 介入、epoch 切换或错误恢复之后重新对齐
    /// executor 与数据库。
    fn reset(&self) -> Result<()>;

    /// 执行一个 block 并立即计算 ledger update。
    ///
    /// 这是测试和 fuzzing 使用的兼容接口；生产 pipeline 已把执行/state checkpoint 与
    /// `ledger_update()` 拆成独立阶段，便于共识流水线分别调度和缓存中间结果。
    #[cfg(any(test, feature = "fuzzing"))]
    fn execute_block(
        &self,
        block: ExecutableBlock,
        parent_block_id: HashValue,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> ExecutorResult<StateComputeResult> {
        let block_id = block.block_id;
        self.execute_and_update_state(block, parent_block_id, onchain_config)?;
        self.ledger_update(block_id, parent_block_id)
    }

    /// 执行 block，并把状态更新挂到以 `parent_block_id` 为父节点的执行树上。
    ///
    /// 该阶段更新 executor 的内存树状态，但不推进 ledger accumulator，也不提交数据库。
    /// 同一实现通常需要用内部锁保证一个 block tree 更新原子完成。
    fn execute_and_update_state(
        &self,
        block: ExecutableBlock,
        parent_block_id: HashValue,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> ExecutorResult<()>;

    fn ledger_update(
        &self,
        block_id: HashValue,
        parent_block_id: HashValue,
    ) -> ExecutorResult<StateComputeResult>;

    #[cfg(any(test, feature = "fuzzing"))]
    fn commit_blocks(
        &self,
        block_ids: Vec<HashValue>,
        ledger_info_with_sigs: LedgerInfoWithSignatures,
    ) -> ExecutorResult<()> {
        for block_id in block_ids {
            self.pre_commit_block(block_id)?;
        }
        self.commit_ledger(ledger_info_with_sigs)
    }

    fn pre_commit_block(&self, block_id: HashValue) -> ExecutorResult<()>;

    fn commit_ledger(&self, ledger_info_with_sigs: LedgerInfoWithSignatures) -> ExecutorResult<()>;

    /// 释放 block executor 内部 SMT 与缓存结构持有的内存。
    ///
    /// 该调用不改变数据库 committed 版本，也不等价于 `reset()`；它只用于生命周期结束或交接
    /// 时减少内存占用。
    fn finish(&self);

    /// 返回指定 block id 对应的缓存状态视图。
    ///
    /// 视图以 block tree 中的状态为基准，调用方不能在对应节点被 prune 后继续假定旧视图能
    /// 观察到完整历史。
    fn state_view(&self, block_id: HashValue) -> ExecutorResult<CachedStateView>;
}

#[derive(Clone)]
pub enum VerifyExecutionMode {
    NoVerify,
    Verify {
        txns_to_skip: Arc<BTreeSet<Version>>,
        lazy_quit: bool,
        seen_error: Arc<AtomicBool>,
    },
}

impl VerifyExecutionMode {
    pub fn verify_all() -> Self {
        Self::Verify {
            txns_to_skip: Arc::new(BTreeSet::new()),
            lazy_quit: false,
            seen_error: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn verify_except(txns_to_skip: Vec<Version>) -> Self {
        Self::Verify {
            txns_to_skip: Arc::new(txns_to_skip.into_iter().collect()),
            lazy_quit: false,
            seen_error: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn txns_to_skip(&self) -> Arc<BTreeSet<Version>> {
        match self {
            VerifyExecutionMode::NoVerify => Arc::new(BTreeSet::new()),
            VerifyExecutionMode::Verify { txns_to_skip, .. } => txns_to_skip.clone(),
        }
    }

    pub fn set_lazy_quit(mut self, is_lazy_quit: bool) -> Self {
        if let Self::Verify {
            ref mut lazy_quit, ..
        } = self
        {
            *lazy_quit = is_lazy_quit
        }
        self
    }

    pub fn is_lazy_quit(&self) -> bool {
        match self {
            VerifyExecutionMode::NoVerify => false,
            VerifyExecutionMode::Verify { lazy_quit, .. } => *lazy_quit,
        }
    }

    pub fn mark_seen_error(&self) {
        match self {
            VerifyExecutionMode::NoVerify => unreachable!("Should not call in no-verify mode."),
            VerifyExecutionMode::Verify { seen_error, .. } => {
                seen_error.store(true, Ordering::Relaxed)
            },
        }
    }

    pub fn should_verify(&self) -> bool {
        !matches!(self, Self::NoVerify)
    }

    pub fn seen_error(&self) -> bool {
        match self {
            VerifyExecutionMode::NoVerify => false,
            VerifyExecutionMode::Verify { seen_error, .. } => seen_error.load(Ordering::Relaxed),
        }
    }
}

pub trait TransactionReplayer: Send {
    fn enqueue_chunks(
        &self,
        transactions: Vec<Transaction>,
        persisted_info: Vec<PersistedAuxiliaryInfo>,
        transaction_infos: Vec<TransactionInfo>,
        write_sets: Vec<WriteSet>,
        event_vecs: Vec<Vec<ContractEvent>>,
        verify_execution_mode: &VerifyExecutionMode,
    ) -> Result<usize>;

    fn commit(&self) -> Result<Version>;
}

/// 描述刚刚提交的 chunk 需要通知给上层组件的信息。
///
/// `committed_transactions` 是已经进入存储的交易副本；`subscribable_events` 只包含节点内部
/// 服务关心的事件类型；`reconfiguration_occurred` 告诉调用方是否需要触发 epoch/reconfig
/// 相关的后续处理。
#[derive(Clone)]
pub struct ChunkCommitNotification {
    /// 需要转发给节点内部订阅服务的系统事件。
    pub subscribable_events: Vec<ContractEvent>,
    /// 已经成功提交到存储的交易副本。
    pub committed_transactions: Vec<Transaction>,
    /// 本次 chunk 是否触发 reconfiguration。
    pub reconfiguration_occurred: bool,
}

/// 过滤 state sync 和 consensus 提交流程中需要转发给节点内部订阅服务的事件。
///
/// 这里只匹配会影响节点后台组件的系统事件，例如 epoch 切换、DKG、JWK 和 randomness。普通
/// 用户事件不会进入该通道，避免 event subscription service 承担与节点控制流无关的负载。
pub fn should_forward_to_subscription_service(event: &ContractEvent) -> bool {
    let type_tag = event.type_tag();
    type_tag == OBSERVED_JWK_UPDATED_MOVE_TYPE_TAG.deref()
        || type_tag == DKG_START_EVENT_MOVE_TYPE_TAG.deref()
        || type_tag == NEW_EPOCH_EVENT_MOVE_TYPE_TAG.deref()
        || type_tag == NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG.deref()
        || type_tag == RANDOMNESS_GENERATED_EVENT_MOVE_TYPE_TAG.deref()
        || type_tag == CHUNKY_DKG_START_EVENT_MOVE_TYPE_TAG.deref()
}

#[cfg(feature = "bench")]
pub fn should_forward_to_subscription_service_old(event: &ContractEvent) -> bool {
    matches!(
        event.type_tag().to_string().as_str(),
        "0x1::reconfiguration::NewEpochEvent"
            | "0x1::dkg::DKGStartEvent"
            | "\
            0x1::jwks::ObservedJWKsUpdated"
    )
}
