// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::{
    planned::Planned,
    transactions_with_output::{TransactionsToKeep, TransactionsWithOutput},
};
use aptos_config::config::HotStateConfig;
use aptos_drop_helper::DropHelper;
use aptos_storage_interface::state_store::{
    state::LedgerState, state_view::cached_state_view::ShardedStateCache, HotStateUpdates,
};
use aptos_types::{
    contract_event::ContractEvent,
    epoch_state::EpochState,
    transaction::{
        block_epilogue::BlockEndInfo, ExecutionStatus, Transaction, TransactionStatus, Version,
    },
};
use derive_more::Deref;
use std::sync::Arc;

#[derive(Clone, Debug, Deref)]
/// VM 执行阶段的完整输出，是提交工作流后续阶段的输入边界。
///
/// 该类型用 `Arc<DropHelper<Inner>>` 共享不可变结果，避免在 workflow
/// 阶段之间复制交易、输出和状态缓存。`ExecutionOutput` 只表示执行已完成：
/// `to_commit` 尚未写入 ledger，`to_discard`/`to_retry` 仍由调用方决定如何处理，
/// `result_state` 是执行后的状态视图边界，后续 `LedgerUpdateOutput` 和
/// `StateCheckpointOutput` 会基于它继续派生提交所需数据。
pub struct ExecutionOutput {
    #[deref]
    inner: Arc<DropHelper<Inner>>,
}

impl ExecutionOutput {
    pub fn new(
        is_block: bool,
        first_version: Version,
        statuses_for_input_txns: Vec<TransactionStatus>,
        to_commit: TransactionsToKeep,
        to_discard: TransactionsWithOutput,
        to_retry: TransactionsWithOutput,
        result_state: LedgerState,
        state_reads: ShardedStateCache,
        hot_state_updates: HotStateUpdates,
        block_end_info: Option<BlockEndInfo>,
        next_epoch_state: Option<EpochState>,
        subscribable_events: Planned<Vec<ContractEvent>>,
    ) -> Self {
        let next_version = first_version + to_commit.len() as Version;
        assert_eq!(next_version, result_state.latest().next_version());
        if is_block {
            // 共识 block 必须以唯一的状态 checkpoint 或 reconfig 结束，
            // 这样执行根可以作为后续 ledger update 和签名结果的稳定边界。
            assert!(to_commit.is_empty() || to_commit.ends_with_sole_checkpoint());
            assert!(result_state.is_checkpoint());
        } else {
            // 非 block 路径用于 suffix/空输出等内部拼接，不携带待丢弃或重试交易。
            assert!(to_discard.is_empty() && to_retry.is_empty());
        }

        Self::new_impl(Inner {
            is_block,
            first_version,
            statuses_for_input_txns,
            to_commit,
            to_discard,
            to_retry,
            result_state,
            state_reads,
            hot_state_updates,
            block_end_info,
            next_epoch_state,
            subscribable_events,
        })
    }

    pub fn new_empty(state: LedgerState) -> Self {
        Self::new_impl(Inner {
            is_block: false,
            first_version: state.next_version(),
            statuses_for_input_txns: vec![],
            to_commit: TransactionsToKeep::new_empty(),
            to_discard: TransactionsWithOutput::new_empty(),
            to_retry: TransactionsWithOutput::new_empty(),
            state_reads: ShardedStateCache::new_empty(state.version()),
            result_state: state,
            hot_state_updates: HotStateUpdates::new_empty(),
            block_end_info: None,
            next_epoch_state: None,
            subscribable_events: Planned::ready(vec![]),
        })
    }

    pub fn new_dummy_with_input_txns(txns: Vec<Transaction>) -> Self {
        let num_txns = txns.len();
        let success_status = TransactionStatus::Keep(ExecutionStatus::Success);
        Self::new_impl(Inner {
            is_block: false,
            first_version: 0,
            statuses_for_input_txns: vec![success_status; num_txns],
            to_commit: TransactionsToKeep::new_dummy_success(txns),
            to_discard: TransactionsWithOutput::new_empty(),
            to_retry: TransactionsWithOutput::new_empty(),
            result_state: LedgerState::new_empty(HotStateConfig::default()),
            state_reads: ShardedStateCache::new_empty(None),
            hot_state_updates: HotStateUpdates::new_empty(),
            block_end_info: None,
            next_epoch_state: None,
            subscribable_events: Planned::ready(vec![]),
        })
    }

    pub fn new_dummy() -> Self {
        Self::new_dummy_with_input_txns(vec![])
    }

    pub fn reconfig_suffix(&self) -> Self {
        Self::new_impl(Inner {
            is_block: false,
            first_version: self.next_version(),
            statuses_for_input_txns: vec![],
            to_commit: TransactionsToKeep::new_empty(),
            to_discard: TransactionsWithOutput::new_empty(),
            to_retry: TransactionsWithOutput::new_empty(),
            result_state: self.result_state.clone(),
            state_reads: ShardedStateCache::new_empty(self.next_version().checked_sub(1)),
            hot_state_updates: HotStateUpdates::new_empty(),
            block_end_info: None,
            next_epoch_state: self.next_epoch_state.clone(),
            subscribable_events: Planned::ready(vec![]),
        })
    }

    fn new_impl(inner: Inner) -> Self {
        Self {
            inner: Arc::new(DropHelper::new(inner)),
        }
    }

    pub fn num_transactions_to_commit(&self) -> usize {
        self.to_commit.transactions.len()
    }

    pub fn next_version(&self) -> Version {
        self.first_version + self.num_transactions_to_commit() as Version
    }

    pub fn expect_last_version(&self) -> Version {
        self.first_version + self.num_transactions_to_commit() as Version - 1
    }
}

#[derive(Debug)]
/// `ExecutionOutput` 的实际字段集合。
///
/// 字段保持公开是为了 workflow 阶段可以按需借用内部数据；外层 `Arc`
/// 保证这些借用看到的是同一个执行快照。只有 `to_commit` 会进入提交候选集合，
/// 其它字段用于错误处理、状态根计算、事件订阅或 epoch 切换判断。
pub struct Inner {
    pub is_block: bool,
    pub first_version: Version,
    // 输入交易的状态，顺序与输入交易一致。这里包含 BlockMetadata/Validator
    // 交易，但不包含执行过程中追加的 StateCheckpoint/BlockEpilogue。
    pub statuses_for_input_txns: Vec<TransactionStatus>,
    // 将被提交的完整交易序列，必要时包含 StateCheckpoint/BlockEpilogue。
    pub to_commit: TransactionsToKeep,
    pub to_discard: TransactionsWithOutput,
    pub to_retry: TransactionsWithOutput,

    pub result_state: LedgerState,
    /// 执行期间读到的状态项，用于计算状态存储占用和 DB pruner 使用的索引。
    pub state_reads: ShardedStateCache,
    /// hot state 的更新集合，主要用于计算 hot state root hash。
    pub hot_state_updates: HotStateUpdates,

    /// 可选的 StateCheckpoint/BlockEpilogue 负载，表示 block 结束信息。
    pub block_end_info: Option<BlockEndInfo>,
    /// 可选的 EpochState 负载。仅当该 block 是 epoch 最后一个 block 时存在，
    /// 内容来自 state cache 解析出的新 epoch 状态。
    pub next_epoch_state: Option<EpochState>,
    pub subscribable_events: Planned<Vec<ContractEvent>>,
}

impl Inner {
    pub fn check_aborts_discards_retries(
        &self,
        allow_aborts: bool,
        allow_discards: bool,
        allow_retries: bool,
    ) {
        let aborts = self
            .to_commit
            .iter()
            .flat_map(|(txn, output, aux_info)| match output.status().status() {
                Ok(execution_status) => {
                    if execution_status.is_success() {
                        None
                    } else {
                        Some(format!("{txn:?}: {:?} {aux_info:?}", output.status()))
                    }
                },
                Err(_) => None,
            })
            .collect::<Vec<_>>();

        let discards_3 = self
            .to_discard
            .iter()
            .take(3)
            .map(|(txn, output, aux_info)| format!("{txn:?}: {:?} {aux_info:?}", output.status()))
            .collect::<Vec<_>>();
        let retries_3 = self
            .to_retry
            .iter()
            .take(3)
            .map(|(txn, output, aux_info)| format!("{txn:?}: {:?} {aux_info:?}", output.status()))
            .collect::<Vec<_>>();

        if !aborts.is_empty() || !discards_3.is_empty() || !retries_3.is_empty() {
            println!(
                 "Some transactions were not successful: {} aborts, {} discards and {} retries out of {}, examples: aborts: {:?}, discards: {:?}, retries: {:?}",
                 aborts.len(),
                 self.to_discard.len(),
                 self.to_retry.len(),
                 self.statuses_for_input_txns.len(),
                 &aborts[..aborts.len().min(3)],
                 discards_3,
                 retries_3,
             )
        }

        assert!(
            allow_aborts || aborts.is_empty(),
            "No aborts allowed, {}, examples: {:?}",
            aborts.len(),
            &aborts[..(aborts.len().min(3))]
        );
        assert!(
            allow_discards || discards_3.is_empty(),
            "No discards allowed, {}, examples: {:?}",
            self.to_discard.len(),
            discards_3,
        );
        assert!(
            allow_retries || retries_3.is_empty(),
            "No retries allowed, {}, examples: {:?}",
            self.to_retry.len(),
            retries_3,
        );
    }
}
