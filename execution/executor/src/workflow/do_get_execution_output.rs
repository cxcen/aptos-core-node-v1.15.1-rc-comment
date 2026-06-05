// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics,
    metrics::{EXECUTOR_ERRORS, OTHER_TIMERS},
};
use anyhow::{anyhow, ensure, Result};
use aptos_block_executor::txn_provider::default::DefaultTxnProvider;
#[cfg(feature = "consensus-only-perf-test")]
use aptos_block_executor::txn_provider::TxnProvider;
use aptos_crypto::HashValue;
use aptos_executor_service::{
    local_executor_helper::SHARDED_BLOCK_EXECUTOR,
    remote_executor_client::{get_remote_addresses, REMOTE_SHARDED_BLOCK_EXECUTOR},
};
use aptos_executor_types::{
    execution_output::ExecutionOutput,
    planned::Planned,
    should_forward_to_subscription_service,
    transactions_with_output::{TransactionsToKeep, TransactionsWithOutput},
};
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_logger::prelude::*;
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::state_store::{
    state::LedgerState,
    state_view::cached_state_view::{CachedStateView, PrimingPolicy},
};
#[cfg(feature = "consensus-only-perf-test")]
use aptos_types::transaction::ExecutionStatus;
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain,
        partitioner::{ExecutableTransactions, PartitionedTransactions},
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    contract_event::ContractEvent,
    epoch_state::EpochState,
    on_chain_config::{ConfigurationResource, OnChainConfig, ValidatorSet},
    state_store::{
        state_key::StateKey, state_storage_usage::StateStorageUsage, state_value::StateValue,
        TStateView,
    },
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        AuxiliaryInfoTrait, BlockOutput, PersistedAuxiliaryInfo, Transaction, TransactionOutput,
        TransactionStatus, Version,
    },
    write_set::{HotStateOp, TransactionWrite, WriteSet},
};
use aptos_vm::VMBlockExecutor;
use itertools::Itertools;
use std::sync::Arc;

pub struct DoGetExecutionOutput;

impl DoGetExecutionOutput {
    /// 执行交易并整理成 executor 后续阶段消费的 `ExecutionOutput`。
    ///
    /// 输入交易可能是未分片或已分片形态。未分片路径会直接走 `VMBlockExecutor`，分片路径会把
    /// 状态视图包进 `Arc` 后交给 sharded executor。函数返回前会异步更新指标；指标任务只持有
    /// 输出副本，不参与提交正确性。
    pub fn by_transaction_execution<V: VMBlockExecutor>(
        executor: &V,
        transactions: ExecutableTransactions,
        auxiliary_infos: Vec<AuxiliaryInfo>,
        parent_state: &LedgerState,
        state_view: CachedStateView,
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<ExecutionOutput> {
        let out = match transactions {
            ExecutableTransactions::Unsharded(txns) => {
                Self::by_transaction_execution_unsharded::<V>(
                    executor,
                    txns,
                    auxiliary_infos,
                    parent_state,
                    state_view,
                    onchain_config,
                    transaction_slice_metadata,
                )?
            },
            // TODO：分片执行路径尚未完整支持 auxiliary info；当前只把原始辅助信息继续交给
            // 解析阶段，不能在这里假定每个 shard 都已经生成最终持久化辅助数据。
            ExecutableTransactions::Sharded(txns) => Self::by_transaction_execution_sharded::<V>(
                txns,
                auxiliary_infos,
                parent_state,
                state_view,
                onchain_config,
                transaction_slice_metadata.append_state_checkpoint_to_block(),
            )?,
        };

        let ret = out.clone();
        THREAD_MANAGER.get_background_pool().spawn(move || {
            let _timer = OTHER_TIMERS.timer_with(&["async_update_counters__by_execution"]);
            for x in [&out.to_commit, &out.to_retry, &out.to_discard] {
                metrics::update_counters_for_processed_chunk(
                    &x.transactions,
                    &x.transaction_outputs,
                    "execution",
                )
            }
        });

        Ok(ret)
    }

    fn by_transaction_execution_unsharded<V: VMBlockExecutor>(
        executor: &V,
        transactions: Vec<SignatureVerifiedTransaction>,
        auxiliary_infos: Vec<AuxiliaryInfo>,
        parent_state: &LedgerState,
        state_view: CachedStateView,
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<ExecutionOutput> {
        let txn_provider = DefaultTxnProvider::new(transactions, auxiliary_infos.clone());
        let block_output = Self::execute_block::<V>(
            executor,
            &txn_provider,
            &state_view,
            onchain_config,
            transaction_slice_metadata,
        )?;
        let (mut transaction_outputs, block_epilogue_txn) = block_output.into_inner();
        let (transactions, mut auxiliary_infos) = txn_provider.into_inner();
        let mut transactions = transactions
            .into_iter()
            .map(|t| t.into_inner())
            .collect_vec();
        if let Some(block_epilogue_txn) = block_epilogue_txn {
            transactions.push(block_epilogue_txn.into_inner());

            // 如果输入交易的辅助信息全部是 `None`，说明上游仍处在旧版本编码模式；block
            // epilogue 也必须保持 `None`，否则同一个 block 内会混用两种持久化格式。
            let all_auxiliary_infos_are_none = auxiliary_infos
                .iter()
                .all(|info| matches!(info.persisted_info(), PersistedAuxiliaryInfo::None));

            let block_epilogue_aux_info = if all_auxiliary_infos_are_none {
                // version 0 行为：所有辅助信息都为空，block epilogue 也不额外分配索引。
                AuxiliaryInfo::new(PersistedAuxiliaryInfo::None, None)
            } else {
                // version 1 行为：按交易在最终提交列表中的位置生成标准辅助信息。
                AuxiliaryInfo::auxiliary_info_at_txn_index(transactions.len() as u32 - 1)
            };

            auxiliary_infos.push(block_epilogue_aux_info);
        }

        // 根据保存下来的 block end info 手动为 block epilogue 交易补齐 hotness 写集。
        //
        // 普通 block 的输入最后一笔应当是 epilogue；state sync 重新执行 chunk 时，chunk 可能
        // 切在任意位置，因此可能包含零个或多个历史 block epilogue。重新执行不会重新计算
        // block end info，必须复用上一次执行留下的数据，否则 hot state 更新会和原始提交不一致。
        //
        // TODO(HotState)：长期看这段逻辑更适合放到
        // `AptosVM::execute_single_transaction`，但需要先明确如何从 block end info 构造完整
        // `VMOutput`，避免 executor 层和 VM 层对同一字段各自补丁。
        for (transaction, output) in transactions.iter().zip_eq(transaction_outputs.iter_mut()) {
            if let Transaction::BlockEpilogue(payload) = transaction {
                assert!(output.status().is_kept(), "Block epilogue must be kept");
                output.add_hotness(
                    payload
                        .try_get_keys_to_make_hot()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|key| (key, HotStateOp::make_hot()))
                        .collect(),
                );
            }
        }

        Parser::parse(
            state_view.next_version(),
            transactions,
            transaction_outputs,
            auxiliary_infos,
            parent_state,
            state_view,
            false, // prime_state_cache
            transaction_slice_metadata
                .append_state_checkpoint_to_block()
                .is_some(),
        )
    }

    pub fn by_transaction_execution_sharded<V: VMBlockExecutor>(
        transactions: PartitionedTransactions,
        auxiliary_infos: Vec<AuxiliaryInfo>,
        parent_state: &LedgerState,
        state_view: CachedStateView,
        onchain_config: BlockExecutorConfigFromOnchain,
        append_state_checkpoint_to_block: Option<HashValue>,
    ) -> Result<ExecutionOutput> {
        let state_view_arc = Arc::new(state_view);
        let transaction_outputs = Self::execute_block_sharded::<V>(
            transactions.clone(),
            state_view_arc.clone(),
            onchain_config,
        )?;

        // TODO：分片执行路径尚未在这里直接处理 state checkpoint；当前由后续解析/状态阶段
        // 按 append 标记继续补齐。

        // TODO：后续应按 shard 维度上报指标；当前全局计数只能反映整块执行开销。

        // 这里可以取回 `CachedStateView` 的所有权，因为分片执行已经同步结束，所有持有
        // `Arc` 克隆的执行任务都已退出。若未来执行改为后台异步返回，必须重新审视这个
        // `try_unwrap` 的生命周期前提。
        let state_view = Arc::try_unwrap(state_view_arc).unwrap();
        Parser::parse(
            state_view.next_version(),
            PartitionedTransactions::flatten(transactions)
                .into_iter()
                .map(|t| t.into_txn().into_inner())
                .collect(),
            transaction_outputs,
            auxiliary_infos,
            parent_state,
            state_view,
            false, // prime_state_cache
            append_state_checkpoint_to_block.is_some(),
        )
    }

    pub fn by_transaction_output(
        transactions: Vec<Transaction>,
        transaction_outputs: Vec<TransactionOutput>,
        auxiliary_infos: Vec<AuxiliaryInfo>,
        parent_state: &LedgerState,
        state_view: CachedStateView,
    ) -> Result<ExecutionOutput> {
        let out = Parser::parse(
            state_view.next_version(),
            transactions,
            transaction_outputs,
            auxiliary_infos,
            parent_state,
            state_view,
            true,  // prime state cache
            false, // is_block
        )?;

        let ret = out.clone();
        THREAD_MANAGER.get_background_pool().spawn(move || {
            let _timer = OTHER_TIMERS.timer_with(&["async_update_counters__by_output"]);
            metrics::update_counters_for_processed_chunk(
                &out.to_commit.transactions,
                &out.to_commit.transaction_outputs,
                "output",
            )
        });

        Ok(ret)
    }

    fn execute_block_sharded<V: VMBlockExecutor>(
        partitioned_txns: PartitionedTransactions,
        state_view: Arc<CachedStateView>,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> Result<Vec<TransactionOutput>> {
        if !get_remote_addresses().is_empty() {
            Ok(V::execute_block_sharded(
                &REMOTE_SHARDED_BLOCK_EXECUTOR.lock(),
                partitioned_txns,
                state_view,
                onchain_config,
            )?)
        } else {
            Ok(V::execute_block_sharded(
                &SHARDED_BLOCK_EXECUTOR.lock(),
                partitioned_txns,
                state_view,
                onchain_config,
            )?)
        }
    }

    /// 使用 `VMBlockExecutor` 执行 block，并返回每笔交易的 `TransactionOutput`。
    ///
    /// 该函数只是 executor workflow 到 VM 的同步边界：它不解析 keep/retry/discard，也不写入
    /// 存储。VM 执行失败会以错误返回给上层，由上层决定是否 fallback 或中止流水线。
    #[cfg(not(feature = "consensus-only-perf-test"))]
    fn execute_block<V: VMBlockExecutor>(
        executor: &V,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        state_view: &CachedStateView,
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<BlockOutput<SignatureVerifiedTransaction, TransactionOutput>> {
        let _timer = OTHER_TIMERS.timer_with(&["vm_execute_block"]);
        Ok(executor.execute_block(
            txn_provider,
            state_view,
            onchain_config,
            transaction_slice_metadata,
        )?)
    }

    /// `consensus-only-perf-test` 模式下的执行替身。
    ///
    /// 除 genesis block 外，该路径不会运行真实 VM，而是为每笔交易构造空 `WriteSet`、固定 gas
    /// 和 `ExecutionStatus::Success`。它只用于共识性能测试，不能作为状态正确性或 VM 语义的
    /// 依据。
    #[cfg(feature = "consensus-only-perf-test")]
    fn execute_block<V: VMBlockExecutor>(
        executor: &V,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction>,
        state_view: &CachedStateView,
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<BlockOutput<TransactionOutput>> {
        use aptos_types::{
            state_store::{StateViewId, TStateView},
            transaction::TransactionAuxiliaryData,
            write_set::WriteSet,
        };

        let transaction_outputs = match state_view.id() {
            // 非测试环境中该 `StateViewId` 表示 genesis，需要走真实 VM 初始化链上状态。
            StateViewId::Miscellaneous => executor.execute_block(
                txn_provider,
                state_view,
                onchain_config,
                transaction_slice_metadata,
            )?,
            _ => BlockOutput::new(
                (0..txn_provider.num_txns())
                    .map(|_| {
                        TransactionOutput::new(
                            WriteSet::default(),
                            Vec::new(),
                            0, // Keep gas zero to match with StateCheckpoint txn output
                            TransactionStatus::Keep(ExecutionStatus::Success),
                            TransactionAuxiliaryData::None,
                        )
                    })
                    .collect::<Vec<_>>(),
                None,
            ),
        };
        Ok(transaction_outputs)
    }
}

struct Parser;

impl Parser {
    fn parse(
        first_version: Version,
        mut transactions: Vec<Transaction>,
        mut transaction_outputs: Vec<TransactionOutput>,
        auxiliary_infos: Vec<AuxiliaryInfo>,
        parent_state: &LedgerState,
        base_state_view: CachedStateView,
        prime_state_cache: bool,
        is_block: bool,
    ) -> Result<ExecutionOutput> {
        let _timer = OTHER_TIMERS.timer_with(&["parse_raw_output"]);

        // 先保留输入交易对应的原始状态序列；后续会把 retry/discard 从提交集合中剥离，但共识
        // 仍需要知道输入 payload 中每笔交易的执行结果。
        let mut statuses_for_input_txns = {
            let _timer = OTHER_TIMERS.timer_with(&["parse_raw_output__all_statuses"]);
            transaction_outputs
                .iter()
                .map(|t| t.status())
                .cloned()
                .collect_vec()
        };

        let mut persisted_auxiliary_infos = auxiliary_infos
            .into_iter()
            .map(|info| info.into_persisted_info())
            .collect();

        // 把 `Retry` 和 `Discard` 从可提交交易中隔离出来。该操作会压缩原始向量，只保留
        // `Keep` 交易供状态和 ledger 阶段继续处理。
        let (to_retry, to_discard) = Self::extract_retries_and_discards(
            &mut transactions,
            &mut transaction_outputs,
            &mut persisted_auxiliary_infos,
        );

        let mut block_end_info = None;
        if is_block {
            if let Some(Transaction::BlockEpilogue(payload)) = transactions.last() {
                block_end_info = payload.try_as_block_end_info().cloned();
                ensure!(statuses_for_input_txns.pop().is_some());
            }
        }

        // 剩余交易进入提交集合。`TransactionsToKeep::index` 会附加必要的 block epilogue 语义，
        // 并在检测到 reconfiguration 时为后续 epoch 切换解析 `EpochState`。
        let to_commit = {
            let _timer = OTHER_TIMERS.timer_with(&["parse_raw_output__to_commit"]);
            let to_commit = TransactionsWithOutput::new(
                transactions,
                transaction_outputs,
                persisted_auxiliary_infos,
            );
            TransactionsToKeep::index(first_version, to_commit, is_block)
        };
        let next_epoch_state = {
            let _timer = OTHER_TIMERS.timer_with(&["parse_raw_output__next_epoch_state"]);
            to_commit
                .is_reconfig()
                .then(|| Self::ensure_next_epoch_state(&to_commit))
                .transpose()?
        };

        base_state_view.prime_cache(
            to_commit.state_update_refs(),
            if prime_state_cache {
                PrimingPolicy::All
            } else {
                // 大多数交易读已经被 `CachedStateView` 记住，但模块读取可能来自全局 module
                // cache，而没有出现在当前 state view 的缓存里。准备提升为 hot state 的 key
                // 只有写集中的 key，没有 value，因此即使不做全量 priming，也必须把这些 key
                // 对应的值补进缓存，保证后续 `update_with_memorized_reads` 能构造完整状态。
                PrimingPolicy::MakeHotOnly
            },
        )?;

        let (result_state, hot_state_updates) = parent_state.update_with_memorized_reads(
            base_state_view.persisted_hot_state(),
            base_state_view.persisted_state(),
            to_commit.state_update_refs(),
            base_state_view.memorized_reads(),
        )?;
        let state_reads = base_state_view.into_memorized_reads();

        let out = ExecutionOutput::new(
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
            Planned::place_holder(),
        );
        let ret = out.clone();
        ret.subscribable_events
            .plan(THREAD_MANAGER.get_non_exe_cpu_pool(), move || {
                Self::get_subscribable_events(&out)
            });
        Ok(ret)
    }

    fn get_subscribable_events(out: &ExecutionOutput) -> Vec<ContractEvent> {
        out.to_commit
            .transaction_outputs
            .iter()
            .flat_map(TransactionOutput::events)
            .filter(|e| should_forward_to_subscription_service(e))
            .cloned()
            .collect_vec()
    }

    fn extract_retries_and_discards(
        transactions: &mut Vec<Transaction>,
        transaction_outputs: &mut Vec<TransactionOutput>,
        persisted_auxiliary_infos: &mut Vec<PersistedAuxiliaryInfo>,
    ) -> (TransactionsWithOutput, TransactionsWithOutput) {
        let _timer = OTHER_TIMERS.timer_with(&["parse_raw_output__retries_and_discards"]);

        let mut to_discard = TransactionsWithOutput::new_empty();
        let mut to_retry = TransactionsWithOutput::new_empty();

        let mut num_keep_txns = 0;

        for idx in 0..transactions.len() {
            match transaction_outputs[idx].status() {
                TransactionStatus::Keep(_) => {
                    if num_keep_txns != idx {
                        transactions[num_keep_txns] = transactions[idx].clone();
                        transaction_outputs[num_keep_txns] = transaction_outputs[idx].clone();
                        persisted_auxiliary_infos[num_keep_txns] = persisted_auxiliary_infos[idx];
                    }
                    num_keep_txns += 1;
                },
                TransactionStatus::Retry => to_retry.push(
                    transactions[idx].clone(),
                    transaction_outputs[idx].clone(),
                    persisted_auxiliary_infos[idx],
                ),
                TransactionStatus::Discard(_) => to_discard.push(
                    transactions[idx].clone(),
                    transaction_outputs[idx].clone(),
                    persisted_auxiliary_infos[idx],
                ),
            }
        }

        transactions.truncate(num_keep_txns);
        transaction_outputs.truncate(num_keep_txns);
        persisted_auxiliary_infos.truncate(num_keep_txns);

        // 对 `Discard` 交易做一致性检查：这些交易不会进入提交集合，但如果 VM 返回了异常形态，
        // 这里需要记录错误以便暴露执行器或状态机 bug。
        to_discard.iter().for_each(|(t, o, _)| {
            // 如果未来新增了 `Retry`、`Keep`、`Discard` 之外的状态，当前解析逻辑会先按
            // discard 处理并打日志，避免静默写入未知语义的输出。
            if !matches!(o.status(), TransactionStatus::Discard(_)) {
                error!("Status other than Retry, Keep or Discard; Transaction discarded.");
            }
            // `Discard` 交易不应携带写集或事件；若 VM 返回了这些数据，说明执行层违反了
            // “丢弃交易不改变链上状态”的边界。
            if !o.write_set().is_empty() || !o.events().is_empty() {
                error!(
                    "Discarded transaction has non-empty write set or events. \
                        Transaction: {:?}. Status: {:?}.",
                    t,
                    o.status(),
                );
                EXECUTOR_ERRORS.inc();
            }
        });

        (to_retry, to_discard)
    }

    fn ensure_next_epoch_state(to_commit: &TransactionsWithOutput) -> Result<EpochState> {
        let last_write_set = to_commit
            .transaction_outputs
            .last()
            .ok_or_else(|| anyhow!("to_commit is empty."))?
            .write_set();

        let write_set_view = WriteSetStateView {
            write_set: last_write_set,
        };

        let validator_set = ValidatorSet::fetch_config(&write_set_view)
            .ok_or_else(|| anyhow!("ValidatorSet not touched on epoch change"))?;
        let configuration = ConfigurationResource::fetch_config(&write_set_view)
            .ok_or_else(|| anyhow!("Configuration resource not touched on epoch change"))?;

        Ok(EpochState::new(
            configuration.epoch(),
            (&validator_set).into(),
        ))
    }
}

struct WriteSetStateView<'a> {
    write_set: &'a WriteSet,
}

impl TStateView for WriteSetStateView<'_> {
    type Key = StateKey;

    fn get_state_value(
        &self,
        state_key: &Self::Key,
    ) -> aptos_types::state_store::StateViewResult<Option<StateValue>> {
        Ok(self
            .write_set
            .get_write_op(state_key)
            .and_then(|write_op| write_op.as_state_value()))
    }

    fn get_usage(&self) -> aptos_types::state_store::StateViewResult<StateStorageUsage> {
        unreachable!("Not supposed to be called on WriteSetStateView.")
    }
}

#[cfg(test)]
mod tests {
    use super::Parser;
    use aptos_config::config::HotStateConfig;
    use aptos_storage_interface::state_store::{
        state::LedgerState, state_view::cached_state_view::CachedStateView,
    };
    use aptos_types::{
        contract_event::ContractEvent,
        transaction::{
            AuxiliaryInfo, ExecutionStatus, PersistedAuxiliaryInfo, Transaction,
            TransactionAuxiliaryData, TransactionOutput, TransactionStatus,
        },
        vm_status::StatusCode,
        write_set::WriteSet,
    };

    #[test]
    fn should_filter_subscribable_events() {
        let event_0 =
            ContractEvent::new_v2_with_type_tag_str("0x1::dkg::DKGStartEvent", b"dkg_1".to_vec());
        let event_1 = ContractEvent::new_v2_with_type_tag_str(
            "0x2345::random_module::RandomEvent",
            b"random_x".to_vec(),
        );
        let event_2 =
            ContractEvent::new_v2_with_type_tag_str("0x1::dkg::DKGStartEvent", b"dkg_2".to_vec());

        let txns = vec![Transaction::dummy(), Transaction::dummy()];
        let txn_outs = vec![
            TransactionOutput::new(
                WriteSet::default(),
                vec![event_0.clone()],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![event_1.clone(), event_2.clone()],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::default(),
            ),
        ];
        let auxiliary_infos = vec![
            AuxiliaryInfo::new(
                PersistedAuxiliaryInfo::V1 {
                    transaction_index: 0,
                },
                None,
            ),
            AuxiliaryInfo::new(
                PersistedAuxiliaryInfo::V1 {
                    transaction_index: 1,
                },
                None,
            ),
        ];
        let state = LedgerState::new_empty(HotStateConfig::default());
        let execution_output = Parser::parse(
            0,
            txns,
            txn_outs,
            auxiliary_infos,
            &state,
            CachedStateView::new_dummy(&state),
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            vec![event_0, event_2],
            *execution_output.subscribable_events
        );
    }

    #[test]
    fn test_extract_retry_and_discard_no_reconfig() {
        let mut txns = vec![
            Transaction::dummy(),
            Transaction::dummy(),
            Transaction::dummy(),
            Transaction::dummy(),
        ];
        let mut txn_outs = vec![
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Discard(StatusCode::SEQUENCE_NUMBER_TOO_OLD),
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Retry,
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::default(),
            ),
        ];
        let mut auxiliary_infos = vec![
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 0,
            },
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 1,
            },
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 2,
            },
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 3,
            },
        ];
        let (to_retry, to_discard) =
            Parser::extract_retries_and_discards(&mut txns, &mut txn_outs, &mut auxiliary_infos);
        assert_eq!(to_retry.len(), 1);
        assert_eq!(to_discard.len(), 1);
        assert_eq!(txns.len(), 2);
        assert_eq!(txn_outs.len(), 2);
        assert_eq!(auxiliary_infos.len(), 2);
        assert_eq!(
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 0
            },
            auxiliary_infos[0]
        );
        assert_eq!(
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 3
            },
            auxiliary_infos[1]
        );
    }

    #[test]
    fn test_extract_retry_and_discard_reconfig() {
        let mut txns = vec![
            Transaction::dummy(),
            Transaction::dummy(),
            Transaction::dummy(),
        ];
        let mut txn_outs = vec![
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Retry,
                TransactionAuxiliaryData::default(),
            ),
            TransactionOutput::new(
                WriteSet::default(),
                vec![],
                0,
                TransactionStatus::Retry,
                TransactionAuxiliaryData::default(),
            ),
        ];
        let mut auxiliary_infos = vec![
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 0,
            },
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 1,
            },
            PersistedAuxiliaryInfo::V1 {
                transaction_index: 2,
            },
        ];
        let (to_retry, to_discard) =
            Parser::extract_retries_and_discards(&mut txns, &mut txn_outs, &mut auxiliary_infos);
        assert_eq!(to_retry.len(), 2);
        assert_eq!(to_discard.len(), 0);
        assert_eq!(txns.len(), 1);
        assert_eq!(txn_outs.len(), 1);
        assert_eq!(auxiliary_infos.len(), 1);
    }
}
