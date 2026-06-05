// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::{CHUNK_OTHER_TIMERS, VM_EXECUTE_CHUNK},
    workflow::do_get_execution_output::DoGetExecutionOutput,
};
use anyhow::Result;
use aptos_executor_types::execution_output::ExecutionOutput;
use aptos_experimental_runtimes::thread_manager::optimal_min_len;
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::state_store::{
    state::LedgerState, state_view::cached_state_view::CachedStateView,
};
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    transaction::{AuxiliaryInfo, PersistedAuxiliaryInfo, Transaction, TransactionOutput, Version},
};
use aptos_vm::VMBlockExecutor;
use once_cell::sync::Lazy;
use rayon::iter::{IndexedParallelIterator, IntoParallelIterator, ParallelIterator};
use std::sync::Arc;

pub static SIG_VERIFY_POOL: Lazy<Arc<rayon::ThreadPool>> = Lazy::new(|| {
    Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(8) // 经验上超过 8 个线程对这段签名转换/检查帮助不大。
            .thread_name(|index| format!("chunk-sig-check-{}", index))
            .build()
            .unwrap(),
    )
});

/// state sync chunk 的统一输入抽象。
///
/// Chunk executor 可以接收“需要本地 VM 重新执行的交易”，也可以接收“远端已经给出
/// transaction outputs、这里只需应用输出”的 chunk。两种输入都会在同一个父
/// `LedgerState` 和 `CachedStateView` 上产出 `ExecutionOutput`，后续再进入 state
/// checkpoint、ledger update 和 commit 阶段。
pub trait TransactionChunk {
    /// 本 chunk 第一笔交易在全局账本中的版本。
    fn first_version(&self) -> Version;

    /// chunk 内交易数量；提交路径用它校验版本连续性和辅助信息数量。
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn into_output<V: VMBlockExecutor>(
        self,
        parent_state: &LedgerState,
        state_view: CachedStateView,
    ) -> Result<ExecutionOutput>;
}

/// 需要本地 VM 执行的 state sync chunk。
///
/// 交易和 persisted auxiliary info 由 state sync 输入提供，所有权在 `into_output` 中被
/// 消费，避免同一批交易在执行后再次被不同父状态复用。
pub struct ChunkToExecute {
    pub transactions: Vec<Transaction>,
    pub persisted_aux_info: Vec<PersistedAuxiliaryInfo>,
    pub first_version: Version,
}

impl TransactionChunk for ChunkToExecute {
    fn first_version(&self) -> Version {
        self.first_version
    }

    fn len(&self) -> usize {
        self.transactions.len()
    }

    fn into_output<V: VMBlockExecutor>(
        self,
        parent_state: &LedgerState,
        state_view: CachedStateView,
    ) -> Result<ExecutionOutput> {
        let ChunkToExecute {
            transactions,
            persisted_aux_info,
            first_version: _,
        } = self;

        assert_eq!(
            transactions.len(),
            persisted_aux_info.len(),
            "transactions and persisted_aux_info must have the same length"
        );

        // TODO(skedia): 理想情况下 chunk executor 路径不需要重新做签名验证，因为只有已
        // 验签的交易才会被写入 storage；这里仍转换为签名已验证交易，保持与 VM 执行
        // 接口的输入契约一致。
        let sig_verified_txns = {
            let _timer = CHUNK_OTHER_TIMERS.timer_with(&["sig_verify"]);

            let num_txns = transactions.len();
            SIG_VERIFY_POOL.install(|| {
                transactions
                    .into_par_iter()
                    .with_min_len(optimal_min_len(num_txns, 32))
                    .map(|t| t.into())
                    .collect::<Vec<_>>()
            })
        };

        let _timer = VM_EXECUTE_CHUNK.start_timer();
        DoGetExecutionOutput::by_transaction_execution::<V>(
            &V::new(),
            sig_verified_txns.into(),
            persisted_aux_info
                .into_iter()
                .map(|info| AuxiliaryInfo::new(info, None))
                .collect(),
            parent_state,
            state_view,
            BlockExecutorConfigFromOnchain::new_no_block_limit(),
            TransactionSliceMetadata::unknown(),
        )
    }
}

/// 已带 transaction outputs 的 state sync chunk。
///
/// 这条路径不再调用 VM 执行交易，而是把远端输出应用到本地父状态上；随后仍会经过
/// chunk verifier 校验 transaction infos，确保远端输出与本地计算出的 ledger update
/// 和已验证 proof 一致。
pub struct ChunkToApply {
    pub transactions: Vec<Transaction>,
    pub transaction_outputs: Vec<TransactionOutput>,
    pub persisted_aux_info: Vec<PersistedAuxiliaryInfo>,
    pub first_version: Version,
}

impl TransactionChunk for ChunkToApply {
    fn first_version(&self) -> Version {
        self.first_version
    }

    fn len(&self) -> usize {
        self.transactions.len()
    }

    fn into_output<V: VMBlockExecutor>(
        self,
        parent_state: &LedgerState,
        state_view: CachedStateView,
    ) -> Result<ExecutionOutput> {
        let Self {
            transactions,
            transaction_outputs,
            persisted_aux_info,
            first_version: _,
        } = self;

        DoGetExecutionOutput::by_transaction_output(
            transactions,
            transaction_outputs,
            persisted_aux_info
                .into_iter()
                .map(|info| AuxiliaryInfo::new(info, None))
                .collect(),
            parent_state,
            state_view,
        )
    }
}
