// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 共识 block 执行器。
//!
//! 本模块维护一棵以内存 block tree 表示的推测执行状态。共识 pipeline 先调用
//! `execute_and_update_state()` 扩展某个父 block 的状态，再调用 `ledger_update()` 计算 ledger
//! 输出，最终通过 `pre_commit_block()` 和 `commit_ledger()` 把已确认分支推进到底层存储。
//!
//! 安全不变量：
//! - `execution_lock` 保证同一时刻只有一个 block 更新 executor tree，避免父子状态交错写入。
//! - `inner` 可被 `finish()` 置空；所有公开入口必须先初始化或显式返回未 reset 错误。
//! - block tree 中的未提交分支只代表推测状态，只有带签名的 ledger info 才能让数据库
//!   committed 版本前进。

use crate::{
    logging::{LogEntry, LogSchema},
    metrics::{
        BLOCK_EXECUTION_WORKFLOW_WHOLE, COMMIT_BLOCKS, CONCURRENCY_GAUGE,
        GET_BLOCK_EXECUTION_OUTPUT_BY_EXECUTING, OTHER_TIMERS, SAVE_TRANSACTIONS,
        TRANSACTIONS_SAVED, UPDATE_LEDGER,
    },
    types::partial_state_compute_result::PartialStateComputeResult,
    workflow::{
        do_get_execution_output::DoGetExecutionOutput, do_ledger_update::DoLedgerUpdate,
        do_state_checkpoint::DoStateCheckpoint,
    },
};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_executor_types::{
    state_compute_result::StateComputeResult, BlockExecutorTrait, ExecutorError, ExecutorResult,
};
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_infallible::{Mutex, RwLock};
use aptos_logger::prelude::*;
use aptos_metrics_core::{IntGaugeVecHelper, TimerHelper};
use aptos_storage_interface::{
    state_store::{
        state_summary::ProvableStateSummary, state_view::cached_state_view::CachedStateView,
    },
    DbReaderWriter,
};
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain, partitioner::ExecutableBlock,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    ledger_info::LedgerInfoWithSignatures,
    state_store::StateViewId,
};
use aptos_vm::VMBlockExecutor;
use block_tree::BlockTree;
use fail::fail_point;
use std::sync::Arc;

pub mod block_tree;

pub struct BlockExecutor<V> {
    /// 读写数据库的共享句柄；执行阶段只读状态，预提交/提交阶段才调用 writer。
    pub db: DbReaderWriter,
    /// 惰性初始化的内部执行器。`finish()` 会把它置为 `None` 以释放缓存。
    inner: RwLock<Option<BlockExecutorInner<V>>>,
    /// 串行化 block tree 更新的互斥锁。
    ///
    /// VM 可以在块内并行执行交易，但外层 executor tree 必须按 block 维度原子扩展，否则
    /// 两个 sibling/descendant 同时写入会破坏父状态和缓存视图的一致性。
    execution_lock: Mutex<()>,
}

impl<V> BlockExecutor<V>
where
    V: VMBlockExecutor,
{
    pub fn new(db: DbReaderWriter) -> Self {
        Self {
            db,
            inner: RwLock::new(None),
            execution_lock: Mutex::new(()),
        }
    }

    fn maybe_initialize(&self) -> Result<()> {
        if self.inner.read().is_none() {
            self.reset()?;
        }
        Ok(())
    }
}

impl<V> BlockExecutorTrait for BlockExecutor<V>
where
    V: VMBlockExecutor,
{
    fn committed_block_id(&self) -> HashValue {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "committed_block_id"]);

        self.maybe_initialize().expect("Failed to initialize.");
        self.inner
            .read()
            .as_ref()
            .expect("BlockExecutor is not reset")
            .committed_block_id()
    }

    fn reset(&self) -> Result<()> {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "reset"]);

        *self.inner.write() = Some(BlockExecutorInner::new(self.db.clone())?);
        Ok(())
    }

    fn execute_and_update_state(
        &self,
        block: ExecutableBlock,
        parent_block_id: HashValue,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> ExecutorResult<()> {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "execute_and_state_checkpoint"]);

        self.maybe_initialize()?;
        // 只允许一个 block 进入执行树更新区间。这个锁不限制 VM 内部 Block-STM 并行度，只保护
        // executor 的 block tree、缓存状态和 reconfiguration suffix 处理顺序。
        let _guard = self.execution_lock.lock();
        self.inner
            .read()
            .as_ref()
            .ok_or_else(|| ExecutorError::InternalError {
                error: "BlockExecutor is not reset".into(),
            })?
            .execute_and_update_state(block, parent_block_id, onchain_config)
    }

    fn ledger_update(
        &self,
        block_id: HashValue,
        parent_block_id: HashValue,
    ) -> ExecutorResult<StateComputeResult> {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "ledger_update"]);

        self.inner
            .read()
            .as_ref()
            .ok_or_else(|| ExecutorError::InternalError {
                error: "BlockExecutor is not reset".into(),
            })?
            .ledger_update(block_id, parent_block_id)
    }

    fn pre_commit_block(&self, block_id: HashValue) -> ExecutorResult<()> {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "pre_commit_block"]);

        self.inner
            .read()
            .as_ref()
            .ok_or_else(|| ExecutorError::InternalError {
                error: "BlockExecutor is not reset".into(),
            })?
            .pre_commit_block(block_id)
    }

    fn commit_ledger(&self, ledger_info_with_sigs: LedgerInfoWithSignatures) -> ExecutorResult<()> {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "commit_ledger"]);

        self.inner
            .read()
            .as_ref()
            .ok_or_else(|| ExecutorError::InternalError {
                error: "BlockExecutor is not reset".into(),
            })?
            .commit_ledger(ledger_info_with_sigs)
    }

    fn finish(&self) {
        let _guard = CONCURRENCY_GAUGE.concurrency_with(&["block", "finish"]);

        *self.inner.write() = None;
    }

    fn state_view(&self, block_id: HashValue) -> ExecutorResult<CachedStateView> {
        self.maybe_initialize()?;
        self.inner.read().as_ref().unwrap().state_view(block_id)
    }
}

struct BlockExecutorInner<V> {
    /// 底层存储句柄。读取用于构造 `CachedStateView`，写入只发生在 pre-commit/commit。
    db: DbReaderWriter,
    /// 保存从 committed root 到各推测分支的执行输出。
    block_tree: BlockTree,
    /// VM block executor 实例；块内并发和交易语义由它及其下层 Block-STM 管理。
    block_executor: V,
}

impl<V> BlockExecutorInner<V>
where
    V: VMBlockExecutor,
{
    pub fn new(db: DbReaderWriter) -> Result<Self> {
        let block_tree = BlockTree::new(&db.reader)?;
        Ok(Self {
            db,
            block_tree,
            block_executor: V::new(),
        })
    }
}

impl<V> BlockExecutorInner<V>
where
    V: VMBlockExecutor,
{
    fn committed_block_id(&self) -> HashValue {
        self.block_tree.root_block().id
    }

    fn execute_and_update_state(
        &self,
        block: ExecutableBlock,
        parent_block_id: HashValue,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> ExecutorResult<()> {
        let _timer = BLOCK_EXECUTION_WORKFLOW_WHOLE.start_timer();
        let ExecutableBlock {
            block_id,
            transactions,
            auxiliary_info,
        } = block;
        let mut block_vec = self
            .block_tree
            .get_blocks_opt(&[block_id, parent_block_id])?;
        let parent_block = block_vec
            .pop()
            .expect("Must exist.")
            .ok_or(ExecutorError::BlockNotFound(parent_block_id))?;
        let parent_output = &parent_block.output;
        info!(
            block_id = block_id,
            first_version = parent_output.execution_output.next_version(),
            "execute_block"
        );
        let committed_block_id = self.committed_block_id();

        // 为启用 tracing 的交易记录 `ExecutionStart`。`block_txns` 在提案处理阶段
        // `round_manager::process_proposal` 填充，这里只补执行阶段的时间点，不参与共识逻辑。
        {
            let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
            if store.is_enabled() {
                store.record_block_stage(
                    &block_id,
                    aptos_transaction_tracing::types::TransactionStage::ExecutionStart,
                );
            }
        }

        let execution_output =
            if parent_block_id != committed_block_id && parent_output.has_reconfiguration() {
                // 父 block 已经触发 reconfiguration，后代 block 即使携带交易也必须被折叠成
                // reconfiguration suffix。这样可以保证 epoch 结束后不会继续执行旧 epoch 的用户
                // 交易，同时让共识树上后续节点拥有可比较的占位输出。
                info!(
                    LogSchema::new(LogEntry::BlockExecutor).block_id(block_id),
                    "reconfig_descendant_block_received"
                );
                parent_output.execution_output.reconfig_suffix()
            } else {
                let state_view = {
                    let _timer = OTHER_TIMERS.timer_with(&["get_state_view"]);
                    CachedStateView::new(
                        StateViewId::BlockExecution { block_id },
                        Arc::clone(&self.db.reader),
                        parent_output.result_state().latest().clone(),
                    )?
                };

                let _timer = GET_BLOCK_EXECUTION_OUTPUT_BY_EXECUTING.start_timer();
                fail_point!("executor::block_executor_execute_block", |_| {
                    Err(ExecutorError::from(anyhow::anyhow!(
                        "Injected error in block_executor_execute_block"
                    )))
                });

                DoGetExecutionOutput::by_transaction_execution(
                    &self.block_executor,
                    transactions,
                    auxiliary_info,
                    parent_output.result_state(),
                    state_view,
                    onchain_config.clone(),
                    TransactionSliceMetadata::block(parent_block_id, block_id),
                )?
            };

        // 为 tracing 记录本 block 中交易的最终执行分类。这里只把 retry/discard hash 发给
        // trace store，不改变 executor 输出或共识投票内容。
        {
            let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
            if store.is_enabled() {
                let retry_hashes: Vec<HashValue> = execution_output
                    .to_retry
                    .transactions
                    .iter()
                    .map(|t| t.committed_hash())
                    .collect();
                let discard_hashes: Vec<HashValue> = execution_output
                    .to_discard
                    .transactions
                    .iter()
                    .map(|t| t.committed_hash())
                    .collect();
                store.record_execution_result(&block_id, &retry_hashes, &discard_hashes);
            }
        }

        let output = PartialStateComputeResult::new(execution_output);
        let _ = self
            .block_tree
            .add_block(parent_block_id, block_id, output)?;
        Ok(())
    }

    fn ledger_update(
        &self,
        block_id: HashValue,
        parent_block_id: HashValue,
    ) -> ExecutorResult<StateComputeResult> {
        let _timer = UPDATE_LEDGER.start_timer();
        info!(
            LogSchema::new(LogEntry::BlockExecutor).block_id(block_id),
            "ledger_update"
        );
        let committed_block_id = self.committed_block_id();
        let mut block_vec = self
            .block_tree
            .get_blocks_opt(&[block_id, parent_block_id])?;
        let parent_block = block_vec
            .pop()
            .expect("Must exist.")
            .ok_or(ExecutorError::BlockNotFound(parent_block_id))?;
        // 走到这里时必须满足两个条件：
        // 1. block tree 中存在当前 block，哪怕它尚未附带 ledger update 输出。
        // 2. 父 block 已经具备 ledger update 输出，当前 block 才能在父 accumulator 上继续 append。
        //
        // 如果当前 block 位于已经分叉淘汰的分支，上述条件可能不成立，必须返回
        // `BlockNotFound` 或父子关系错误，而不是重新计算一条孤立分支。
        let block = block_vec
            .pop()
            .expect("Must exist")
            .ok_or(ExecutorError::BlockNotFound(parent_block_id))?;
        parent_block.ensure_has_child(block_id)?;
        let output = &block.output;
        let parent_out = &parent_block.output;

        // TODO：如果上层确认不再重复调用该阶段，可以移除这个缓存返回分支。当前保留它是为了
        // 让重入调用直接复用已经完整计算出的结果，而不重新写同一份中间输出。
        if let Some(complete_result) = block.output.get_complete_result() {
            info!(block_id = block_id, "ledger_update already done.");
            return Ok(complete_result);
        }

        if parent_block_id != committed_block_id && parent_out.has_reconfiguration() {
            info!(block_id = block_id, "ledger_update for reconfig suffix.");

            // 父 block 在调用本方法前必须已经完成 state checkpoint 和 ledger update。后代处于
            // reconfiguration suffix 时只继承父输出的 suffix，不重新执行旧 epoch 交易。
            output.set_state_checkpoint_output(
                parent_out
                    .ensure_state_checkpoint_output()?
                    .reconfig_suffix(),
            );
            output.set_ledger_update_output(
                parent_out.ensure_ledger_update_output()?.reconfig_suffix(),
            );
        } else {
            THREAD_MANAGER.get_non_exe_cpu_pool().install(|| {
                // TODO：这里的 failpoint 模拟状态 checkpoint 阶段失败。生产路径目前没有安全的
                // 局部恢复策略，因为 ledger update 依赖确定的 checkpoint root。
                fail_point!("executor::block_state_checkpoint", |_| {
                    Err(anyhow::anyhow!("Injected error in block state checkpoint."))
                });
                output.set_state_checkpoint_output(DoStateCheckpoint::run(
                    &output.execution_output,
                    parent_block.output.ensure_result_state_summary()?,
                    &ProvableStateSummary::new_persisted(self.db.reader.as_ref())?,
                    None,
                )?);
                output.set_ledger_update_output(DoLedgerUpdate::run(
                    &output.execution_output,
                    output.ensure_state_checkpoint_output()?,
                    parent_out
                        .ensure_ledger_update_output()?
                        .transaction_accumulator
                        .clone(),
                )?);
                Result::<_>::Ok(())
            })?;
        }

        Ok(block.output.expect_complete_result())
    }

    fn pre_commit_block(&self, block_id: HashValue) -> ExecutorResult<()> {
        let _timer = COMMIT_BLOCKS.start_timer();
        info!(
            LogSchema::new(LogEntry::BlockExecutor).block_id(block_id),
            "pre_commit_block",
        );

        let block = self.block_tree.get_block(block_id)?;

        fail_point!("executor::pre_commit_block", |_| {
            Err(anyhow::anyhow!("Injected error in pre_commit_block.").into())
        });

        let output = block.output.expect_complete_result();
        let num_txns = output.num_transactions_to_commit();
        if num_txns != 0 {
            let _timer = SAVE_TRANSACTIONS.start_timer();
            self.db
                .writer
                .pre_commit_ledger(output.as_chunk_to_commit(), false)?;
            TRANSACTIONS_SAVED.observe(num_txns as f64);
        }

        Ok(())
    }

    fn commit_ledger(&self, ledger_info_with_sigs: LedgerInfoWithSignatures) -> ExecutorResult<()> {
        let _timer = OTHER_TIMERS.timer_with(&["commit_ledger"]);

        let block_id = ledger_info_with_sigs.ledger_info().consensus_block_id();
        info!(
            LogSchema::new(LogEntry::BlockExecutor).block_id(block_id),
            "commit_ledger"
        );

        // 检查目标版本是否已经被持久化。这个分支主要覆盖潜在重试路径；若存储中根节点的
        // persisted 交易数已经到达 ledger info 版本，重复提交应直接返回。
        // TODO：确认当前共识路径是否仍会触发这种 retry。
        let committed_block = self.block_tree.root_block();
        if committed_block.num_persisted_transactions()?
            == ledger_info_with_sigs.ledger_info().version() + 1
        {
            return Ok(());
        }

        // 先确认待提交 block 仍在当前执行树中。若它已被 reset/prune 淘汰，不能仅凭 ledger
        // info 推进数据库，否则 executor 内存状态和存储提交边界会脱节。
        self.block_tree.get_block(block_id)?;

        fail_point!("executor::commit_blocks", |_| {
            Err(anyhow::anyhow!("Injected error in commit_blocks.").into())
        });

        let target_version = ledger_info_with_sigs.ledger_info().version();
        self.db
            .writer
            .commit_ledger(target_version, Some(&ledger_info_with_sigs), None)?;

        self.block_tree.prune(ledger_info_with_sigs.ledger_info())?;

        Ok(())
    }

    fn state_view(&self, block_id: HashValue) -> ExecutorResult<CachedStateView> {
        let mut block_vec = self.block_tree.get_blocks_opt(&[block_id])?;
        let block = block_vec
            .pop()
            .expect("Must exist.")
            .ok_or(ExecutorError::BlockNotFound(block_id))?;
        Ok(CachedStateView::new(
            StateViewId::BlockExecution { block_id },
            Arc::clone(&self.db.reader),
            block.output.result_state().latest().clone(),
        )?)
    }
}
