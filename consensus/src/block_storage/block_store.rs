// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_storage::{
        block_tree::BlockTree,
        pending_blocks::PendingBlocks,
        tracing::{observe_block, BlockStage},
        BlockReader,
    },
    counters,
    payload_manager::TPayloadManager,
    persistent_liveness_storage::{
        PersistentLivenessStorage, RecoveryData, RootInfo, RootMetadata,
    },
    pipeline::{
        execution_client::TExecutionClient,
        pipeline_builder::{PipelineBuilder, PreCommitStatus},
    },
    util::time_service::TimeService,
};
use anyhow::{bail, ensure, format_err, Context};
use aptos_bitvec::BitVec;
use aptos_config::config::BlockTransactionFilterConfig;
use aptos_consensus_types::{
    block::Block,
    common::Round,
    pipelined_block::{ExecutionSummary, OrderedBlockWindow, PipelinedBlock},
    quorum_cert::QuorumCert,
    sync_info::SyncInfo,
    timeout_2chain::TwoChainTimeoutCertificate,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use aptos_crypto::{hash::ACCUMULATOR_PLACEHOLDER_HASH, HashValue};
use aptos_executor_types::state_compute_result::StateComputeResult;
use aptos_infallible::{Mutex, RwLock};
use aptos_logger::prelude::*;
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures, proof::accumulator::InMemoryTransactionAccumulator,
};
use futures::executor::block_on;
#[cfg(any(test, feature = "fuzzing"))]
use std::collections::VecDeque;
#[cfg(any(test, feature = "fuzzing"))]
use std::sync::atomic::AtomicBool;
#[cfg(any(test, feature = "fuzzing"))]
use std::sync::atomic::Ordering;
use std::{sync::Arc, time::Duration};

#[cfg(test)]
#[path = "block_store_test.rs"]
mod block_store_test;

#[path = "sync_manager.rs"]
pub mod sync_manager;

fn update_counters_for_ordered_blocks(ordered_blocks: &[Arc<PipelinedBlock>]) {
    for block in ordered_blocks {
        observe_block(block.block().timestamp_usecs(), BlockStage::ORDERED);
        if block.block().is_opt_block() {
            observe_block(
                block.block().timestamp_usecs(),
                BlockStage::ORDERED_OPT_BLOCK,
            );
        }
    }
}

/// 维护共识已知 block 及其依赖关系的线程安全入口。
///
/// BlockStore 包装内存 `BlockTree`、持久化 liveness storage、payload manager 和执行客户端。
/// 外部组件只能通过它插入 block/QC、推进 ordered/commit root 或触发恢复；这样可以保证
/// “先落盘、后更新内存树”的顺序，以及 pipeline callback 与 prune 的所有权边界。
///
/// 基于 parent link 的树结构示例：
///                         ╭--> A3
/// Genesis--> B0--> B1--> B2--> B3
///             ╰--> C1--> C2
///                         ╰--> D3
///
/// 对应的 QC link 结构示例；QC 必须满足共识安全约束：
///                         ╭--> A3
/// Genesis--> B0--> B1--> B2--> B3
///             ├--> C1
///             ├--------> C2
///             ╰--------------> D3
pub struct BlockStore {
    inner: Arc<RwLock<BlockTree>>,
    execution_client: Arc<dyn TExecutionClient>,
    /// 内存树背后的持久化存储；新增 block/QC 必须先写这里，再更新 `inner`。
    storage: Arc<dyn PersistentLivenessStorage>,
    /// 用于保证写入的 block 时间戳不超过本地时间。
    time_service: Arc<dyn TimeService>,
    // 使用 Round 类型表达投票背压阈值，避免和 block 高度/版本混淆。
    vote_back_pressure_limit: Round,
    max_commit_gap: u64,
    skip_sync_small_gap_rounds: Option<u64>,
    payload_manager: Arc<dyn TPayloadManager>,
    #[cfg(any(test, feature = "fuzzing"))]
    back_pressure_for_test: AtomicBool,
    order_vote_enabled: bool,
    /// Execution Pool 需要保留的有序窗口大小；None 表示关闭 execution pool。
    window_size: Option<u64>,
    pending_blocks: Arc<Mutex<PendingBlocks>>,
    pipeline_builder: Option<PipelineBuilder>,
    pre_commit_status: Option<Arc<Mutex<PreCommitStatus>>>,
}

impl BlockStore {
    pub fn new(
        storage: Arc<dyn PersistentLivenessStorage>,
        initial_data: RecoveryData,
        execution_client: Arc<dyn TExecutionClient>,
        max_pruned_blocks_in_mem: usize,
        time_service: Arc<dyn TimeService>,
        vote_back_pressure_limit: Round,
        max_commit_gap: u64,
        payload_manager: Arc<dyn TPayloadManager>,
        order_vote_enabled: bool,
        window_size: Option<u64>,
        pending_blocks: Arc<Mutex<PendingBlocks>>,
        pipeline_builder: Option<PipelineBuilder>,
        skip_sync_small_gap_rounds: Option<u64>,
    ) -> Self {
        let highest_2chain_tc = initial_data.highest_2chain_timeout_certificate();
        let (root, root_metadata, blocks, quorum_certs) = initial_data.take();
        let block_store = block_on(Self::build(
            root,
            root_metadata,
            blocks,
            quorum_certs,
            highest_2chain_tc,
            execution_client,
            storage,
            max_pruned_blocks_in_mem,
            time_service,
            vote_back_pressure_limit,
            max_commit_gap,
            payload_manager,
            order_vote_enabled,
            window_size,
            pending_blocks,
            pipeline_builder,
            None,
            skip_sync_small_gap_rounds,
        ));
        block_on(block_store.try_send_for_execution());
        block_store
    }

    async fn try_send_for_execution(&self) {
        // 恢复时按 commit_info round 排序，重放与崩溃前一致的提交批次。
        let mut certs = self.inner.read().get_all_quorum_certs_with_commit_info();
        certs.sort_unstable_by_key(|qc| qc.commit_info().round());
        for qc in certs {
            if qc.commit_info().round() > self.commit_root().round() {
                info!(
                    "trying to commit to round {} with ledger info {}",
                    qc.commit_info().round(),
                    qc.ledger_info()
                );

                if let Err(e) = self.send_for_execution(qc.into_wrapped_ledger_info()).await {
                    error!("Error in try-committing blocks. {}", e.to_string());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn build(
        root: RootInfo,
        root_metadata: RootMetadata,
        blocks: Vec<Block>,
        quorum_certs: Vec<QuorumCert>,
        highest_2chain_timeout_cert: Option<TwoChainTimeoutCertificate>,
        execution_client: Arc<dyn TExecutionClient>,
        storage: Arc<dyn PersistentLivenessStorage>,
        max_pruned_blocks_in_mem: usize,
        time_service: Arc<dyn TimeService>,
        vote_back_pressure_limit: Round,
        max_commit_gap: u64,
        payload_manager: Arc<dyn TPayloadManager>,
        order_vote_enabled: bool,
        window_size: Option<u64>,
        pending_blocks: Arc<Mutex<PendingBlocks>>,
        pipeline_builder: Option<PipelineBuilder>,
        tree_to_replace: Option<Arc<RwLock<BlockTree>>>,
        skip_sync_small_gap_rounds: Option<u64>,
    ) -> Self {
        let (commit_root_block, window_root_block, root_qc, root_ordered_cert, root_commit_cert) = (
            root.commit_root_block,
            root.window_root_block,
            root.quorum_cert,
            root.ordered_cert,
            root.commit_cert,
        );
        let root_block_id = commit_root_block.id();
        let root_block_round = commit_root_block.round();

        // 校验恢复出的 root 正确。
        assert!(
            // decoupled execution 允许 dummy version。
            root_qc.certified_block().version() == 0
                || root_qc.certified_block().version() == root_metadata.version(),
            "root qc version {} doesn't match committed trees {}",
            root_qc.certified_block().version(),
            root_metadata.version(),
        );
        assert!(
            // decoupled execution 允许 dummy executed_state_id。
            root_qc.certified_block().executed_state_id() == *ACCUMULATOR_PLACEHOLDER_HASH
                || root_qc.certified_block().executed_state_id() == root_metadata.accu_hash,
            "root qc state id {} doesn't match committed trees {}",
            root_qc.certified_block().executed_state_id(),
            root_metadata.accu_hash,
        );

        let result = StateComputeResult::new_dummy_with_accumulator(Arc::new(
            InMemoryTransactionAccumulator::new(
                root_metadata.frozen_root_hashes,
                root_metadata.num_leaves,
            )
            .expect("Failed to recover accumulator."),
        ));
        assert_eq!(result.root_hash(), root_metadata.accu_hash);

        let window_root = match window_root_block {
            None => {
                PipelinedBlock::new(
                    *commit_root_block,
                    vec![],
                    // 创建只填充必要字段的 dummy state_compute_result。
                    result.clone(),
                )
            },
            Some(window_block) => {
                PipelinedBlock::new(
                    *window_block,
                    vec![],
                    // 创建只填充必要字段的 dummy state_compute_result。
                    result.clone(),
                )
            },
        };

        let pre_commit_status = if let Some(pipeline_builder) = &pipeline_builder {
            let pipeline_fut =
                pipeline_builder.build_root(result, root_commit_cert.ledger_info().clone());
            window_root.set_pipeline_futs(pipeline_fut);

            let status = pipeline_builder.pre_commit_status();
            status.lock().update_round(root_block_round);
            Some(status)
        } else {
            None
        };

        let tree = BlockTree::new(
            root_block_id,
            window_root,
            root_qc,
            root_ordered_cert,
            root_commit_cert,
            max_pruned_blocks_in_mem,
            highest_2chain_timeout_cert.map(Arc::new),
        );
        let inner = if let Some(tree_to_replace) = tree_to_replace {
            *tree_to_replace.write() = tree;
            tree_to_replace
        } else {
            Arc::new(RwLock::new(tree))
        };

        let block_store = Self {
            inner,
            execution_client,
            storage,
            time_service,
            vote_back_pressure_limit,
            max_commit_gap,
            payload_manager,
            #[cfg(any(test, feature = "fuzzing"))]
            back_pressure_for_test: AtomicBool::new(false),
            order_vote_enabled,
            pending_blocks,
            pipeline_builder,
            window_size,
            pre_commit_status,
            skip_sync_small_gap_rounds,
        };

        for block in blocks {
            if block.round() <= root_block_round {
                block_store
                    .insert_committed_block(block)
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "[BlockStore] failed to insert committed block during build {:?}",
                            e
                        )
                    });
            } else {
                block_store.insert_block(block).await.unwrap_or_else(|e| {
                    panic!("[BlockStore] failed to insert block during build {:?}", e)
                });
            }
        }
        for qc in quorum_certs {
            block_store
                .insert_single_quorum_cert(qc)
                .unwrap_or_else(|e| {
                    panic!("[BlockStore] failed to insert quorum during build{:?}", e)
                });
        }

        counters::LAST_COMMITTED_ROUND.set(block_store.ordered_root().round() as i64);
        block_store
    }

    /// 将带最终性证明的 ordered block 发送给执行层。
    ///
    /// 成功后 ordered root 会推进到待提交块；真正 commit root 的推进由
    /// execution/pipeline 回调驱动。
    pub async fn send_for_execution(
        &self,
        finality_proof: WrappedLedgerInfo,
    ) -> anyhow::Result<()> {
        let block_id_to_commit = finality_proof.commit_info().id();
        let block_to_commit = self
            .get_block(block_id_to_commit)
            .ok_or_else(|| format_err!("Committed block id not found"))?;

        // 先确认该提交证明推进了 ordered root，避免重复发送旧提交。
        ensure!(
            block_to_commit.round() > self.ordered_root().round(),
            "Committed block round lower than root"
        );

        let blocks_to_commit = self
            .path_from_ordered_root(block_id_to_commit)
            .unwrap_or_default();

        assert!(!blocks_to_commit.is_empty());

        let finality_proof_clone = finality_proof.clone();
        self.pending_blocks
            .lock()
            .gc(finality_proof.commit_info().round());

        self.inner.write().update_ordered_root(block_to_commit.id());
        self.inner
            .write()
            .insert_ordered_cert(finality_proof_clone.clone());
        update_counters_for_ordered_blocks(&blocks_to_commit);

        self.execution_client
            .finalize_order(blocks_to_commit, finality_proof.clone())
            .await
            .expect("Failed to persist commit");

        Ok(())
    }

    pub async fn rebuild(
        &self,
        root: RootInfo,
        root_metadata: RootMetadata,
        blocks: Vec<Block>,
        quorum_certs: Vec<QuorumCert>,
    ) {
        info!(
            "Rebuilding block tree. root {:?}, blocks {:?}, qcs {:?}",
            root,
            blocks.iter().map(|b| b.id()).collect::<Vec<_>>(),
            quorum_certs
                .iter()
                .map(|qc| qc.certified_block().id())
                .collect::<Vec<_>>()
        );
        let max_pruned_blocks_in_mem = self.inner.read().max_pruned_blocks_in_mem();

        // 新树继承旧树中的最高 TC，避免 rebuild/reset 丢失 liveness 进展。
        let prev_2chain_htc = self
            .highest_2chain_timeout_cert()
            .map(|tc| tc.as_ref().clone());
        let _ = Self::build(
            root,
            root_metadata,
            blocks,
            quorum_certs,
            prev_2chain_htc,
            self.execution_client.clone(),
            Arc::clone(&self.storage),
            max_pruned_blocks_in_mem,
            Arc::clone(&self.time_service),
            self.vote_back_pressure_limit,
            self.max_commit_gap,
            self.payload_manager.clone(),
            self.order_vote_enabled,
            self.window_size,
            self.pending_blocks.clone(),
            self.pipeline_builder.clone(),
            Some(self.inner.clone()),
            self.skip_sync_small_gap_rounds,
        )
        .await;

        self.try_send_for_execution().await;
    }

    pub async fn insert_committed_block(
        &self,
        block: Block,
    ) -> anyhow::Result<Arc<PipelinedBlock>> {
        ensure!(
            self.get_block(block.id()).is_none(),
            "Recovered block already exists"
        );

        // 恢复 committed block 时不保证窗口内祖先仍在内存中，因此使用空窗口。
        let pipelined_block = PipelinedBlock::new_ordered(block, OrderedBlockWindow::empty());
        self.insert_block_inner(pipelined_block).await
    }

    pub async fn insert_block(&self, block: Block) -> anyhow::Result<Arc<PipelinedBlock>> {
        if let Some(existing_block) = self.get_block(block.id()) {
            return Ok(existing_block);
        }
        ensure!(
            self.inner.read().ordered_root().round() < block.round(),
            "Block with old round"
        );

        let block_window = self
            .inner
            .read()
            .get_ordered_block_window(&block, self.window_size)?;
        let blocks = block_window.blocks();
        for block in blocks {
            if let Some(payload) = block.payload() {
                self.payload_manager.prefetch_payload_data(
                    payload,
                    block.author().expect("Payload block must have author"),
                    block.timestamp_usecs(),
                );
            }
        }

        let pipelined_block = PipelinedBlock::new_ordered(block, block_window);
        self.insert_block_inner(pipelined_block).await
    }

    /// 在通过校验后插入 block，并返回 BlockStore 内保存的共享实例。
    ///
    /// 调用方必须先保证祖先块已存在；缺失时返回 MissingParent 类错误。
    ///
    /// 重复插入返回已存在的 block。这不是错误，例如节点可能在本地插入同一 block
    /// 的过程中又收到了该 block 的证书。
    pub async fn insert_block_inner(
        &self,
        pipelined_block: PipelinedBlock,
    ) -> anyhow::Result<Arc<PipelinedBlock>> {
        if let Some(payload) = pipelined_block.payload() {
            self.payload_manager.prefetch_payload_data(
                payload,
                pipelined_block
                    .block()
                    .author()
                    .expect("Payload block must have author"),
                pipelined_block.timestamp_usecs(),
            );
        }

        // 为新 block 构建 decoupled execution pipeline。
        if let Some(pipeline_builder) = &self.pipeline_builder {
            let parent_block = self
                .get_block(pipelined_block.parent_id())
                .ok_or_else(|| anyhow::anyhow!("Parent block not found"))?;

            // callback 需要回写 block tree；这里用 weak pointer 打断
            // block tree -> pipeline block -> callback -> block tree 的引用环。
            let block_tree = Arc::downgrade(&self.inner);
            let storage = self.storage.clone();
            let id = pipelined_block.id();
            let round = pipelined_block.round();
            let window_size = self.window_size;
            let callback = Box::new(
                move |finality_proof: WrappedLedgerInfo,
                      commit_decision: LedgerInfoWithSignatures| {
                    if let Some(tree) = block_tree.upgrade() {
                        tree.write().commit_callback(
                            storage,
                            id,
                            round,
                            finality_proof,
                            commit_decision,
                            window_size,
                        );
                    }
                },
            );
            pipeline_builder.build_for_consensus(
                &pipelined_block,
                parent_block.pipeline_futs().ok_or_else(|| {
                    anyhow::anyhow!("Parent future doesn't exist, potentially epoch ended")
                })?,
                callback,
            );
        }

        // 等到本地时钟越过 block 时间戳后再落盘，避免接受来自未来的 block。
        let block_time = Duration::from_micros(pipelined_block.timestamp_usecs());
        let current_timestamp = self.time_service.get_current_timestamp();
        if let Some(t) = block_time.checked_sub(current_timestamp) {
            if t > Duration::from_secs(1) {
                warn!(
                    "Long wait time {}ms for block {}",
                    t.as_millis(),
                    pipelined_block
                );
            }
            self.time_service.wait_until(block_time).await;
        }
        self.storage
            .save_tree(vec![pipelined_block.block().clone()], vec![])
            .context("Insert block failed when saving block")?;
        self.inner.write().insert_block(pipelined_block)
    }

    /// 校验并插入单个 QC；调用方需先保证被认证的 block 已在 BlockStore 中。
    pub fn insert_single_quorum_cert(&self, qc: QuorumCert) -> anyhow::Result<()> {
        // 非 root block 的本地 ordered 状态必须与 QC 认证的状态一致。否则如果只持久化
        // QC，下一次重启重新执行会接受 QC 状态，而当前内存中的 pipeline 状态可能不同。
        // decoupled execution 下允许 dummy block info，只比较 ordering 相关字段。
        match self.get_block(qc.certified_block().id()) {
            Some(pipelined_block) => {
                ensure!(
                    // decoupled execution 允许 dummy block info。
                    pipelined_block
                        .block_info()
                        .match_ordered_only(qc.certified_block()),
                    "QC for block {} has different {:?} than local {:?}",
                    qc.certified_block().id(),
                    qc.certified_block(),
                    pipelined_block.block_info()
                );
                observe_block(
                    pipelined_block.block().timestamp_usecs(),
                    BlockStage::QC_ADDED,
                );
                if pipelined_block.block().is_opt_block() {
                    observe_block(
                        pipelined_block.block().timestamp_usecs(),
                        BlockStage::QC_ADDED_OPT_BLOCK,
                    );
                }
                pipelined_block.set_qc(Arc::new(qc.clone()));
            },
            None => bail!("Insert {} without having the block in store first", qc),
        };

        self.storage
            .save_tree(vec![], vec![qc.clone()])
            .context("Insert block failed when saving quorum")?;
        self.inner.write().insert_quorum_cert(qc)
    }

    /// 当输入 TC 的 round 更高时替换本地最高 2-chain TC，并先持久化再更新内存。
    pub fn insert_2chain_timeout_certificate(
        &self,
        tc: Arc<TwoChainTimeoutCertificate>,
    ) -> anyhow::Result<()> {
        let cur_tc_round = self
            .highest_2chain_timeout_cert()
            .map_or(0, |tc| tc.round());
        if tc.round() <= cur_tc_round {
            return Ok(());
        }
        self.storage
            .save_highest_2chain_timeout_cert(tc.as_ref())
            .context("Timeout certificate insert failed when persisting to DB")?;
        self.inner.write().replace_2chain_timeout_cert(tc);
        Ok(())
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn set_back_pressure_for_test(&self, back_pressure: bool) {
        use std::sync::atomic::Ordering;

        self.back_pressure_for_test
            .store(back_pressure, Ordering::Relaxed)
    }

    pub fn pending_blocks(&self) -> Arc<Mutex<PendingBlocks>> {
        self.pending_blocks.clone()
    }

    pub async fn wait_for_payload(&self, block: &Block, deadline: Duration) -> anyhow::Result<()> {
        let duration = deadline.saturating_sub(self.time_service.get_current_timestamp());
        tokio::time::timeout(duration, self.payload_manager.get_transactions(block, None))
            .await??;
        Ok(())
    }

    pub fn check_denied_inline_transactions(
        &self,
        block: &Block,
        block_txn_filter_config: &BlockTransactionFilterConfig,
    ) -> anyhow::Result<()> {
        self.payload_manager
            .check_denied_inline_transactions(block, block_txn_filter_config)
    }

    pub fn check_payload(&self, proposal: &Block) -> Result<(), BitVec> {
        self.payload_manager.check_payload_availability(proposal)
    }

    pub fn get_block_for_round(&self, round: Round) -> Option<Arc<PipelinedBlock>> {
        self.inner.read().get_block_for_round(round)
    }

    pub fn pre_commit_status(&self) -> Option<Arc<Mutex<PreCommitStatus>>> {
        self.pre_commit_status.clone()
    }

    pub async fn abort_pipeline_for_state_sync(&self) {
        let blocks = self.inner.read().get_all_blocks();
        // 这里读出的块没有按 round 排序；先全部发出 abort，再逐个等待任务退出。
        let futs: Vec<_> = blocks
            .into_iter()
            .filter_map(|b| b.abort_pipeline())
            .collect();
        for f in futs {
            f.wait_until_finishes().await;
        }
    }
}

impl BlockReader for BlockStore {
    fn block_exists(&self, block_id: HashValue) -> bool {
        self.inner.read().block_exists(&block_id)
    }

    fn get_block(&self, block_id: HashValue) -> Option<Arc<PipelinedBlock>> {
        self.inner.read().get_block(&block_id)
    }

    fn ordered_root(&self) -> Arc<PipelinedBlock> {
        self.inner.read().ordered_root()
    }

    fn commit_root(&self) -> Arc<PipelinedBlock> {
        self.inner.read().commit_root()
    }

    fn get_quorum_cert_for_block(&self, block_id: HashValue) -> Option<Arc<QuorumCert>> {
        self.inner.read().get_quorum_cert_for_block(&block_id)
    }

    fn path_from_ordered_root(&self, block_id: HashValue) -> Option<Vec<Arc<PipelinedBlock>>> {
        self.inner.read().path_from_ordered_root(block_id)
    }

    fn path_from_commit_root(&self, block_id: HashValue) -> Option<Vec<Arc<PipelinedBlock>>> {
        self.inner.read().path_from_commit_root(block_id)
    }

    #[cfg(test)]
    fn highest_certified_block(&self) -> Arc<PipelinedBlock> {
        self.inner.read().highest_certified_block()
    }

    fn highest_quorum_cert(&self) -> Arc<QuorumCert> {
        self.inner.read().highest_quorum_cert()
    }

    fn highest_ordered_cert(&self) -> Arc<WrappedLedgerInfo> {
        self.inner.read().highest_ordered_cert()
    }

    fn highest_commit_cert(&self) -> Arc<WrappedLedgerInfo> {
        self.inner.read().highest_commit_cert()
    }

    fn highest_2chain_timeout_cert(&self) -> Option<Arc<TwoChainTimeoutCertificate>> {
        self.inner.read().highest_2chain_timeout_cert()
    }

    fn sync_info(&self) -> SyncInfo {
        SyncInfo::new_decoupled(
            self.highest_quorum_cert().as_ref().clone(),
            self.highest_ordered_cert().as_ref().clone(),
            self.highest_commit_cert().as_ref().clone(),
            self.highest_2chain_timeout_cert()
                .map(|tc| tc.as_ref().clone()),
        )
    }

    /// 返回共识是否因 ordered 与 committed 间隔过大而需要投票背压。
    fn vote_back_pressure(&self) -> bool {
        #[cfg(any(test, feature = "fuzzing"))]
        {
            if self.back_pressure_for_test.load(Ordering::Relaxed) {
                return true;
            }
        }
        let commit_round = self.commit_root().round();
        let ordered_round = self.ordered_root().round();
        counters::OP_COUNTERS
            .gauge("back_pressure")
            .set((ordered_round - commit_round) as i64);
        ordered_round > self.vote_back_pressure_limit + commit_round
    }

    fn pipeline_pending_latency(&self, proposal_timestamp: Duration) -> Duration {
        let ordered_root = self.ordered_root();
        let commit_root = self.commit_root();
        let pending_path = self
            .path_from_commit_root(self.ordered_root().id())
            .unwrap_or_default();
        let pending_rounds = pending_path.len();
        let oldest_not_committed = pending_path.into_iter().min_by_key(|b| b.round());

        let oldest_not_committed_spent_in_pipeline = oldest_not_committed
            .as_ref()
            .and_then(|b| b.elapsed_in_pipeline())
            .unwrap_or(Duration::ZERO);

        let ordered_round = ordered_root.round();
        let oldest_not_committed_round = oldest_not_committed.as_ref().map_or(0, |b| b.round());
        let commit_round = commit_root.round();
        let ordered_timestamp = Duration::from_micros(ordered_root.timestamp_usecs());
        let oldest_not_committed_timestamp = oldest_not_committed
            .as_ref()
            .map(|b| Duration::from_micros(b.timestamp_usecs()))
            .unwrap_or(Duration::ZERO);
        let committed_timestamp = Duration::from_micros(commit_root.timestamp_usecs());
        let commit_cert_timestamp =
            Duration::from_micros(self.highest_commit_cert().commit_info().timestamp_usecs());

        fn latency_from_proposal(proposal_timestamp: Duration, timestamp: Duration) -> Duration {
            if timestamp.is_zero() {
                // 没有非 genesis block 时无法估算 pipeline 延迟。
                Duration::ZERO
            } else {
                proposal_timestamp.saturating_sub(timestamp)
            }
        }

        let latency_to_committed = latency_from_proposal(proposal_timestamp, committed_timestamp);
        let latency_to_oldest_not_committed =
            latency_from_proposal(proposal_timestamp, oldest_not_committed_timestamp);
        let latency_to_ordered = latency_from_proposal(proposal_timestamp, ordered_timestamp);

        info!(
            pending_rounds = pending_rounds,
            ordered_round = ordered_round,
            oldest_not_committed_round = oldest_not_committed_round,
            commit_round = commit_round,
            oldest_not_committed_spent_in_pipeline =
                oldest_not_committed_spent_in_pipeline.as_millis() as u64,
            latency_to_ordered_ms = latency_to_ordered.as_millis() as u64,
            latency_to_oldest_not_committed = latency_to_oldest_not_committed.as_millis() as u64,
            latency_to_committed_ms = latency_to_committed.as_millis() as u64,
            latency_to_commit_cert_ms =
                latency_from_proposal(proposal_timestamp, commit_cert_timestamp).as_millis() as u64,
            "Pipeline pending latency on proposal creation",
        );

        counters::CONSENSUS_PROPOSAL_PENDING_ROUNDS.observe(pending_rounds as f64);
        counters::CONSENSUS_PROPOSAL_PENDING_DURATION
            .observe_duration(oldest_not_committed_spent_in_pipeline);

        if pending_rounds > 1 {
            // TODO: 清理旧逻辑。之前使用 committed 与 ordered 的时间差；
            // 新逻辑稳定前保留这段说明，便于回滚对比。
            oldest_not_committed_spent_in_pipeline
        } else {
            Duration::ZERO
        }
    }

    fn get_recent_block_execution_times(&self, num_blocks: usize) -> Vec<ExecutionSummary> {
        let mut res = vec![];
        let mut cur_block = Some(self.ordered_root());
        loop {
            match cur_block {
                Some(block) => {
                    if let Some(execution_time_and_size) = block.get_execution_summary() {
                        debug!(
                            "Found execution time for {}, {:?}",
                            block.id(),
                            execution_time_and_size
                        );
                        res.push(execution_time_and_size);
                        if res.len() >= num_blocks {
                            return res;
                        }
                    } else {
                        debug!("Couldn't find execution time for {}", block.id());
                    }
                    cur_block = self.get_block(block.parent_id());
                },
                None => return res,
            }
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl BlockStore {
    /// 返回树中的 block 数量。
    pub(crate) fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// 返回树中的 child link 数量。
    pub(crate) fn child_links(&self) -> usize {
        self.inner.read().child_links()
    }

    /// 返回仍留在内存中的已剪枝 block 数量。
    pub(super) fn pruned_blocks_in_mem(&self) -> usize {
        self.inner.read().pruned_blocks_in_mem()
    }

    /// 测试辅助：同时插入 block 自带的 QC 和 block。
    pub async fn insert_block_with_qc(&self, block: Block) -> anyhow::Result<Arc<PipelinedBlock>> {
        self.insert_single_quorum_cert(block.quorum_cert().clone())?;
        if self.ordered_root().round() < block.quorum_cert().commit_info().round() {
            self.send_for_execution(block.quorum_cert().into_wrapped_ledger_info())
                .await?;
        }
        self.insert_block(block).await
    }

    /// 测试辅助：将树剪枝到 `next_root_id`，保留该块自身。
    ///
    /// 不属于新 root 子树的分支也会被移除。
    ///
    /// 例如，root 为 B0：
    /// B0--> B1--> B2
    ///        ╰--> B3--> B4
    ///
    /// `prune_tree(B3)` 后应保留：
    /// B3--> B4（root 为 B3）
    ///
    /// 返回被移除的 block id 列表。
    pub(crate) fn prune_tree(&self, next_root_id: HashValue) -> VecDeque<HashValue> {
        let id_to_remove = self.inner.read().find_blocks_to_prune(next_root_id);
        if let Err(e) = self
            .storage
            .prune_tree(id_to_remove.clone().into_iter().collect())
        {
            // 持久化删除失败不阻塞提交；重启恢复会清理悬挂块。
            // 内存树仍需推进 root，保持与 executor 一致。
            warn!(error = ?e, "fail to delete block");
        }

        // 测试路径同步推进 ordered/commit/window 三个 root。
        let mut wlock = self.inner.write();
        wlock.update_ordered_root(next_root_id);
        wlock.update_commit_root(next_root_id);
        wlock.update_window_root(next_root_id);
        wlock.process_pruned_blocks(id_to_remove.clone());
        id_to_remove
    }

    /// 测试辅助：读取 `window_root`。
    /// 调用方可传入 `window_size` 覆盖 `BlockStore::window_size`。
    pub(crate) fn window_root(&self) -> Arc<PipelinedBlock> {
        self.inner.read().window_root()
    }

    /// 测试辅助：调用 `find_window_root`。
    /// 调用方可传入 `window_size` 覆盖 `BlockStore::window_size`。
    pub(crate) fn find_window_root(&self, block_id: HashValue, window_size: Option<u64>) {
        self.inner
            .read()
            .find_window_root(block_id, window_size.or(self.window_size));
    }

    /// 测试辅助：调用 `get_ordered_block_window`。
    /// 调用方可传入 `window_size` 覆盖 `BlockStore::window_size`。
    pub(crate) fn get_ordered_block_window(
        &self,
        block: &Block,
        window_size: Option<u64>,
    ) -> anyhow::Result<OrderedBlockWindow> {
        self.inner
            .read()
            .get_ordered_block_window(block, window_size.or(self.window_size))
    }

    /// 测试辅助：读取 `commit_root` 与 `window_root` 状态。
    /// 调用方可传入 `window_size` 覆盖 `BlockStore::window_size`。
    pub(crate) fn get_roots(
        &self,
        block: &Block,
        window_size: Option<u64>,
    ) -> (Arc<PipelinedBlock>, Option<HashValue>) {
        let block_store_inner_guard = self.inner.read();
        let commit_root = block_store_inner_guard.commit_root();
        let window_root =
            block_store_inner_guard.find_window_root(block.id(), window_size.or(self.window_size));

        (commit_root, Some(window_root))
    }

    /// 测试 `commit_callback` 的辅助函数。
    /// 调用方可传入 `window_size` 覆盖 `BlockStore::window_size`。
    pub(crate) fn commit_callback(
        &self,
        block_id: HashValue,
        block_round: Round,
        commit_proof: WrappedLedgerInfo,
        window_size: Option<u64>,
    ) {
        self.inner.write().commit_callback(
            self.storage.clone(),
            block_id,
            block_round,
            commit_proof.clone(),
            commit_proof.ledger_info().clone(),
            window_size.or(self.window_size),
        )
    }
}
