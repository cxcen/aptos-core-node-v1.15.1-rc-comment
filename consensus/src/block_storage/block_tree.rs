// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters,
    logging::{LogEvent, LogSchema},
    persistent_liveness_storage::PersistentLivenessStorage,
    util::calculate_window_start_round,
};
use anyhow::{bail, ensure};
use aptos_consensus_types::{
    block::Block,
    pipelined_block::{OrderedBlockWindow, PipelinedBlock},
    quorum_cert::QuorumCert,
    timeout_2chain::TwoChainTimeoutCertificate,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use aptos_crypto::HashValue;
use aptos_logger::prelude::*;
use aptos_types::{
    block_info::{BlockInfo, Round},
    ledger_info::LedgerInfoWithSignatures,
};
use mirai_annotations::precondition;
use std::{
    collections::{vec_deque::VecDeque, BTreeMap, HashMap, HashSet},
    sync::Arc,
};

/// `PipelinedBlock` 的树节点包装层，用额外的 `children` 维护父子关系。
struct LinkableBlock {
    /// 原始 block 数据和执行流水线状态的共享所有权。
    executed_block: Arc<PipelinedBlock>,
    /// 子节点集合，用于级联剪枝；同一个父块在 fork 下可以有多个子块。
    children: HashSet<HashValue>,
}

impl LinkableBlock {
    pub fn new(block: PipelinedBlock) -> Self {
        Self {
            executed_block: Arc::new(block),
            children: HashSet::new(),
        }
    }

    pub fn executed_block(&self) -> &Arc<PipelinedBlock> {
        &self.executed_block
    }

    pub fn children(&self) -> &HashSet<HashValue> {
        &self.children
    }

    pub fn add_child(&mut self, child_id: HashValue) {
        assert!(
            self.children.insert(child_id),
            "Block {:x} already existed.",
            child_id,
        );
    }
}

impl LinkableBlock {
    pub fn id(&self) -> HashValue {
        self.executed_block().id()
    }
}

/// 维护 parent link 与 child link 一致的内存 block tree。
///
/// `PipelinedBlock` 自身只携带不可变 parent link；这里补充反向 child link，
/// 让提交后可以从 window root 级联剪枝。该结构只在 `BlockStore` 内部使用，
/// 持久化写入、恢复和 executor 任务取消由外层 `BlockStore` 统一编排。
pub struct BlockTree {
    /// 当前副本仍持有的所有块，包含 active tree 和短暂保留的 pruned blocks。
    id_to_block: HashMap<HashValue, LinkableBlock>,
    /// 排序阶段 root，order vote/ordered cert 不能越过它引用不存在的祖先。
    ordered_root_id: HashValue,
    /// 提交阶段 root，代表 executor/storage 已经确认提交的边界。
    commit_root_id: HashValue,
    /// execution pool 窗口 root，是 `OrderedBlockWindow` 中第一项的父边界。
    window_root_id: HashValue,
    /// 目前 round 最高的 certified block id。
    highest_certified_block_id: HashValue,

    /// `highest_certified_block_id` 对应的 QC。
    highest_quorum_cert: Arc<QuorumCert>,
    /// 当前已知 round 最高的 2-chain TC。
    highest_2chain_timeout_cert: Option<Arc<TwoChainTimeoutCertificate>>,
    /// commit info round 最高的 ordered cert。
    highest_ordered_cert: Arc<WrappedLedgerInfo>,
    /// commit decision round 最高的 ledger info。
    highest_commit_cert: Arc<WrappedLedgerInfo>,
    /// block id 到已完成 QC 的索引；每个 QC 代表 2f + 1 票。
    id_to_quorum_cert: HashMap<HashValue, Arc<QuorumCert>>,
    /// 已从 active tree 剪下但仍保留在内存中的 block id，供落后 peer 短时间拉取。
    pruned_block_ids: VecDeque<HashValue>,
    /// 内存中最多保留的已剪枝 block 数量。
    max_pruned_blocks_in_mem: usize,
    /// round 到 block id 的索引；正常情况下 unequivocal proposer election 保证每轮只有一个块。
    round_to_ids: BTreeMap<Round, HashValue>,
}

impl BlockTree {
    pub(super) fn new(
        commit_root_id: HashValue,
        window_root: PipelinedBlock,
        root_quorum_cert: QuorumCert,
        root_ordered_cert: WrappedLedgerInfo,
        root_commit_cert: WrappedLedgerInfo,
        max_pruned_blocks_in_mem: usize,
        highest_2chain_timeout_cert: Option<Arc<TwoChainTimeoutCertificate>>,
    ) -> Self {
        assert_eq!(window_root.epoch(), root_ordered_cert.commit_info().epoch());
        assert!(window_root.round() <= root_ordered_cert.commit_info().round());
        let window_root_id = window_root.id();

        // 从 window root 初始化树；它的 round 不大于 commit root 的 round。
        let mut id_to_block = HashMap::new();
        let mut round_to_ids = BTreeMap::new();
        round_to_ids.insert(window_root.round(), window_root_id);
        id_to_block.insert(window_root_id, LinkableBlock::new(window_root));
        counters::NUM_BLOCKS_IN_TREE.set(1);

        let root_quorum_cert = Arc::new(root_quorum_cert);
        let mut id_to_quorum_cert = HashMap::new();
        id_to_quorum_cert.insert(
            root_quorum_cert.certified_block().id(),
            Arc::clone(&root_quorum_cert),
        );

        let pruned_block_ids = VecDeque::with_capacity(max_pruned_blocks_in_mem);

        BlockTree {
            id_to_block,
            ordered_root_id: commit_root_id,
            commit_root_id, // 初始化时提交 root 就是恢复出的 root。
            window_root_id,
            highest_certified_block_id: commit_root_id,
            highest_quorum_cert: Arc::clone(&root_quorum_cert),
            highest_ordered_cert: Arc::new(root_ordered_cert),
            highest_commit_cert: Arc::new(root_commit_cert),
            id_to_quorum_cert,
            pruned_block_ids,
            max_pruned_blocks_in_mem,
            highest_2chain_timeout_cert,
            round_to_ids,
        }
    }

    // 只在本模块内部读取包装节点，避免外部绕过 BlockStore 的锁和持久化边界。
    fn get_linkable_block(&self, block_id: &HashValue) -> Option<&LinkableBlock> {
        self.id_to_block.get(block_id)
    }

    // 只在本模块内部修改包装节点，主要用于新增 child link。
    fn get_linkable_block_mut(&mut self, block_id: &HashValue) -> Option<&mut LinkableBlock> {
        self.id_to_block.get_mut(block_id)
    }

    /// 取出所有携带非空 commit info 的 QC，供恢复/清理逻辑重建提交边界。
    pub fn get_all_quorum_certs_with_commit_info(&self) -> Vec<QuorumCert> {
        self.id_to_quorum_cert
            .values()
            .filter(|qc| qc.commit_info() != &BlockInfo::empty())
            .map(|qc| (**qc).clone())
            .collect::<Vec<QuorumCert>>()
    }

    fn linkable_window_root(&self) -> &LinkableBlock {
        self.get_linkable_block(&self.window_root_id)
            .expect("Window root must exist")
    }

    fn remove_block(&mut self, block_id: HashValue) {
        // 从内存索引移除块，同时删除 round 索引和 QC 索引。
        if let Some(block) = self.id_to_block.remove(&block_id) {
            let round = block.executed_block().round();
            self.round_to_ids.remove(&round);
        };
        self.id_to_quorum_cert.remove(&block_id);
    }

    pub(super) fn block_exists(&self, block_id: &HashValue) -> bool {
        self.id_to_block.contains_key(block_id)
    }

    pub(super) fn get_block(&self, block_id: &HashValue) -> Option<Arc<PipelinedBlock>> {
        self.get_linkable_block(block_id)
            .map(|lb| lb.executed_block().clone())
    }

    pub(super) fn get_block_for_round(&self, round: Round) -> Option<Arc<PipelinedBlock>> {
        self.round_to_ids
            .get(&round)
            .and_then(|block_id| self.get_block(block_id))
    }

    pub(super) fn ordered_root(&self) -> Arc<PipelinedBlock> {
        self.get_block(&self.ordered_root_id)
            .expect("Root must exist")
    }

    pub(super) fn commit_root(&self) -> Arc<PipelinedBlock> {
        self.get_block(&self.commit_root_id)
            .expect("Commit root must exist")
    }

    pub(super) fn highest_certified_block(&self) -> Arc<PipelinedBlock> {
        self.get_block(&self.highest_certified_block_id)
            .expect("Highest cerfified block must exist")
    }

    pub(super) fn highest_quorum_cert(&self) -> Arc<QuorumCert> {
        Arc::clone(&self.highest_quorum_cert)
    }

    pub(super) fn highest_2chain_timeout_cert(&self) -> Option<Arc<TwoChainTimeoutCertificate>> {
        self.highest_2chain_timeout_cert.clone()
    }

    /// 用更新的 TC 替换本地最高 2-chain timeout certificate。
    pub(super) fn replace_2chain_timeout_cert(&mut self, tc: Arc<TwoChainTimeoutCertificate>) {
        self.highest_2chain_timeout_cert.replace(tc);
    }

    pub(super) fn highest_ordered_cert(&self) -> Arc<WrappedLedgerInfo> {
        Arc::clone(&self.highest_ordered_cert)
    }

    pub(super) fn highest_commit_cert(&self) -> Arc<WrappedLedgerInfo> {
        Arc::clone(&self.highest_commit_cert)
    }

    pub(super) fn get_quorum_cert_for_block(
        &self,
        block_id: &HashValue,
    ) -> Option<Arc<QuorumCert>> {
        self.id_to_quorum_cert.get(block_id).cloned()
    }

    /// 读取目标 block 之前的最近有序窗口。
    ///
    /// 返回的 `OrderedBlockWindow` 不包含 `current_block`，只包含其之前最多
    /// `window_size` 个祖先块，并按 round 从低到高排列。
    ///
    /// # 参数
    /// - `current_block`：窗口基准块。
    /// - `window_size`：除 `current_block` 外最多包含的祖先块数量。
    ///
    /// # 示例
    /// 如果 `current_block.round() == 30` 且 `window_size == 3`：
    ///
    /// ```text
    /// get_block_window(current_block, window_size)
    /// // 返回 vec![
    /// //     Block { BlockData { round: 28 } },
    /// //     Block { BlockData { round: 29 } }
    /// // ]
    /// ```
    ///
    /// 注意：示例中只返回 2 个块，因为窗口只包含 `current_block.round()` 之前的块。
    pub fn get_ordered_block_window(
        &self,
        block: &Block,
        window_size: Option<u64>,
    ) -> anyhow::Result<OrderedBlockWindow> {
        // 待取窗口的 block 不能落在 commit root 之前。
        ensure!(
            block.round() >= self.commit_root().round(),
            "Block round {} is less than the commit root round {}, cannot get_ordered_block_window",
            block.round(),
            self.commit_root().round()
        );

        // `window_size == None` 只出现在 execution pool 关闭的配置下。
        let Some(window_size) = window_size else {
            return Ok(OrderedBlockWindow::empty());
        };
        let round = block.round();
        let window_start_round = calculate_window_start_round(round, window_size);
        let window_size = round - window_start_round + 1;
        ensure!(window_size > 0, "window_size must be greater than 0");

        let mut window = vec![];
        let mut current_block = block.clone();

        // 沿 parent link 向前收集，直到到达窗口起始 round。
        while !current_block.is_genesis_block()
            && current_block.quorum_cert().certified_block().round() >= window_start_round
        {
            if let Some(current_pipelined_block) = self.get_block(&current_block.parent_id()) {
                current_block = current_pipelined_block.block().clone();
                window.push(current_pipelined_block);
            } else {
                bail!("Parent block not found for block {}", current_block.id());
            }
        }

        // 调整为从低 round 到高 round，符合 OrderedBlockWindow 的消费顺序。
        window.reverse();
        ensure!(window.len() < window_size as usize);
        Ok(OrderedBlockWindow::new(window))
    }

    pub(super) fn insert_block(
        &mut self,
        block: PipelinedBlock,
    ) -> anyhow::Result<Arc<PipelinedBlock>> {
        let block_id = block.id();
        if let Some(existing_block) = self.get_block(&block_id) {
            debug!("Already had block {:?} for id {:?} when trying to add another block {:?} for the same id",
                       existing_block,
                       block_id,
                       block);
            Ok(existing_block)
        } else {
            match self.get_linkable_block_mut(&block.parent_id()) {
                Some(parent_block) => parent_block.add_child(block_id),
                None => bail!("Parent block {} not found", block.parent_id()),
            };
            let linkable_block = LinkableBlock::new(block);
            let arc_block = Arc::clone(linkable_block.executed_block());
            assert!(self.id_to_block.insert(block_id, linkable_block).is_none());
            // 这里假设 proposer election 是 unequivocal；如果同一 round 出现多个块，
            // 只记录告警，不让 round 索引覆盖先到块。
            if let Some(old_block_id) = self.round_to_ids.get(&arc_block.round()) {
                warn!(
                    "Multiple blocks received for round {}. Previous block id: {}",
                    arc_block.round(),
                    old_block_id
                );
            } else {
                self.round_to_ids.insert(arc_block.round(), block_id);
            }
            counters::NUM_BLOCKS_IN_TREE.inc();
            Ok(arc_block)
        }
    }

    fn update_highest_commit_cert(&mut self, new_commit_cert: WrappedLedgerInfo) {
        if new_commit_cert.commit_info().round() > self.highest_commit_cert.commit_info().round() {
            self.highest_commit_cert = Arc::new(new_commit_cert);
            self.update_commit_root(self.highest_commit_cert.commit_info().id());
        }
    }

    #[allow(unexpected_cfgs)]
    pub(super) fn insert_quorum_cert(&mut self, qc: QuorumCert) -> anyhow::Result<()> {
        let block_id = qc.certified_block().id();
        let qc = Arc::new(qc);

        // 安全不变量：BlockStore 中任意两个 QC `qc1`、`qc2`，必须满足
        // `qc1 == qc2 || qc1.round != qc2.round`。完整检查是平方复杂度，
        // 这里通过按新 QC 的 round 做线性检查维持同一约束。
        precondition!({
            let qc_round = qc.certified_block().round();
            self.id_to_quorum_cert.values().all(|x| {
                (*(*x).ledger_info()).ledger_info().consensus_data_hash()
                    == (*(*qc).ledger_info()).ledger_info().consensus_data_hash()
                    || x.certified_block().round() != qc_round
            })
        });

        match self.get_block(&block_id) {
            Some(block) => {
                if block.round() > self.highest_certified_block().round() {
                    self.highest_certified_block_id = block.id();
                    self.highest_quorum_cert = Arc::clone(&qc);
                }
            },
            None => bail!("Block {} not found", block_id),
        }

        self.id_to_quorum_cert
            .entry(block_id)
            .or_insert_with(|| Arc::clone(&qc));

        if self.highest_ordered_cert.commit_info().round() < qc.commit_info().round() {
            // 这里只推进最高 ordered cert，不同步推进 ordered root；root 的推进由
            // `insert_ordered_cert`/提交回调路径在外层协调。
            self.highest_ordered_cert = Arc::new(qc.into_wrapped_ledger_info());
        }

        Ok(())
    }

    pub fn insert_ordered_cert(&mut self, ordered_cert: WrappedLedgerInfo) {
        if ordered_cert.commit_info().round() > self.highest_ordered_cert.commit_info().round() {
            self.highest_ordered_cert = Arc::new(ordered_cert);
        }
    }

    /// 找出推进到 `next_window_root_id` 时需要剪枝的块，保留新 root 自身。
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
    /// 该函数只计算待剪枝集合；真正移除内存索引由 `process_pruned_blocks` 完成，
    /// 持久化删除由调用方负责。
    pub(super) fn find_blocks_to_prune(
        &self,
        next_window_root_id: HashValue,
    ) -> VecDeque<HashValue> {
        // 新 root 与当前 window root 相同，说明无需剪枝。
        if next_window_root_id == self.window_root_id {
            return VecDeque::new();
        }

        let mut blocks_pruned = VecDeque::new();
        let mut blocks_to_be_pruned = vec![self.linkable_window_root()];

        while let Some(block_to_remove) = blocks_to_be_pruned.pop() {
            block_to_remove.executed_block().abort_pipeline();
            // 将子树加入待剪枝集合；遇到新 root 时停止，保留它之后的主分支。
            for child_id in block_to_remove.children() {
                if next_window_root_id == *child_id {
                    continue;
                }
                blocks_to_be_pruned.push(
                    self.get_linkable_block(child_id)
                        .expect("Child must exist in the tree"),
                );
            }
            // 记录本轮从 active tree 剪下的 block id。
            blocks_pruned.push_back(block_to_remove.id());
        }
        blocks_pruned
    }

    pub(super) fn update_ordered_root(&mut self, root_id: HashValue) {
        assert!(self.block_exists(&root_id));
        self.ordered_root_id = root_id;
    }

    pub(super) fn update_commit_root(&mut self, root_id: HashValue) {
        assert!(self.block_exists(&root_id));
        self.commit_root_id = root_id;
    }

    pub(super) fn update_window_root(&mut self, root_id: HashValue) {
        assert!(
            self.block_exists(&root_id),
            "Block {} not found, previous window_root: {}",
            root_id,
            self.window_root_id
        );
        self.window_root_id = root_id;
    }

    /// `window_root` 是 `OrderedBlockWindow` 的第一个块。
    ///
    /// ```text
    ///                 block_window（窗口范围）
    ///                       ↓
    ///              ┌──────────────────┐
    ///  Genesis ──> │ A1 ──> A2 ──> A3 │ ──> A4
    ///              └──────────────────┘
    ///                 ↑                      ↑
    ///            window_root（窗口根） block_to_commit（待提交块）
    /// ```
    pub(super) fn find_window_root(
        &self,
        block_to_commit_id: HashValue,
        window_size: Option<u64>,
    ) -> HashValue {
        // `window_size == None` 只表示 execution pool 关闭。
        if let Some(window_size) = window_size {
            assert_ne!(window_size, 0, "Window size must be greater than 0");
        }

        // 先读取提交块，再构造有序窗口，最后用窗口首块作为新的 window root。
        let block = self
            .get_block(&block_to_commit_id)
            .expect("Block not found");
        let ordered_block_window = self
            .get_ordered_block_window(block.block(), window_size)
            .expect("Ordered block window not found");
        let pipelined_blocks = ordered_block_window.pipelined_blocks();

        // 如果窗口为空，则当前提交块本身就是新的 window root。
        let window_root_block = pipelined_blocks.first().unwrap_or(&block);
        window_root_block.id()
    }

    /// 处理 `find_blocks_to_prune` 返回的集合。
    ///
    /// 计算和处理分开，是因为调用方还需要先执行持久化删除等额外动作。
    /// 被剪枝块不会立即全部从内存删除，而是进入短期缓冲，便于其他 peer
    /// 在块已提交后仍能完成 block retrieval。
    pub(super) fn process_pruned_blocks(&mut self, mut newly_pruned_blocks: VecDeque<HashValue>) {
        counters::NUM_BLOCKS_IN_TREE.sub(newly_pruned_blocks.len() as i64);
        // 新剪下的块追加到队尾；超过阈值时，从队首删除最老的块并清理索引。
        self.pruned_block_ids.append(&mut newly_pruned_blocks);
        if self.pruned_block_ids.len() > self.max_pruned_blocks_in_mem {
            let num_blocks_to_remove = self.pruned_block_ids.len() - self.max_pruned_blocks_in_mem;
            for _ in 0..num_blocks_to_remove {
                if let Some(id) = self.pruned_block_ids.pop_front() {
                    self.remove_block(id);
                }
            }
        }
    }

    /// 返回 root 与目标块之间的路径，包含目标块但不包含 root。
    ///
    /// 如果目标块不是 root 的后继，返回 `None`。通常调用方传入的块应在 active tree
    /// 中，但 proposal generator 等路径可能先读到块，随后 root 被提交推进；
    /// 这种竞态下返回 `None` 比 panic 更合适。
    pub(super) fn path_from_root_to_block(
        &self,
        block_id: HashValue,
        root_id: HashValue,
        root_round: u64,
    ) -> Option<Vec<Arc<PipelinedBlock>>> {
        let mut res = vec![];
        let mut cur_block_id = block_id;
        loop {
            match self.get_block(&cur_block_id) {
                Some(ref block) if block.round() <= root_round => {
                    break;
                },
                Some(block) => {
                    cur_block_id = block.parent_id();
                    res.push(block);
                },
                None => return None,
            }
        }
        // 此时 `cur_block.round() <= root_round`，需要确认确实回到了指定 root。
        if cur_block_id != root_id {
            return None;
        }
        // 反转后得到从 root 后继到目标块的时间顺序。
        res.reverse();
        Some(res)
    }

    pub(super) fn path_from_ordered_root(
        &self,
        block_id: HashValue,
    ) -> Option<Vec<Arc<PipelinedBlock>>> {
        self.path_from_root_to_block(block_id, self.ordered_root_id, self.ordered_root().round())
    }

    pub(super) fn path_from_commit_root(
        &self,
        block_id: HashValue,
    ) -> Option<Vec<Arc<PipelinedBlock>>> {
        self.path_from_root_to_block(block_id, self.commit_root_id, self.commit_root().round())
    }

    pub(super) fn max_pruned_blocks_in_mem(&self) -> usize {
        self.max_pruned_blocks_in_mem
    }

    /// 处理提交回调：更新提交边界，并从内存树和持久化存储中剪枝。
    pub fn commit_callback(
        &mut self,
        storage: Arc<dyn PersistentLivenessStorage>,
        block_id: HashValue,
        block_round: Round,
        finality_proof: WrappedLedgerInfo,
        commit_decision: LedgerInfoWithSignatures,
        window_size: Option<u64>,
    ) {
        let current_round = self.commit_root().round();
        let committed_round = block_round;
        let commit_proof = finality_proof
            .create_merged_with_executed_state(commit_decision)
            .expect("Inconsistent commit proof and evaluation decision, cannot commit block");

        debug!(
            LogSchema::new(LogEvent::CommitViaBlock).round(current_round),
            committed_round = committed_round,
            block_id = block_id,
        );

        let window_root_id = self.find_window_root(block_id, window_size);
        let ids_to_remove = self.find_blocks_to_prune(window_root_id);

        if let Err(e) = storage.prune_tree(ids_to_remove.clone().into_iter().collect()) {
            // 持久化删除失败不阻塞提交：只要提交已成功，下一次重启恢复会清理悬挂块。
            // 内存树仍需推进 root，保持与 executor 的提交边界一致。
            warn!(error = ?e, "fail to delete block");
        }
        self.process_pruned_blocks(ids_to_remove);
        self.update_window_root(window_root_id);
        self.update_highest_commit_cert(commit_proof);
    }

    pub fn get_all_blocks(&self) -> Vec<Arc<PipelinedBlock>> {
        self.id_to_block
            .values()
            .map(|b| b.executed_block().clone())
            .collect()
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl BlockTree {
    /// 返回 active tree 中的 block 数量。
    pub(super) fn len(&self) -> usize {
        // 从 commit root 做 BFS，统计当前 active tree 的块数。
        let mut res = 0;
        let mut to_visit = vec![self.linkable_root()];
        while let Some(block) = to_visit.pop() {
            res += 1;
            for child_id in block.children() {
                to_visit.push(
                    self.get_linkable_block(child_id)
                        .expect("Child must exist in the tree"),
                );
            }
        }
        res
    }

    /// 返回 active tree 中 child link 的数量。
    pub(super) fn child_links(&self) -> usize {
        self.len() - 1
    }

    /// 返回仍保留在内存中的已剪枝 block 数量。
    pub(super) fn pruned_blocks_in_mem(&self) -> usize {
        self.pruned_block_ids.len()
    }

    /// 返回当前 window root。
    pub(super) fn window_root(&self) -> Arc<PipelinedBlock> {
        self.get_block(&self.window_root_id)
            .expect("Window root not found")
    }

    // 只在本模块内部用于剪枝和长度查询；这些视角需要反映真实提交 root。
    fn linkable_root(&self) -> &LinkableBlock {
        self.get_linkable_block(&self.commit_root_id)
            .expect("Root must exist")
    }
}
