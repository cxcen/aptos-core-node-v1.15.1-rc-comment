// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::dag_store::DagStore;
use crate::dag::{
    adapter::OrderedNotifier,
    anchor_election::AnchorElection,
    dag_store::NodeStatus,
    observability::{
        logging::{LogEvent, LogSchema},
        tracing::{observe_node, NodeStage},
    },
    storage::CommitEvent,
    types::NodeMetadata,
    CertifiedNode,
};
use aptos_consensus_types::common::Round;
use aptos_infallible::Mutex;
use aptos_logger::debug;
use aptos_types::epoch_state::EpochState;
use std::sync::Arc;

/// DAG 排序规则的最小接口。
///
/// `DagDriver` 在收到新 certified node 或 fetch 回调后调用它。实现只基于 `DagStore`
/// 中已验证并可达的节点推进 anchor 排序，不主动拉取缺失节点，也不修改执行状态。
pub trait TOrderRule: Send + Sync {
    fn process_new_node(&self, node_metadata: &NodeMetadata);

    fn process_all(&self);
}

/// Bullshark 风格的 DAG anchor 排序器。
///
/// 它维护当前 epoch 内尚未排序的最小 anchor round，并通过 `AnchorElection` 决定每个
/// anchor round 的候选 author。排序安全只来自代码中显式检查的条件：目标 anchor 必须存在、
/// 后继轮次对该 anchor 的累计投票权满足 `ValidatorVerifier`，且被输出的节点必须从该 anchor
/// 在当前 DAG 窗口内可达。这里不会推断缺失节点的投票，也不会替代 certificate 校验。
pub struct OrderRule {
    epoch_state: Arc<EpochState>,
    lowest_unordered_anchor_round: Round,
    dag: Arc<DagStore>,
    anchor_election: Arc<dyn AnchorElection>,
    notifier: Arc<dyn OrderedNotifier>,
    dag_window_size_config: Round,
}

impl OrderRule {
    pub fn new(
        epoch_state: Arc<EpochState>,
        lowest_unordered_anchor_round: Round,
        dag: Arc<DagStore>,
        anchor_election: Arc<dyn AnchorElection>,
        notifier: Arc<dyn OrderedNotifier>,
        dag_window_size_config: Round,
        commit_events: Option<Vec<CommitEvent>>,
    ) -> Self {
        if let Some(commit_events) = commit_events {
            // 恢复时要求 commit event 已按 epoch/round 递增，避免 reputation 回放顺序改变 anchor 选择。
            assert!(commit_events
                .windows(2)
                .all(|w| (w[0].epoch(), w[0].round()) < (w[1].epoch(), w[1].round())));
            for event in commit_events {
                if event.epoch() == epoch_state.epoch {
                    let maybe_anchor = dag
                        .read()
                        .get_node_by_round_author(event.round(), event.author())
                        .cloned();
                    if let Some(anchor) = maybe_anchor {
                        dag.write()
                            .reachable_mut(&anchor, None)
                            .for_each(|node_status| node_status.mark_as_ordered());
                    }
                }
                anchor_election.update_reputation(event);
            }
        }
        let mut order_rule = Self {
            epoch_state,
            lowest_unordered_anchor_round,
            dag,
            anchor_election,
            notifier,
            dag_window_size_config,
        };
        // 启动后重新扫描 DAG，恢复 crash 前已满足投票条件但尚未送入执行流水线的 anchor。
        order_rule.process_all();
        order_rule
    }

    /// 判断两个 round 是否同奇偶；DAG anchor 隔轮推进，因此奇偶决定同一个 anchor 链。
    fn check_parity(r1: Round, r2: Round) -> bool {
        (r1 ^ r2) & 1 == 0
    }

    /// 从 `start_round` 到 `round` 查找可排序 anchor；每排序一个 anchor 后从新的
    /// `lowest_unordered_anchor_round` 继续，直到没有更多 anchor 满足投票条件。
    fn check_ordering_between(&mut self, mut start_round: Round, round: Round) {
        while start_round <= round {
            if let Some(direct_anchor) =
                self.find_first_anchor_with_enough_votes(start_round, round)
            {
                let ordered_anchor = self.find_first_anchor_to_order(direct_anchor);
                self.finalize_order(ordered_anchor);
                // 排序会推进最低未排序 anchor，因此继续循环可一次恢复多个连续 anchor。
                start_round = self.lowest_unordered_anchor_round;
            } else {
                break;
            }
        }
    }

    /// 在目标区间内查找第一个已获得足够后继投票权的 anchor。
    ///
    /// `check_votes_for_node` 只使用 `DagStore` 中由子节点累加出的 weak/strong voting power；
    /// 如果 anchor 节点不存在或投票权不足，本函数不会从网络补齐或猜测协议状态。
    fn find_first_anchor_with_enough_votes(
        &self,
        mut start_round: Round,
        target_round: Round,
    ) -> Option<Arc<CertifiedNode>> {
        let dag_reader = self.dag.read();
        while start_round < target_round {
            let anchor_author = self.anchor_election.get_anchor(start_round);
            // 理论上最低未排序 round 之后不应命中 Ordered 节点；这里仍委托 store 检查投票权。
            if let Some(anchor_node) =
                dag_reader.get_node_by_round_author(start_round, &anchor_author)
            {
                // 阈值由 ValidatorVerifier 对 weak/strong link 的参数决定，避免在注释中硬编码协议假设。
                if dag_reader
                    .check_votes_for_node(anchor_node.metadata(), &self.epoch_state.verifier)
                {
                    return Some(anchor_node.clone());
                }
            } else {
                debug!(
                    anchor = anchor_author,
                    "Anchor not found for round {}", start_round
                );
            }
            start_round += 2;
        }
        None
    }

    /// 沿可达关系回溯，找到会被当前 suffix anchor 递归提交的最早 anchor。
    ///
    /// 只遍历 `NodeStatus::Unordered`，因此已经输出过的节点不会再次进入同一批 ordered nodes。
    fn find_first_anchor_to_order(
        &self,
        mut current_anchor: Arc<CertifiedNode>,
    ) -> Arc<CertifiedNode> {
        let dag_reader = self.dag.read();
        let anchor_round = current_anchor.round();
        let is_anchor = |metadata: &NodeMetadata| -> bool {
            Self::check_parity(metadata.round(), anchor_round)
                && *metadata.author() == self.anchor_election.get_anchor(metadata.round())
        };
        while let Some(prev_anchor) = dag_reader
            .reachable(
                Some(current_anchor.metadata().clone()).iter(),
                Some(self.lowest_unordered_anchor_round),
                |node_status| matches!(node_status, NodeStatus::Unordered { .. }),
            )
            // 跳过当前 anchor 自身，只寻找更早且同奇偶的 anchor。
            .skip(1)
            .map(|node_status| node_status.as_node())
            .find(|node| is_anchor(node.metadata()))
        {
            current_anchor = prev_anchor.clone();
        }
        current_anchor
    }

    /// 完成 anchor 排序、更新 reputation，并把可达节点拼成一个 DAG block 交给执行流水线。
    ///
    /// 高风险边界：本函数假定调用方已确认该 anchor 满足投票条件；这里的 `assert!` 只检查
    /// round 奇偶和窗口计算，不重新验证 anchor certificate 或父节点签名。
    fn finalize_order(&mut self, anchor: Arc<CertifiedNode>) {
        // 确认 anchor 属于当前未排序 anchor 链。
        assert!(Self::check_parity(
            self.lowest_unordered_anchor_round,
            anchor.round(),
        ));
        let lowest_round_to_reach = anchor.round().saturating_sub(self.dag_window_size_config);

        // 向上取到最近的未排序 anchor round，避免把窗口外或不同奇偶链的 round 计入失败 author。
        let lowest_anchor_round = std::cmp::max(
            self.lowest_unordered_anchor_round,
            lowest_round_to_reach
                + !Self::check_parity(lowest_round_to_reach, anchor.round()) as u64,
        );
        assert!(Self::check_parity(lowest_anchor_round, anchor.round()));

        let failed_authors_and_rounds: Vec<_> = (lowest_anchor_round..anchor.round())
            .step_by(2)
            .map(|failed_round| (failed_round, self.anchor_election.get_anchor(failed_round)))
            .collect();
        let parents = anchor
            .parents()
            .iter()
            .map(|cert| *cert.metadata().author())
            .collect();
        let event = CommitEvent::new(
            anchor.id(),
            parents,
            failed_authors_and_rounds
                .iter()
                .map(|(_, author)| *author)
                .collect(),
        );
        self.anchor_election.update_reputation(event);

        let mut dag_writer = self.dag.write();
        let mut ordered_nodes: Vec<_> = dag_writer
            .reachable_mut(&anchor, Some(lowest_round_to_reach))
            .map(|node_status| {
                node_status.mark_as_ordered();
                node_status.as_node().clone()
            })
            .collect();

        observe_node(anchor.timestamp(), NodeStage::AnchorOrdered);
        for node in ordered_nodes.iter().skip(1) {
            observe_node(node.timestamp(), NodeStage::NodeOrdered);
        }
        ordered_nodes.reverse();

        debug!(
            LogSchema::new(LogEvent::OrderedAnchor),
            id = anchor.id(),
            lowest_unordered_anchor_round = self.lowest_unordered_anchor_round,
            "Reached round {} with {} nodes",
            lowest_anchor_round,
            ordered_nodes.len()
        );

        self.lowest_unordered_anchor_round = anchor.round() + 1;
        self.notifier
            .send_ordered_nodes(ordered_nodes, failed_authors_and_rounds);
    }

    /// 检查新节点是否可能触发前一 anchor round 的排序。
    pub fn process_new_node(&mut self, node_metadata: &NodeMetadata) {
        let round = node_metadata.round();

        debug!(
            lowest_unordered_round = self.lowest_unordered_anchor_round,
            node_round = round,
            "Trigger Ordering"
        );
        // 当前 proposal round 或更旧 round 的节点不能为上一 anchor 提供后继轮投票。
        if round <= self.lowest_unordered_anchor_round
            || Self::check_parity(round, self.lowest_unordered_anchor_round)
        {
            return;
        }
        // 新节点所在轮次的父链接可能为前一轮 anchor 累计足够投票权。
        let start_round = round - 1;
        self.check_ordering_between(start_round, round)
    }

    /// 全量扫描当前 DAG，用于启动恢复和 fetch 补齐后重新推进 pending anchor。
    pub fn process_all(&mut self) {
        let start_round = self.lowest_unordered_anchor_round;
        let round = self.dag.read().highest_round();
        self.check_ordering_between(start_round, round);
    }
}

impl TOrderRule for Mutex<OrderRule> {
    fn process_new_node(&self, node_metadata: &NodeMetadata) {
        self.lock().process_new_node(node_metadata)
    }

    fn process_all(&self) {
        self.lock().process_all()
    }
}
