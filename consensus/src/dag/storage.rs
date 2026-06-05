// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DAG 持久化接口和 commit event 数据。
//!
//! storage 负责 pending node、vote、certified node、commit history 和最新 LedgerInfo 的恢复边界。
//! 调用方仍需在读取后重新执行 epoch、round、签名和 DAG 连续性校验。

use super::{types::Vote, NodeId};
use crate::dag::{CertifiedNode, Node};
use aptos_consensus_types::common::{Author, Round};
use aptos_crypto::HashValue;
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use std::collections::HashMap;

#[derive(Clone)]
pub struct CommitEvent {
    node_id: NodeId,
    parents: Vec<Author>,
    failed_authors: Vec<Author>,
}

impl CommitEvent {
    pub fn new(node_id: NodeId, parents: Vec<Author>, failed_authors: Vec<Author>) -> Self {
        CommitEvent {
            node_id,
            parents,
            failed_authors,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.node_id.epoch()
    }

    pub fn round(&self) -> Round {
        self.node_id.round()
    }

    pub fn author(&self) -> &Author {
        self.node_id.author()
    }

    pub fn parents(&self) -> &[Author] {
        &self.parents
    }

    pub fn failed_authors(&self) -> &[Author] {
        &self.failed_authors
    }
}

/// DAG 子协议所需的持久化抽象。
///
/// `save_pending_node` 支持本地 proposal crash 恢复，`save_vote` 防止同一 `(round, author)`
/// 重启后重复签名，`save_certified_node` 支持 DAG store 重建。
pub trait DAGStorage: Send + Sync {
    fn save_pending_node(&self, node: &Node) -> anyhow::Result<()>;

    fn get_pending_node(&self) -> anyhow::Result<Option<Node>>;

    fn delete_pending_node(&self) -> anyhow::Result<()>;

    fn save_vote(&self, node_id: &NodeId, vote: &Vote) -> anyhow::Result<()>;

    fn get_votes(&self) -> anyhow::Result<Vec<(NodeId, Vote)>>;

    fn delete_votes(&self, node_ids: Vec<NodeId>) -> anyhow::Result<()>;

    fn save_certified_node(&self, node: &CertifiedNode) -> anyhow::Result<()>;

    fn get_certified_nodes(&self) -> anyhow::Result<Vec<(HashValue, CertifiedNode)>>;

    fn delete_certified_nodes(&self, digests: Vec<HashValue>) -> anyhow::Result<()>;

    fn get_latest_k_committed_events(&self, k: u64) -> anyhow::Result<Vec<CommitEvent>>;

    fn get_latest_ledger_info(&self) -> anyhow::Result<LedgerInfoWithSignatures>;

    fn get_epoch_to_proposers(&self) -> HashMap<u64, Vec<Author>>;
}
