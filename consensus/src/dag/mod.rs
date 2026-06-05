// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! DAG 共识实现模块。
//!
//! 该模块包含可靠广播、DAG store、anchor 排序、state sync 交界、健康背压和执行 pipeline 适配器。
//! 所有安全条件以各子模块的显式验证、投票权检查和 LedgerInfo 签名检查为准。
#![allow(dead_code)]

mod adapter;
mod anchor_election;
mod bootstrap;
mod commit_signer;
mod dag_driver;
mod dag_fetcher;
mod dag_handler;
mod dag_network;
mod dag_state_sync;
mod dag_store;
mod errors;
mod health;
mod observability;
mod order_rule;
mod rb_handler;
mod round_state;
mod storage;
#[cfg(test)]
mod tests;
mod types;

pub use adapter::{ProofNotifier, StorageAdapter};
pub use bootstrap::DagBootstrapper;
pub use commit_signer::DagCommitSigner;
pub use dag_network::{RpcHandler, RpcWithFallback, TDAGNetworkSender};
#[cfg(test)]
pub use types::Extensions;
pub use types::{CertifiedNode, DAGMessage, DAGNetworkMessage, DAGRpcResult, Node, NodeId, Vote};
