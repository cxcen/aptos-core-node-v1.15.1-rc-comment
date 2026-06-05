// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos consensus 的消息和证明类型集合。
//! 本 crate 只定义跨网络、SafetyRules、BlockStore、Quorum Store 和执行流水线共享的数据结构；
//! 运行时状态机、网络调度和持久化逻辑位于调用方 crate。
//! 这里的类型需要清晰区分排序证明（QC/order cert）、提交证明（带执行结果的 LedgerInfo）、
//! payload 可用性证明（ProofOfStore）和本地执行缓存（StateComputeResult）。

#![forbid(unsafe_code)]

pub mod block;
pub mod block_data;
pub mod block_retrieval;
pub mod common;
pub mod epoch_retrieval;
pub mod opt_block_data;
pub mod opt_proposal_msg;
pub mod order_vote;
pub mod order_vote_msg;
pub mod order_vote_proposal;
pub mod payload;
pub mod payload_pull_params;
pub mod pipeline;
pub mod pipelined_block;
pub mod proof_of_store;
pub mod proposal_ext;
pub mod proposal_msg;
pub mod quorum_cert;
pub mod randomness;
pub mod request_response;
pub mod round_timeout;
pub mod safety_data;
pub mod sync_info;
pub mod timeout_2chain;
pub mod utils;
pub mod vote;
pub mod vote_data;
pub mod vote_msg;
pub mod vote_proposal;
pub mod wrapped_ledger_info;
