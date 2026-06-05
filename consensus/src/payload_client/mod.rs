// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::error::QuorumStoreError;
use aptos_consensus_types::{common::Payload, payload_pull_params::PayloadPullParameters};
use aptos_types::validator_txn::ValidatorTransaction;
use aptos_validator_transaction_pool::TransactionFilter;

// proposal payload 客户端抽象。
//
// 共识主循环通过该 trait 同时拉取 validator transaction 和用户交易 payload。
// 实现方可以来自 Quorum Store、mempool 或混合模式，但边界保持一致：这里返回
// “可放进 proposal 的候选 payload”，不负责证明 block 已排序、已执行或会被提交。

pub mod mixed;
pub mod user;
pub mod validator;

#[async_trait::async_trait]
pub trait PayloadClient: Send + Sync {
    /// 按 proposal 预算拉取 payload。
    ///
    /// `config` 描述当前 round 的数量、字节和时间预算；`validator_txn_filter` 用来
    /// 排除已经纳入窗口的 validator transaction。返回值中的 validator transaction
    /// 和用户 payload 仍需在后续共识、执行和存储路径中继续验证。
    async fn pull_payload(
        &self,
        config: PayloadPullParameters,
        validator_txn_filter: TransactionFilter,
    ) -> anyhow::Result<(Vec<ValidatorTransaction>, Payload), QuorumStoreError>;
}
