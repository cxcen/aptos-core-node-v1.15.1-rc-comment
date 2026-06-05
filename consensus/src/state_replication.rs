// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::publisher::consensus_publisher::ConsensusPublisher, error::StateSyncError,
    network::NetworkSender, payload_manager::TPayloadManager,
    transaction_deduper::TransactionDeduper, transaction_shuffler::TransactionShuffler,
};
use anyhow::Result;
use aptos_consensus_types::pipelined_block::PipelinedBlock;
use aptos_types::{
    block_executor::config::BlockExecutorConfigFromOnchain, epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures, on_chain_config::OnChainConsensusConfig,
    secret_sharing::SecretShareConfig,
};
use std::{sync::Arc, time::Duration};

pub type StateComputerCommitCallBackType =
    Box<dyn FnOnce(&[Arc<PipelinedBlock>], LedgerInfoWithSignatures) + Send + Sync>;

/// Consensus 管理 proposed blocks，`StateComputer` 管理这些 payload 的推测执行结果。
///
/// `StateComputer` 使用 proposed block id 标识对应交易。
#[async_trait::async_trait]
pub trait StateComputer: Send + Sync {
    /// 在指定时长内尽力执行 state synchronization。
    ///
    /// 返回 state sync 后最新同步到的 ledger info。节点严重落后时，实际运行时间可能超过传入时长。
    async fn sync_for_duration(
        &self,
        duration: Duration,
    ) -> Result<LedgerInfoWithSignatures, StateSyncError>;

    /// 尽力同步到给定目标 LedgerInfo。
    ///
    /// 成功时 storage 的 LI 已到达目标；失败时 storage 的 LI 保持不变，validator
    /// 可以假定 storage 没有被修改。
    async fn sync_to_target(&self, target: LedgerInfoWithSignatures) -> Result<(), StateSyncError>;

    // reconfiguration 后进入新 epoch，开始执行该 epoch 的交易。
    fn new_epoch(
        &self,
        epoch_state: &EpochState,
        payload_manager: Arc<dyn TPayloadManager>,
        transaction_shuffler: Arc<dyn TransactionShuffler>,
        block_executor_onchain_config: BlockExecutorConfigFromOnchain,
        transaction_deduper: Arc<dyn TransactionDeduper>,
        randomness_enabled: bool,
        decryption_enabled: bool,
        consensus_onchain_config: OnChainConsensusConfig,
        persisted_auxiliary_info_version: u8,
        network_sender: Arc<NetworkSender>,
        secret_share_config: Option<SecretShareConfig>,
        consensus_publisher: Option<Arc<ConsensusPublisher>>,
        enable_v2_observer_messages: bool,
    );

    // epoch 结束 reconfiguration 时清理 epoch 状态。
    fn end_epoch(&self);
}
