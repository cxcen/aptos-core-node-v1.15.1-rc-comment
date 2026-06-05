// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::{
        common::logging::{LogEntry, LogSchema},
        observer::payload_store::BlockPayloadStatus,
        publisher::consensus_publisher::ConsensusPublisher,
    },
    payload_manager::{
        ConsensusObserverPayloadManager, DirectMempoolPayloadManager, TPayloadManager,
    },
};
use aptos_config::config::NodeConfig;
use aptos_event_notifications::{DbBackedOnChainConfig, ReconfigNotificationListener};
use aptos_infallible::Mutex;
use aptos_logger::{error, info, warn};
use aptos_types::{
    epoch_state::EpochState,
    on_chain_config::{
        ChunkyDKGConfigMoveStruct, ChunkyDKGConfigSeqNum, OnChainChunkyDKGConfig,
        OnChainConsensusConfig, OnChainExecutionConfig, OnChainRandomnessConfig,
        RandomnessConfigMoveStruct, RandomnessConfigSeqNum, ValidatorSet,
    },
};
use futures::StreamExt;
use std::{collections::BTreeMap, sync::Arc};

/// consensus observer 使用的 epoch 状态和 on-chain config 缓存。
///
/// observer 不参与投票，但必须使用当前 epoch verifier 校验 publisher 发送的 ordered
/// proof、commit proof 和 payload proofs。epoch 切换时这里刷新 payload manager、
/// Quorum Store 开关和 execution pool window。
pub struct ObserverEpochState {
    // 节点配置，包含 observer、randomness 和 DKG override。
    node_config: NodeConfig,

    // 本节点同时作为 publisher 时的句柄，用于构造 observer payload manager。
    consensus_publisher: Option<Arc<ConsensusPublisher>>,

    // 当前 epoch state，包含 epoch number 和 validator verifier。
    epoch_state: Option<Arc<EpochState>>,

    // execution pool window 大小；None 表示 execution pool 未启用。
    execution_pool_window_size: Option<u64>,

    // 当前 epoch 是否启用 quorum store。
    quorum_store_enabled: bool,

    // 重配置事件监听器，用于刷新 on-chain configs。
    reconfig_events: ReconfigNotificationListener<DbBackedOnChainConfig>,
}

impl ObserverEpochState {
    pub fn new(
        node_config: NodeConfig,
        reconfig_events: ReconfigNotificationListener<DbBackedOnChainConfig>,
        consensus_publisher: Option<Arc<ConsensusPublisher>>,
    ) -> Self {
        Self {
            node_config,
            consensus_publisher,
            epoch_state: None,                // epoch 切换时更新。
            execution_pool_window_size: None, // 由 on-chain consensus config 更新。
            quorum_store_enabled: false,      // 由 on-chain consensus config 更新。
            reconfig_events,
        }
    }

    /// 返回当前 epoch state。
    pub fn epoch_state(&self) -> Arc<EpochState> {
        self.epoch_state
            .clone()
            .expect("The epoch state is not set! This should never happen!")
    }

    /// 返回 execution pool window 大小。
    pub fn execution_pool_window_size(&self) -> Option<u64> {
        self.execution_pool_window_size
    }

    /// 当前 epoch 启用 quorum store 时返回 true。
    pub fn is_quorum_store_enabled(&self) -> bool {
        self.quorum_store_enabled
    }

    /// 等待新 epoch 开始，并返回该 epoch 的 payload manager 与 on-chain configs。
    ///
    /// Quorum Store 开启时，payload manager 从 observer 的 payload store 取网络传入的
    /// payload；关闭时回到 direct mempool payload manager。
    pub async fn wait_for_epoch_start(
        &mut self,
        block_payloads: Arc<
            Mutex<BTreeMap<(u64, aptos_consensus_types::common::Round), BlockPayloadStatus>>,
        >,
    ) -> (
        Arc<dyn TPayloadManager>,
        OnChainConsensusConfig,
        OnChainExecutionConfig,
        OnChainRandomnessConfig,
        OnChainChunkyDKGConfig,
    ) {
        // 从重配置通知中提取 epoch state 和 on-chain configs。
        let (epoch_state, consensus_config, execution_config, randomness_config, chunky_dkg_config) =
            extract_on_chain_configs(&self.node_config, &mut self.reconfig_events).await;

        // 更新本地 epoch state、execution pool window 和 quorum store 开关。
        self.epoch_state = Some(epoch_state.clone());
        self.execution_pool_window_size = consensus_config.window_size();
        self.quorum_store_enabled = consensus_config.quorum_store_enabled();
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "New epoch started: {:?}. Execution pool window: {:?}. Quorum store enabled: {:?}",
                epoch_state.epoch, self.execution_pool_window_size, self.quorum_store_enabled,
            ))
        );

        // 按 quorum store 开关选择 payload manager。
        let payload_manager: Arc<dyn TPayloadManager> = if self.quorum_store_enabled {
            Arc::new(ConsensusObserverPayloadManager::new(
                block_payloads,
                self.consensus_publisher.clone(),
            ))
        } else {
            Arc::new(DirectMempoolPayloadManager {})
        };

        // 返回 payload manager 和后续 pipeline 构建需要的 on-chain configs。
        (
            payload_manager,
            consensus_config,
            execution_config,
            randomness_config,
            chunky_dkg_config,
        )
    }
}

/// 从 reconfig event 中提取 observer 需要的 on-chain configs。
async fn extract_on_chain_configs(
    node_config: &NodeConfig,
    reconfig_events: &mut ReconfigNotificationListener<DbBackedOnChainConfig>,
) -> (
    Arc<EpochState>,
    OnChainConsensusConfig,
    OnChainExecutionConfig,
    OnChainRandomnessConfig,
    OnChainChunkyDKGConfig,
) {
    // 获取下一条重配置通知。
    let reconfig_notification = reconfig_events
        .next()
        .await
        .expect("Failed to get reconfig notification!");

    // 从重配置通知中提取 validator set 并构造 epoch state。
    let on_chain_configs = reconfig_notification.on_chain_configs;
    let validator_set: ValidatorSet = on_chain_configs
        .get()
        .expect("Failed to get the validator set from the on-chain configs!");
    let epoch_state = Arc::new(EpochState::new(
        on_chain_configs.epoch(),
        (&validator_set).into(),
    ));

    // 提取 consensus config；缺失时使用默认值。
    let onchain_consensus_config: anyhow::Result<OnChainConsensusConfig> = on_chain_configs.get();
    if let Err(error) = &onchain_consensus_config {
        error!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain consensus config! Error: {:?}",
                error
            ))
        );
    }
    let consensus_config = onchain_consensus_config.unwrap_or_default();

    // 提取 execution config；缺失时使用 default_if_missing。
    let onchain_execution_config: anyhow::Result<OnChainExecutionConfig> = on_chain_configs.get();
    if let Err(error) = &onchain_execution_config {
        error!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain execution config! Error: {:?}",
                error
            ))
        );
    }
    let execution_config =
        onchain_execution_config.unwrap_or_else(|_| OnChainExecutionConfig::default_if_missing());

    // 提取 randomness config sequence number；缺失时使用默认值。
    let onchain_randomness_config_seq_num: anyhow::Result<RandomnessConfigSeqNum> =
        on_chain_configs.get();
    if let Err(error) = &onchain_randomness_config_seq_num {
        warn!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain randomness config seq num! Error: {:?}",
                error
            ))
        );
    }
    let onchain_randomness_config_seq_num = onchain_randomness_config_seq_num
        .unwrap_or_else(|_| RandomnessConfigSeqNum::default_if_missing());

    // 提取 randomness config，并结合节点 override 生成 on-chain randomness config。
    let onchain_randomness_config: anyhow::Result<RandomnessConfigMoveStruct> =
        on_chain_configs.get();
    if let Err(error) = &onchain_randomness_config {
        error!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain randomness config! Error: {:?}",
                error
            ))
        );
    }
    let onchain_randomness_config = OnChainRandomnessConfig::from_configs(
        node_config.randomness_override_seq_num,
        onchain_randomness_config_seq_num.seq_num,
        onchain_randomness_config.ok(),
    );

    // 提取 chunky DKG config sequence number；缺失时使用默认值。
    let onchain_chunky_dkg_config_seq_num: anyhow::Result<ChunkyDKGConfigSeqNum> =
        on_chain_configs.get();
    if let Err(error) = &onchain_chunky_dkg_config_seq_num {
        warn!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain chunky DKG config seq num! Error: {:?}",
                error
            ))
        );
    }
    let onchain_chunky_dkg_config_seq_num = onchain_chunky_dkg_config_seq_num
        .unwrap_or_else(|_| ChunkyDKGConfigSeqNum::default_if_missing());

    // 提取 chunky DKG config，并结合节点 override 生成 on-chain chunky DKG config。
    let onchain_chunky_dkg_config: anyhow::Result<ChunkyDKGConfigMoveStruct> =
        on_chain_configs.get();
    if let Err(error) = &onchain_chunky_dkg_config {
        error!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Failed to read on-chain chunky DKG config! Error: {:?}",
                error
            ))
        );
    }
    let chunky_dkg_config = OnChainChunkyDKGConfig::from_configs(
        node_config.chunky_dkg_override_seq_num,
        onchain_chunky_dkg_config_seq_num.seq_num,
        onchain_chunky_dkg_config.ok(),
    );

    // 返回提取出的 epoch state 和 on-chain configs。
    (
        epoch_state,
        consensus_config,
        execution_config,
        onchain_randomness_config,
        chunky_dkg_config,
    )
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_channels::{aptos_channel, message_queues::QueueStyle};
    use aptos_event_notifications::ReconfigNotification;

    #[test]
    fn test_simple_epoch_state() {
        // Create the observer epoch state
        let (_, reconfig_events) = create_reconfig_notifier_and_listener();
        let mut observer_epoch_state =
            ObserverEpochState::new(NodeConfig::default(), reconfig_events, None);

        // Verify that the execution pool window size is not set
        assert!(observer_epoch_state.execution_pool_window_size().is_none());

        // Verify that quorum store is not enabled
        assert!(!observer_epoch_state.is_quorum_store_enabled());

        // Manually update the epoch state, execution pool window, and quorum store flag
        let epoch_state = Arc::new(EpochState::empty());
        observer_epoch_state.epoch_state = Some(epoch_state.clone());
        observer_epoch_state.execution_pool_window_size = Some(1);
        observer_epoch_state.quorum_store_enabled = true;

        // Verify the epoch state and quorum store flag are updated
        assert_eq!(observer_epoch_state.epoch_state(), epoch_state);
        assert_eq!(observer_epoch_state.execution_pool_window_size(), Some(1));
        assert!(observer_epoch_state.is_quorum_store_enabled());
    }

    /// Creates and returns a reconfig notifier and listener
    fn create_reconfig_notifier_and_listener() -> (
        aptos_channel::Sender<(), ReconfigNotification<DbBackedOnChainConfig>>,
        ReconfigNotificationListener<DbBackedOnChainConfig>,
    ) {
        let (notification_sender, notification_receiver) =
            aptos_channel::new(QueueStyle::LIFO, 1, None);
        let reconfig_notification_listener = ReconfigNotificationListener {
            notification_receiver,
        };

        (notification_sender, reconfig_notification_listener)
    }
}
