// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus 与执行器/state sync 的状态推进桥。
//!
//! `ExecutionProxy` 实现 `StateComputer`，为 epoch 内 pipeline 提供 `PipelineBuilder`，并在需要追赶状态时把控制权
//! 交给 state sync。核心安全边界是 `write_mutex` 中的 logical time：consensus pre-commit/commit 与 state sync
//! 不能同时推进同一条存储时间线；进入 state sync 前后还必须调用 executor `finish()`/`reset()` 清理缓存状态。

use crate::{
    block_preparer::BlockPreparer,
    consensus_observer::publisher::consensus_publisher::ConsensusPublisher, error::StateSyncError,
    monitor, network::NetworkSender, payload_manager::TPayloadManager,
    pipeline::pipeline_builder::PipelineBuilder, state_replication::StateComputer,
    transaction_deduper::TransactionDeduper, transaction_shuffler::TransactionShuffler,
    txn_notifier::TxnNotifier,
};
use anyhow::Result;
use aptos_config::config::BlockTransactionFilterConfig;
use aptos_consensus_notifications::ConsensusNotificationSender;
use aptos_consensus_types::common::Round;
use aptos_executor_types::BlockExecutorTrait;
use aptos_infallible::RwLock;
use aptos_logger::prelude::*;
use aptos_types::{
    account_address::AccountAddress, block_executor::config::BlockExecutorConfigFromOnchain,
    epoch_state::EpochState, ledger_info::LedgerInfoWithSignatures,
    on_chain_config::OnChainConsensusConfig, secret_sharing::SecretShareConfig,
    validator_signer::ValidatorSigner,
};
use fail::fail_point;
use std::{boxed::Box, sync::Arc, time::Duration};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
struct LogicalTime {
    epoch: u64,
    round: Round,
}

impl LogicalTime {
    pub fn new(epoch: u64, round: Round) -> Self {
        Self { epoch, round }
    }
}

#[derive(Clone)]
struct MutableState {
    validators: Arc<[AccountAddress]>,
    payload_manager: Arc<dyn TPayloadManager>,
    transaction_shuffler: Arc<dyn TransactionShuffler>,
    block_executor_onchain_config: BlockExecutorConfigFromOnchain,
    transaction_deduper: Arc<dyn TransactionDeduper>,
    is_randomness_enabled: bool,
    is_decryption_enabled: bool,
    consensus_onchain_config: OnChainConsensusConfig,
    persisted_auxiliary_info_version: u8,
    network_sender: Arc<NetworkSender>,
    secret_share_config: Option<SecretShareConfig>,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    enable_v2_observer_messages: bool,
}

/// execution 模块的 consensus 侧门面，并实现 `StateComputer`。
///
/// `state` 保存当前 epoch 专属的 payload manager、validator 集合、交易重排/去重器和网络发送端。
/// epoch 结束后这些对象会被清空；下一 epoch 必须先调用 `new_epoch()` 再构造 pipeline。
pub struct ExecutionProxy {
    executor: Arc<dyn BlockExecutorTrait>,
    txn_notifier: Arc<dyn TxnNotifier>,
    state_sync_notifier: Arc<dyn ConsensusNotificationSender>,
    write_mutex: AsyncMutex<LogicalTime>,
    txn_filter_config: Arc<BlockTransactionFilterConfig>,
    state: RwLock<Option<MutableState>>,
    enable_pre_commit: bool,
}

impl ExecutionProxy {
    pub fn new(
        executor: Arc<dyn BlockExecutorTrait>,
        txn_notifier: Arc<dyn TxnNotifier>,
        state_sync_notifier: Arc<dyn ConsensusNotificationSender>,
        txn_filter_config: BlockTransactionFilterConfig,
        enable_pre_commit: bool,
    ) -> Self {
        Self {
            executor,
            txn_notifier,
            state_sync_notifier,
            write_mutex: AsyncMutex::new(LogicalTime::new(0, 0)),
            txn_filter_config: Arc::new(txn_filter_config),
            state: RwLock::new(None),
            enable_pre_commit,
        }
    }

    pub fn pipeline_builder(&self, commit_signer: Arc<ValidatorSigner>) -> PipelineBuilder {
        let MutableState {
            validators,
            payload_manager,
            transaction_shuffler,
            block_executor_onchain_config,
            transaction_deduper,
            is_randomness_enabled,
            is_decryption_enabled,
            consensus_onchain_config,
            persisted_auxiliary_info_version,
            network_sender,
            secret_share_config,
            consensus_publisher,
            enable_v2_observer_messages,
        } = self
            .state
            .read()
            .as_ref()
            .cloned()
            .expect("must be set within an epoch");

        let block_preparer = Arc::new(BlockPreparer::new(
            payload_manager.clone(),
            self.txn_filter_config.clone(),
            transaction_deduper.clone(),
            transaction_shuffler.clone(),
        ));
        PipelineBuilder::new(
            block_preparer,
            self.executor.clone(),
            validators,
            block_executor_onchain_config,
            is_randomness_enabled,
            is_decryption_enabled,
            commit_signer,
            self.state_sync_notifier.clone(),
            payload_manager,
            self.txn_notifier.clone(),
            self.enable_pre_commit,
            &consensus_onchain_config,
            persisted_auxiliary_info_version,
            network_sender,
            secret_share_config,
            consensus_publisher,
            enable_v2_observer_messages,
        )
    }
}

#[async_trait::async_trait]
impl StateComputer for ExecutionProxy {
    /// 在指定时长内尽力运行 state sync。
    ///
    /// 该调用会独占 logical time 锁，先释放 block executor 内存状态，再让 state sync 的 chunk executor
    /// 执行并提交 chunk。成功后更新 logical time 并 reset block executor，使后续 pipeline 从最新提交状态读取。
    async fn sync_for_duration(
        &self,
        duration: Duration,
    ) -> Result<LedgerInfoWithSignatures, StateSyncError> {
        // 获取 logical time 锁，防止 state sync 与 consensus 写路径同时推进存储。
        let mut latest_logical_time = self.write_mutex.lock().await;

        // state sync 前调用 `finish()`，释放 BlockExecutor 持有的内存 SMT，避免旧 speculative 状态泄漏。
        self.executor.finish();

        // failpoint 测试注入错误，覆盖上层同步失败路径。
        fail_point!("consensus::sync_for_duration", |_| {
            Err(anyhow::anyhow!("Injected error in sync_for_duration").into())
        });

        // 调用 state sync 执行指定时长的同步。这里由 ChunkExecutor 处理 chunk 并提交存储；
        // state sync 内部需要在被请求同步时重置自己的 cache，确保 chunk 执行后的内部状态与提交版本一致。
        let result = monitor!(
            "sync_for_duration",
            self.state_sync_notifier.sync_for_duration(duration).await
        );

        // 同步成功后更新 logical time，后续 pre-commit 检查会以这个 epoch/round 为边界。
        if let Ok(latest_synced_ledger_info) = &result {
            let ledger_info = latest_synced_ledger_info.ledger_info();
            let synced_logical_time = LogicalTime::new(ledger_info.epoch(), ledger_info.round());
            *latest_logical_time = synced_logical_time;
        }

        // state sync 后重置 BlockExecutor cache，保证下一次 block 执行读取最新 committed state。
        self.executor.reset()?;

        // 保留 state sync 原始错误语义，转换为 consensus 使用的 `StateSyncError`。
        result.map_err(|error| {
            let anyhow_error: anyhow::Error = error.into();
            anyhow_error.into()
        })
    }

    /// 同步到本地尚未存在的目标 commit。
    ///
    /// 该路径用于 consensus 收到本地缺失的 commit proof 时交给 state sync 追赶。若 logical time 已经不低于目标，
    /// 说明 pipeline 或其他同步路径已经推进到更高位置，可以直接返回。
    async fn sync_to_target(&self, target: LedgerInfoWithSignatures) -> Result<(), StateSyncError> {
        // 获取 logical time 锁，并计算目标 commit 的逻辑时间。
        let mut latest_logical_time = self.write_mutex.lock().await;
        let target_logical_time =
            LogicalTime::new(target.ledger_info().epoch(), target.ledger_info().round());

        // state sync 前释放 BlockExecutor 持有的内存 SMT，避免旧 speculative 状态跨同步边界存活。
        self.executor.finish();

        // pipeline 已经提交到不低于目标 logical time，无需再次同步。
        if *latest_logical_time >= target_logical_time {
            warn!(
                "State sync target {:?} is lower than already committed logical time {:?}",
                target_logical_time, *latest_logical_time
            );
            return Ok(());
        }

        // 通知 QuorumStore 系统中最新已知 commit timestamp，使 batch expiration 可以按该时间清理。
        // recovery 路径或 epoch stop/start 之间可能没有当前 epoch state，此时跳过通知。
        if let Some(inner) = self.state.read().as_ref() {
            let block_timestamp = target.commit_info().timestamp_usecs();
            inner
                .payload_manager
                .notify_commit(block_timestamp, Vec::new());
        }

        // failpoint 测试注入错误，覆盖上层同步失败路径。
        fail_point!("consensus::sync_to_target", |_| {
            Err(anyhow::anyhow!("Injected error in sync_to_target").into())
        });

        // 调用 state sync 同步到目标 commit。ChunkExecutor 会执行并提交 chunk；
        // state sync 负责在同步请求边界重置自己的 cache，确保 chunk 状态与提交版本一致。
        let result = monitor!(
            "sync_to_target",
            self.state_sync_notifier.sync_to_target(target).await
        );

        // 同步调用返回后推进 logical time；即使 state sync 返回错误，上层也会按错误路径处理，不能让旧 pipeline 继续写入。
        *latest_logical_time = target_logical_time;

        // 重置 BlockExecutor cache，保证下一次执行从 state sync 后的 committed state 开始。
        self.executor.reset()?;

        // 保留 state sync 原始错误语义，转换为 consensus 使用的 `StateSyncError`。
        result.map_err(|error| {
            let anyhow_error: anyhow::Error = error.into();
            anyhow_error.into()
        })
    }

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
    ) {
        *self.state.write() = Some(MutableState {
            validators: epoch_state
                .verifier
                .get_ordered_account_addresses_iter()
                .collect::<Vec<_>>()
                .into(),
            payload_manager,
            transaction_shuffler,
            block_executor_onchain_config,
            transaction_deduper,
            is_randomness_enabled: randomness_enabled,
            is_decryption_enabled: decryption_enabled,
            consensus_onchain_config,
            persisted_auxiliary_info_version,
            network_sender,
            secret_share_config,
            consensus_publisher,
            enable_v2_observer_messages,
        });
    }

    // 清理 epoch 专属状态。下一次 `new_epoch()` 之前，预期只可能发生 `sync_to_target()` 这类恢复/追赶调用。
    fn end_epoch(&self) {
        self.state.write().take();
    }
}
