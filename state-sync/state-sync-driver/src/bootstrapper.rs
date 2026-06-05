// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    driver::DriverConfiguration,
    error::Error,
    logging::{LogEntry, LogSchema},
    metadata_storage::MetadataStorageInterface,
    metrics,
    metrics::ExecutingComponent,
    storage_synchronizer::{NotificationMetadata, StorageSynchronizerInterface},
    utils,
    utils::{OutputFallbackHandler, SpeculativeStreamState, PENDING_DATA_LOG_FREQ_SECS},
};
use aptos_config::config::BootstrappingMode;
use aptos_data_client::global_summary::GlobalDataSummary;
use aptos_data_streaming_service::{
    data_notification::{DataNotification, DataPayload, NotificationId},
    data_stream::DataStreamListener,
    streaming_client::{DataStreamingClient, NotificationAndFeedback, NotificationFeedback},
};
use aptos_logger::{prelude::*, sample::SampleRate};
use aptos_storage_interface::DbReader;
use aptos_types::{
    epoch_change::Verifier,
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_value::StateValueChunkWithProof,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
    waypoint::Waypoint,
};
use futures::channel::oneshot;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

// bootstrapper 日志与 genesis 版本常量。
const BOOTSTRAPPER_LOG_INTERVAL_SECS: u64 = 3;
pub const GENESIS_TRANSACTION_VERSION: u64 = 0; // genesis 交易的固定版本。

/// bootstrap 期间已经验证过的 epoch state 和 epoch ending ledger info。
///
/// 该结构只保存在内存中，用于把从网络获取的 epoch change proof 串成可信链，并确认本节点配置的
/// waypoint 可以被其中某个 ledger info 验证。它不直接写存储；真正落库发生在 storage synchronizer
/// 执行或 apply chunk 时。
#[derive(Clone)]
pub(crate) struct VerifiedEpochStates {
    // 是否已经从网络拉取过新的 epoch ending ledger info。
    fetched_epoch_ending_ledger_infos: bool,

    // 当前已获取并验证的最高 epoch ending version。
    highest_fetched_epoch_ending_version: Version,

    // 节点当前信任的最新 epoch state，用于验证下一个 epoch ending ledger info。
    latest_epoch_state: EpochState,

    // 从网络获取的 epoch ending ledger info，按版本排序，便于找下一个 epoch 边界。
    new_epoch_ending_ledger_infos: BTreeMap<Version, LedgerInfoWithSignatures>,

    // 是否已经用可信 ledger info 验证过 waypoint。
    verified_waypoint: bool,
}

impl VerifiedEpochStates {
    pub fn new(latest_epoch_state: EpochState) -> Self {
        Self {
            fetched_epoch_ending_ledger_infos: false,
            highest_fetched_epoch_ending_version: 0,
            latest_epoch_state,
            new_epoch_ending_ledger_infos: BTreeMap::new(),
            verified_waypoint: false,
        }
    }

    /// 如果已经尝试从网络获取新的 epoch ending ledger info，返回 true。
    pub fn fetched_epoch_ending_ledger_infos(&self) -> bool {
        self.fetched_epoch_ending_ledger_infos
    }

    /// 标记已经获取过 epoch ending ledger info。
    pub fn set_fetched_epoch_ending_ledger_infos(&mut self) {
        self.fetched_epoch_ending_ledger_infos = true;
    }

    /// 如果节点已经验证 waypoint，返回 true。
    pub fn verified_waypoint(&self) -> bool {
        self.verified_waypoint
    }

    /// 标记 waypoint 已验证。
    pub fn set_verified_waypoint(&mut self, waypoint_version: Version) {
        info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
            "The waypoint has been verified! Waypoint version: {:?}.",
            waypoint_version
        )));

        self.verified_waypoint = true;
    }

    /// 验证给定 epoch ending ledger info，并推进本地可信 epoch state。
    ///
    /// 输入必须是 epoch ending ledger info；验证成功后会把 `next_epoch_state` 作为新的信任根，
    /// 记录该 ledger info，并尝试用它验证 waypoint。验证失败会终止当前 stream。
    pub fn update_verified_epoch_states(
        &mut self,
        epoch_ending_ledger_info: &LedgerInfoWithSignatures,
        waypoint: &Waypoint,
    ) -> Result<(), Error> {
        // 使用当前可信 epoch state 验证 ledger info 签名和 epoch 关系。
        self.latest_epoch_state
            .verify(epoch_ending_ledger_info)
            .map_err(|error| {
                Error::VerificationError(format!("Ledger info failed verification: {:?}", error))
            })?;

        // epoch ending ledger info 必须携带下一个 epoch state，作为后续验证的新信任根。
        if let Some(next_epoch_state) = epoch_ending_ledger_info.ledger_info().next_epoch_state() {
            self.highest_fetched_epoch_ending_version =
                epoch_ending_ledger_info.ledger_info().version();
            self.latest_epoch_state = next_epoch_state.clone();
            self.insert_new_epoch_ending_ledger_info(epoch_ending_ledger_info.clone())?;

            trace!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                "Updated the latest epoch state to epoch: {:?}",
                self.latest_epoch_state.epoch
            )));
        } else {
            return Err(Error::VerificationError(
                "The ledger info was not epoch ending!".into(),
            ));
        }

        // 若该 ledger info 对应 waypoint 版本，则验证 waypoint。
        self.verify_waypoint(epoch_ending_ledger_info, waypoint)
    }

    /// 尝试用新的 epoch ending ledger info 验证 waypoint。
    ///
    /// 如果 ledger info 版本已经超过 waypoint 但仍未验证成功，说明网络提供的 epoch 链跳过了本地
    /// 信任锚点，节点不能安全继续，因此直接 panic 阻止启动。
    fn verify_waypoint(
        &mut self,
        epoch_ending_ledger_info: &LedgerInfoWithSignatures,
        waypoint: &Waypoint,
    ) -> Result<(), Error> {
        if !self.verified_waypoint {
            // 读取 waypoint 和 ledger info 版本，用于判断是否命中信任锚点。
            let waypoint_version = waypoint.version();
            let ledger_info = epoch_ending_ledger_info.ledger_info();
            let ledger_info_version = ledger_info.version();

            // ledger info 版本超过 waypoint 但尚未验证，表示已经错过信任锚点。
            if ledger_info_version > waypoint_version {
                panic!(
                    "Failed to verify the waypoint: ledger info version is too high! Waypoint version: {:?}, ledger info version: {:?}",
                    waypoint_version, ledger_info_version
                );
            }

            // 命中 waypoint 版本时执行实际 waypoint 验证。
            if ledger_info_version == waypoint_version {
                match waypoint.verify(ledger_info) {
                    Ok(()) => self.set_verified_waypoint(waypoint_version),
                    Err(error) => {
                        panic!(
                            "Failed to verify the waypoint: {:?}! Waypoint: {:?}, given ledger info: {:?}",
                            error, waypoint, ledger_info
                        );
                    },
                }
            }
        }

        Ok(())
    }

    /// 把 epoch ending ledger info 加入按版本索引的缓存。
    ///
    /// 同一版本重复出现表示 peer 数据不一致或 stream 重复交付，直接返回错误，避免 bootstrap 后续
    /// 使用不确定的 epoch 边界。
    fn insert_new_epoch_ending_ledger_info(
        &mut self,
        epoch_ending_ledger_info: LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        let ledger_info = epoch_ending_ledger_info.ledger_info();
        info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
            "Adding a new epoch to the epoch ending ledger infos. Epoch: {:?}, Version: {:?}, Ends epoch: {:?}, Waypoint: {:?}",
            ledger_info.epoch(), ledger_info.version(), ledger_info.ends_epoch(), Waypoint::new_epoch_boundary(ledger_info),
        )));

        // 写入版本到 ledger info 的映射；`BTreeMap` 保持版本顺序。
        let version = ledger_info.version();
        if let Some(epoch_ending_ledger_info) = self
            .new_epoch_ending_ledger_infos
            .insert(version, epoch_ending_ledger_info)
        {
            Err(Error::UnexpectedError(format!(
                "Duplicate epoch ending ledger info found!\
                 Version: {:?}, \
                 ledger info: {:?}",
                version, epoch_ending_ledger_info,
            )))
        } else {
            Ok(())
        }
    }

    /// 返回当前缓存的全部 epoch ending ledger info，按版本升序。
    pub fn all_epoch_ending_ledger_infos(&self) -> Vec<LedgerInfoWithSignatures> {
        self.new_epoch_ending_ledger_infos
            .values()
            .cloned()
            .collect()
    }

    /// 返回指定版本对应的 epoch ending ledger info。
    pub fn get_epoch_ending_ledger_info(
        &self,
        version: Version,
    ) -> Option<LedgerInfoWithSignatures> {
        self.new_epoch_ending_ledger_infos.get(&version).cloned()
    }

    /// 返回已经从网络获取到的最高版本 ledger info。
    pub fn get_highest_known_ledger_info(&self) -> Result<Option<LedgerInfoWithSignatures>, Error> {
        let highest_known_ledger_info = if !self.new_epoch_ending_ledger_infos.is_empty() {
            let highest_fetched_ledger_info = self
                .get_epoch_ending_ledger_info(self.highest_fetched_epoch_ending_version)
                .ok_or_else(|| {
                    Error::UnexpectedError(format!(
                        "The highest known ledger info for version: {:?} was not found!",
                        self.highest_fetched_epoch_ending_version
                    ))
                })?;
            Some(highest_fetched_ledger_info)
        } else {
            None
        };
        Ok(highest_known_ledger_info)
    }

    /// 返回严格大于给定版本的下一个 epoch ending version。
    pub fn next_epoch_ending_version(&self, version: Version) -> Option<Version> {
        // `BTreeMap` 会按 key 升序迭代，也就是按 version 升序查找。
        for (epoch_ending_version, _) in self.new_epoch_ending_ledger_infos.iter() {
            if *epoch_ending_version > version {
                return Some(*epoch_ending_version);
            }
        }
        None
    }
}

/// state value snapshot 同步的临时状态。
///
/// fast sync 会先获取目标版本的 transaction output proof，再按 state value index 下载状态值。
/// 该结构记录目标 ledger info、目标 output proof 和下一个要交给 storage synchronizer 的 state index。
pub(crate) struct StateValueSyncer {
    // state snapshot receiver 是否已经初始化。
    initialized_state_snapshot_receiver: bool,

    // 正在同步的目标版本对应的 epoch ending ledger info。
    ledger_info_to_sync: Option<LedgerInfoWithSignatures>,

    // 下一个要处理的 state value index；它之前的 state values 已经发送给 storage synchronizer。
    next_state_index_to_process: u64,

    // 目标版本的 transaction output、transaction info 和 proof。
    transaction_output_to_sync: Option<TransactionOutputListWithProofV2>,
}

impl StateValueSyncer {
    pub fn new() -> Self {
        Self {
            initialized_state_snapshot_receiver: false,
            ledger_info_to_sync: None,
            next_state_index_to_process: 0,
            transaction_output_to_sync: None,
        }
    }

    /// 设置 fast sync 的目标 ledger info。
    pub fn set_ledger_info_to_sync(&mut self, ledger_info_to_sync: LedgerInfoWithSignatures) {
        self.ledger_info_to_sync = Some(ledger_info_to_sync);
    }

    /// 设置目标版本的 transaction output proof。
    pub fn set_transaction_output_to_sync(
        &mut self,
        transaction_output_to_sync: TransactionOutputListWithProofV2,
    ) {
        self.transaction_output_to_sync = Some(transaction_output_to_sync);
    }

    /// 更新下一条待处理 state value 的 index。
    pub fn update_next_state_index_to_process(&mut self, next_state_index_to_process: u64) {
        self.next_state_index_to_process = next_state_index_to_process;
    }
}

/// 管理节点初始 bootstrap 的组件。
///
/// bootstrapper 在节点进入连续同步或 consensus 接管前建立可信状态基线。不同模式会选择从 genesis
/// 执行交易、应用 outputs，或下载 state snapshot。bootstrap 完成前，driver 不应假定本地存储已经
/// 可供 consensus/observer 执行。
pub struct Bootstrapper<MetadataStorage, StorageSyncer, StreamingClient> {
    // 当前活跃 data stream；reset 时会向 streaming service 反馈并清空。
    active_data_stream: Option<DataStreamListener>,

    // 用于通知 `block_until_initialized()` 等等待方 bootstrap 完成的 oneshot sender。
    bootstrap_notifier_channel: Option<oneshot::Sender<Result<(), Error>>>,

    // bootstrap 是否已经完成。
    bootstrapped: bool,

    // driver 配置快照。
    driver_configuration: DriverConfiguration,

    // 持久化 snapshot 同步进度等 metadata 的存储接口。
    metadata_storage: MetadataStorage,

    // 执行交易失败时切换到 outputs 同步的回退控制器。
    output_fallback_handler: OutputFallbackHandler,

    // 当前 transaction/output stream 的推测状态。
    speculative_stream_state: Option<SpeculativeStreamState>,

    // state snapshot 模式下的状态值同步状态。
    state_value_syncer: StateValueSyncer,

    // 用于创建和终止网络 data stream 的客户端。
    streaming_client: StreamingClient,

    // 只读存储接口，用于读取本地版本、ledger info 和 epoch state。
    storage: Arc<dyn DbReader>,

    // 把验证后的数据写入本地存储的同步器。
    storage_synchronizer: StorageSyncer,

    // 内存中已验证的 epoch state 与 epoch ending ledger info。
    verified_epoch_states: VerifiedEpochStates,
}

impl<
        MetadataStorage: MetadataStorageInterface + Clone,
        StorageSyncer: StorageSynchronizerInterface + Clone,
        StreamingClient: DataStreamingClient + Clone,
    > Bootstrapper<MetadataStorage, StorageSyncer, StreamingClient>
{
    pub fn new(
        driver_configuration: DriverConfiguration,
        metadata_storage: MetadataStorage,
        output_fallback_handler: OutputFallbackHandler,
        streaming_client: StreamingClient,
        storage: Arc<dyn DbReader>,
        storage_synchronizer: StorageSyncer,
    ) -> Self {
        // 从本地存储加载当前可信 epoch state，作为验证网络 ledger info 的初始信任根。
        let latest_epoch_state = utils::fetch_latest_epoch_state(storage.clone())
            .expect("Unable to fetch latest epoch state!");
        let verified_epoch_states = VerifiedEpochStates::new(latest_epoch_state);

        Self {
            state_value_syncer: StateValueSyncer::new(),
            active_data_stream: None,
            bootstrap_notifier_channel: None,
            bootstrapped: false,
            driver_configuration,
            metadata_storage,
            output_fallback_handler,
            speculative_stream_state: None,
            streaming_client,
            storage,
            storage_synchronizer,
            verified_epoch_states,
        }
    }

    /// 返回节点配置的 bootstrap 模式。
    fn get_bootstrapping_mode(&self) -> BootstrappingMode {
        self.driver_configuration.config.bootstrapping_mode
    }

    /// 如果节点已经完成 bootstrap，返回 true。
    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrapped
    }

    /// 标记 bootstrap 完成，并通知等待者。
    ///
    /// 完成后会 reset active stream，并调用 `finish_chunk_executor()` 释放 executor 中 bootstrap 阶段
    /// 的内存缓存；之后 continuous syncer 或 consensus/observer 才能接管。
    pub async fn bootstrapping_complete(&mut self) -> Result<(), Error> {
        info!(LogSchema::new(LogEntry::Bootstrapper)
            .message("The node has successfully bootstrapped!"));
        self.bootstrapped = true;
        self.notify_listeners_if_bootstrapped().await
    }

    /// 订阅 bootstrap 完成通知。
    ///
    /// 当前只允许一个等待者；如果 bootstrap 已经完成，该函数会立即通过 channel 返回成功。
    pub async fn subscribe_to_bootstrap_notifications(
        &mut self,
        bootstrap_notifier_channel: oneshot::Sender<Result<(), Error>>,
    ) -> Result<(), Error> {
        if self.bootstrap_notifier_channel.is_some() {
            return Err(Error::UnexpectedError(
                "Only one boostrap subscriber is supported at a time!".into(),
            ));
        }

        self.bootstrap_notifier_channel = Some(bootstrap_notifier_channel);
        self.notify_listeners_if_bootstrapped().await
    }

    /// 如果 bootstrap 已完成，则通知等待者并清理 bootstrap 状态。
    async fn notify_listeners_if_bootstrapped(&mut self) -> Result<(), Error> {
        if self.is_bootstrapped() {
            if let Some(notifier_channel) = self.bootstrap_notifier_channel.take() {
                if let Err(error) = notifier_channel.send(Ok(())) {
                    return Err(Error::CallbackSendFailed(format!(
                        "Bootstrap notification error: {:?}",
                        error
                    )));
                }
            }
            self.reset_active_stream(None).await?;
            self.storage_synchronizer.finish_chunk_executor(); // bootstrapper 已完成，释放执行器状态。
        }

        Ok(())
    }

    /// 推动 bootstrap 前进一步。
    ///
    /// 与 continuous syncer 类似：先消费活跃 stream，再等待 storage synchronizer drain，最后才创建
    /// 新 stream。这样避免 state snapshot、交易执行和新的网络请求交错。
    pub async fn drive_progress(
        &mut self,
        global_data_summary: &GlobalDataSummary,
    ) -> Result<(), Error> {
        if self.is_bootstrapped() {
            return Err(Error::AlreadyBootstrapped(
                "The bootstrapper should not attempt to make progress!".into(),
            ));
        }

        if self.active_data_stream.is_some() {
            // 已有活跃 stream，继续处理其通知。
            self.process_active_stream_notifications().await?;
        } else if self.storage_synchronizer.pending_storage_data() {
            // 等待 synchronizer pipeline 处理完已提交的数据块。
            sample!(
                SampleRate::Duration(Duration::from_secs(PENDING_DATA_LOG_FREQ_SECS)),
                info!("Waiting for the storage synchronizer to handle pending data!")
            );
        } else {
            // 无活跃 stream 且本地 pipeline 已清空，可以创建新的数据流。
            self.initialize_active_data_stream(global_data_summary)
                .await?;
        }

        // 每轮结束后检查是否已经达到 bootstrap 完成条件。
        self.notify_listeners_if_bootstrapped().await
    }

    /// 如果仍需要获取 epoch ending ledger info 才能继续 bootstrap，返回 true。
    ///
    /// 在 waypoint 尚未验证或还没有从网络获取过 epoch 边界前，不能直接下载交易/状态数据。
    fn should_fetch_epoch_ending_ledger_infos(&self) -> bool {
        !self
            .verified_epoch_states
            .fetched_epoch_ending_ledger_infos()
            || !self.verified_epoch_states.verified_waypoint()
    }

    /// 初始化 bootstrap 阶段的活跃 data stream。
    ///
    /// 每次建流前都会 reset chunk executor，清除上一个 stream 的推测状态。函数会先拉取并验证
    /// epoch ending ledger info，再根据 bootstrap 模式选择 state snapshot 或交易/output 数据。
    async fn initialize_active_data_stream(
        &mut self,
        global_data_summary: &GlobalDataSummary,
    ) -> Result<(), Error> {
        // 清空 chunk executor 内存状态，避免旧 stream 的失败执行污染新 bootstrap 流程。
        self.storage_synchronizer.reset_chunk_executor()?;

        // bootstrap 总是先获取 epoch ending ledger info，以建立 waypoint 后的可信 epoch 链。
        if self.should_fetch_epoch_ending_ledger_infos() {
            return self
                .fetch_epoch_ending_ledger_infos(global_data_summary)
                .await;
        }

        // 读取本地最高同步版本和已知最高 ledger info。
        let highest_synced_version = utils::fetch_pre_committed_version(self.storage.clone())?;
        let highest_known_ledger_info = self.get_highest_known_ledger_info()?;
        let highest_known_ledger_version = highest_known_ledger_info.ledger_info().version();

        // 判断是否还需要下载数据。
        if self.get_bootstrapping_mode().is_fast_sync()
            && highest_synced_version == GENESIS_TRANSACTION_VERSION
            && highest_known_ledger_version == GENESIS_TRANSACTION_VERSION
        {
            // fast sync 且网络未广告更高 epoch 边界时，需要同步到 genesis。
            info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                "Fast syncing to genesis! Highest synced and advertised version is {}.",
                highest_synced_version
            )));
        } else if highest_synced_version >= highest_known_ledger_version {
            // 本地已达到最高已知版本，无需继续 bootstrap。
            info!(LogSchema::new(LogEntry::Bootstrapper)
                .message(&format!("Highest synced version {} is >= highest known ledger version {}, nothing needs to be done.",
                    highest_synced_version, highest_known_ledger_version)));
            return self.bootstrapping_complete().await;
        }

        sample!(
            SampleRate::Duration(Duration::from_secs(BOOTSTRAPPER_LOG_INTERVAL_SECS)),
            info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                "Highest synced version is {}, highest_known_ledger_info is {:?}, bootstrapping_mode is {:?}.",
                highest_synced_version, highest_known_ledger_info, self.get_bootstrapping_mode()))
            );
        );

        // 根据 bootstrap 模式选择 snapshot 或交易/output 同步。
        if self.get_bootstrapping_mode().is_fast_sync() {
            // fast sync 通过 state snapshot 建立初始状态。
            self.fetch_missing_state_snapshot_data(
                highest_synced_version,
                highest_known_ledger_info,
            )
            .await
        } else {
            // 非 fast sync 从 genesis 起执行交易或应用 outputs。
            self.fetch_missing_transaction_data(highest_synced_version, highest_known_ledger_info)
                .await
        }
    }

    /// 拉取缺失的 state snapshot 数据来完成 fast sync bootstrap。
    ///
    /// 新节点从 genesis 开始时会恢复或创建 snapshot sync；已有部分状态的节点只允许在落后版本数低于
    /// 配置阈值时跳过 snapshot，否则要求用户清空存储或切换同步模式。
    async fn fetch_missing_state_snapshot_data(
        &mut self,
        highest_synced_version: Version,
        highest_known_ledger_info: LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        if highest_synced_version == GENESIS_TRANSACTION_VERSION {
            // 新节点同步：先检查之前是否已有 snapshot sync 进度。
            if let Some(target) = self.metadata_storage.previous_snapshot_sync_target()? {
                if self.metadata_storage.is_snapshot_sync_complete(&target)? {
                    // snapshot sync 已标记完成，确认本地最高版本与目标一致。
                    if target.ledger_info().version() == GENESIS_TRANSACTION_VERSION {
                        info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                            "The fast sync to genesis is complete! Target: {:?}",
                            target
                        )));
                        self.bootstrapping_complete().await
                    } else {
                        Err(Error::UnexpectedError(format!(
                            "The snapshot sync for the target was marked as complete but \
                        the highest synced version is genesis! Something has gone wrong! \
                        Target snapshot sync: {:?}",
                            target
                        )))
                    }
                } else {
                    // 继续未完成的 snapshot sync。
                    self.fetch_missing_state_values(target, true).await
                }
            } else {
                // 尚未开始 snapshot sync，使用当前最高已知 ledger info 作为新目标。
                self.fetch_missing_state_values(highest_known_ledger_info, false)
                    .await
            }
        } else {
            // 节点已有部分状态；检查与最新 snapshot 的距离是否仍允许跳过 fast sync。
            let highest_known_ledger_version = highest_known_ledger_info.ledger_info().version();
            let num_versions_behind = highest_known_ledger_version
                .checked_sub(highest_synced_version)
                .ok_or_else(|| {
                    Error::IntegerOverflow("The number of versions behind has overflown!".into())
                })?;
            let max_num_versions_behind = self
                .driver_configuration
                .config
                .num_versions_to_skip_snapshot_sync;

            // 落后版本数低于阈值时，可以结束 bootstrap，由 continuous syncer 或 consensus 补齐。
            if num_versions_behind < max_num_versions_behind {
                info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                    "The node is only {} versions behind, will skip bootstrapping.",
                    num_versions_behind
                )));
                // 本地已经有初始状态。fullnode 后续由 continuous syncer 追最新；validator 则由
                // consensus 接管，并按需要发起 sync request。
                self.bootstrapping_complete().await
            } else {
                panic!("You are currently {:?} versions behind the latest snapshot version ({:?}). This is \
                        more than the maximum allowed for fast sync ({:?}). If you want to fast sync to the \
                        latest state, delete your storage and restart your node. Otherwise, if you want to \
                        sync all the missing data, use intelligent syncing mode!",
                       num_versions_behind, highest_known_ledger_version, max_num_versions_behind);
            }
        }
    }

    /// 从当前活跃 stream 拉取下一条 data notification。
    ///
    /// 连续超时过多会重置 stream，让下一轮 bootstrap 重新选择 peer/request。
    async fn fetch_next_data_notification(&mut self) -> Result<DataNotification, Error> {
        let max_stream_wait_time_ms = self.driver_configuration.config.max_stream_wait_time_ms;
        let max_num_stream_timeouts = self.driver_configuration.config.max_num_stream_timeouts;
        let result = utils::get_data_notification(
            max_stream_wait_time_ms,
            max_num_stream_timeouts,
            self.active_data_stream.as_mut(),
        )
        .await;
        if matches!(result, Err(Error::CriticalDataStreamTimeout(_))) {
            // stream 超时次数过多，终止当前 stream 并让下一轮重新建流。
            warn!("Resetting the currently active data stream due to too many timeouts!");
            self.reset_active_stream(None).await?;
        }
        result
    }

    /// 处理当前 active stream 中已可用的通知。
    ///
    /// 单轮处理数量受配置限制，避免 bootstrap 独占 driver 主循环。
    async fn process_active_stream_notifications(&mut self) -> Result<(), Error> {
        let state_sync_driver_config = &self.driver_configuration.config;
        for _ in 0..state_sync_driver_config.max_consecutive_stream_notifications {
            // 拉取一条通知，并根据 bootstrap 阶段期望的 payload 类型处理。
            let data_notification = self.fetch_next_data_notification().await?;
            match data_notification.data_payload {
                DataPayload::StateValuesWithProof(state_value_chunk_with_proof) => {
                    self.process_state_values_payload(
                        data_notification.notification_id,
                        state_value_chunk_with_proof,
                    )
                    .await?;
                },
                DataPayload::EpochEndingLedgerInfos(epoch_ending_ledger_infos) => {
                    self.process_epoch_ending_payload(
                        data_notification.notification_id,
                        epoch_ending_ledger_infos,
                    )
                    .await?;
                },
                DataPayload::TransactionsWithProof(transactions_with_proof) => {
                    let payload_start_version =
                        transactions_with_proof.get_first_transaction_version();
                    let notification_metadata = NotificationMetadata::new(
                        data_notification.creation_time,
                        data_notification.notification_id,
                    );
                    self.process_transaction_or_output_payload(
                        notification_metadata,
                        Some(transactions_with_proof),
                        None,
                        payload_start_version,
                    )
                    .await?;
                },
                DataPayload::TransactionOutputsWithProof(transaction_outputs_with_proof) => {
                    let payload_start_version =
                        transaction_outputs_with_proof.get_first_output_version();
                    let notification_metadata = NotificationMetadata::new(
                        data_notification.creation_time,
                        data_notification.notification_id,
                    );
                    self.process_transaction_or_output_payload(
                        notification_metadata,
                        None,
                        Some(transaction_outputs_with_proof),
                        payload_start_version,
                    )
                    .await?;
                },
                _ => {
                    return self
                        .handle_end_of_stream_or_invalid_payload(data_notification)
                        .await
                },
            }
        }

        Ok(())
    }

    /// 拉取 fast sync 所需的 state values。
    ///
    /// 在真正下载状态值之前，必须先获取目标版本的 transaction output proof，用其中的 state
    /// checkpoint hash 校验 snapshot root。已有进度恢复时会重叠最后一个 state value，满足
    /// snapshot receiver 的持久化限制。
    async fn fetch_missing_state_values(
        &mut self,
        target_ledger_info: LedgerInfoWithSignatures,
        existing_snapshot_progress: bool,
    ) -> Result<(), Error> {
        // 初始化目标 ledger info；一旦 snapshot sync 开始，目标不能变化，否则进度元数据失效。
        if let Some(ledger_info_to_sync) = &self.state_value_syncer.ledger_info_to_sync {
            if ledger_info_to_sync != &target_ledger_info {
                return Err(Error::UnexpectedError(format!(
                    "Mismatch in ledger info to sync! Given target: {:?}, stored target: {:?}",
                    target_ledger_info, ledger_info_to_sync
                )));
            }
        } else {
            info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                "Setting the target ledger info for fast sync! Target: {:?}",
                target_ledger_info
            )));

            self.state_value_syncer
                .set_ledger_info_to_sync(target_ledger_info.clone());
        }

        // 根据当前阶段拉取缺失数据：先拉目标 transaction output，再拉 state values。
        let target_ledger_info_version = target_ledger_info.ledger_info().version();
        let data_stream = if self.state_value_syncer.transaction_output_to_sync.is_none() {
            // 先拉取目标版本的 transaction output proof，用来获得 state checkpoint hash。
            self.streaming_client
                .get_all_transaction_outputs(
                    target_ledger_info_version,
                    target_ledger_info_version,
                    target_ledger_info_version,
                )
                .await?
        } else {
            // 确定下一次要拉取的 state value index。
            let next_state_index_to_process = if existing_snapshot_progress {
                // snapshot receiver 重启后必须重新写入最后持久化的 index，这是 sibling freezing
                // 以内存状态维护的限制。因此每次重建 stream 都让新 chunk 与上一轮重叠一项。
                self
                    .metadata_storage
                    .get_last_persisted_state_value_index(&target_ledger_info)
                    .map_err(|error| {
                        Error::StorageError(format!(
                            "Failed to get the last persisted state value index at version {:?}! Error: {:?}",
                            target_ledger_info_version, error
                        ))
                    })?
            } else {
                0 // 新 snapshot sync 必须从 index 0 开始。
            };

            // 拉取缺失的 state values。
            self.state_value_syncer
                .update_next_state_index_to_process(next_state_index_to_process);
            self.streaming_client
                .get_all_state_values(
                    target_ledger_info_version,
                    Some(next_state_index_to_process),
                )
                .await?
        };
        self.active_data_stream = Some(data_stream);

        Ok(())
    }

    /// 拉取从本地版本到下一个 epoch 边界之间缺失的交易或输出数据。
    ///
    /// 非 fast-sync bootstrap 从 genesis 起补齐交易历史。每次只同步到下一个已验证 epoch ending
    /// version，确保 proof ledger info 已经在 `VerifiedEpochStates` 中建立信任链。
    async fn fetch_missing_transaction_data(
        &mut self,
        highest_synced_version: Version,
        highest_known_ledger_info: LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        let highest_known_ledger_version = highest_known_ledger_info.ledger_info().version();
        let next_version = highest_synced_version.checked_add(1).ok_or_else(|| {
            Error::IntegerOverflow("The next output version has overflown!".into())
        })?;
        let end_version = self
            .verified_epoch_states
            .next_epoch_ending_version(highest_synced_version)
            .ok_or_else(|| {
                Error::UnexpectedError("No higher epoch ending version known!".into())
            })?;
        let data_stream = match self.get_bootstrapping_mode() {
            BootstrappingMode::ApplyTransactionOutputsFromGenesis => {
                self.streaming_client
                    .get_all_transaction_outputs(
                        next_version,
                        end_version,
                        highest_known_ledger_version,
                    )
                    .await?
            },
            BootstrappingMode::ExecuteTransactionsFromGenesis => {
                self.streaming_client
                    .get_all_transactions(
                        next_version,
                        end_version,
                        highest_known_ledger_version,
                        false,
                    )
                    .await?
            },
            BootstrappingMode::ExecuteOrApplyFromGenesis => {
                if self.output_fallback_handler.in_fallback_mode() {
                    metrics::set_gauge(
                        &metrics::DRIVER_FALLBACK_MODE,
                        ExecutingComponent::Bootstrapper.get_label(),
                        1,
                    );
                    self.streaming_client
                        .get_all_transaction_outputs(
                            next_version,
                            end_version,
                            highest_known_ledger_version,
                        )
                        .await?
                } else {
                    metrics::set_gauge(
                        &metrics::DRIVER_FALLBACK_MODE,
                        ExecutingComponent::Bootstrapper.get_label(),
                        0,
                    );
                    self.streaming_client
                        .get_all_transactions_or_outputs(
                            next_version,
                            end_version,
                            highest_known_ledger_version,
                            false,
                        )
                        .await?
                }
            },
            bootstrapping_mode => {
                unreachable!("Bootstrapping mode not supported: {:?}", bootstrapping_mode)
            },
        };
        self.speculative_stream_state = Some(SpeculativeStreamState::new(
            utils::fetch_latest_epoch_state(self.storage.clone())?,
            Some(highest_known_ledger_info),
            highest_synced_version,
        ));
        self.active_data_stream = Some(data_stream);

        Ok(())
    }

    /// 拉取从本地 epoch 到网络可见最高 epoch 的全部 epoch ending ledger info。
    ///
    /// 该阶段负责建立 waypoint 之后的 epoch 信任链；只有 waypoint 可满足且 epoch proof 验证通过，
    /// bootstrapper 才会继续请求交易、输出或状态值。
    async fn fetch_epoch_ending_ledger_infos(
        &mut self,
        global_data_summary: &GlobalDataSummary,
    ) -> Result<(), Error> {
        // 先确认网络广告的数据足以覆盖本地 waypoint。
        self.verify_waypoint_is_satisfiable(global_data_summary)?;

        // 获取网络广告的最高已结束 epoch。
        let highest_advertised_epoch_end = global_data_summary
            .advertised_data
            .highest_epoch_ending_ledger_info()
            .ok_or_else(|| {
                Error::AdvertisedDataError(
                    "No highest advertised epoch end found in the network!".into(),
                )
            })?;

        // 获取本地当前已知的最高 epoch 结束边界。
        let highest_known_ledger_info = self.get_highest_known_ledger_info()?;
        let highest_known_ledger_info = highest_known_ledger_info.ledger_info();
        let highest_local_epoch_end = if highest_known_ledger_info.ends_epoch() {
            highest_known_ledger_info.epoch()
        } else if highest_known_ledger_info.epoch() > 0 {
            highest_known_ledger_info
                .epoch()
                .checked_sub(1)
                .ok_or_else(|| {
                    Error::IntegerOverflow("The highest local epoch end has overflown!".into())
                })?
        } else {
            unreachable!("Genesis should always end the first epoch!");
        };

        // 如果网络有更高 epoch 边界，则从下一个 epoch end 开始拉取。
        if highest_local_epoch_end < highest_advertised_epoch_end {
            info!(LogSchema::new(LogEntry::Bootstrapper).message(&format!(
                "Found higher epoch ending ledger infos in the network! Local: {:?}, advertised: {:?}",
                   highest_local_epoch_end, highest_advertised_epoch_end
            )));
            let next_epoch_end = highest_local_epoch_end.checked_add(1).ok_or_else(|| {
                Error::IntegerOverflow("The next epoch end has overflown!".into())
            })?;
            let epoch_ending_stream = self
                .streaming_client
                .get_all_epoch_ending_ledger_infos(next_epoch_end)
                .await?;
            self.active_data_stream = Some(epoch_ending_stream);
        } else if self.verified_epoch_states.verified_waypoint() {
            info!(LogSchema::new(LogEntry::Bootstrapper).message(
                "No new epoch ending ledger infos to fetch! All peers are in the same epoch!"
            ));
            self.verified_epoch_states
                .set_fetched_epoch_ending_ledger_infos();
        } else {
            return Err(Error::AdvertisedDataError(format!(
                "Our waypoint is unverified, but there's no higher epoch ending ledger infos \
                advertised! Highest local epoch end: {:?}, highest advertised epoch end: {:?}",
                highest_local_epoch_end, highest_advertised_epoch_end
            )));
        };

        Ok(())
    }

    /// 验证当前连接 peer 广告的数据足以满足本节点 waypoint。
    ///
    /// 如果本地存储已经同步到 waypoint 之后，直接标记已验证；否则必须看到网络广告的最高
    /// ledger info 版本不低于 waypoint。
    fn verify_waypoint_is_satisfiable(
        &mut self,
        global_data_summary: &GlobalDataSummary,
    ) -> Result<(), Error> {
        // 本地 latest ledger info 已经覆盖 waypoint 时，无需依赖网络广告。
        let latest_ledger_info = utils::fetch_latest_synced_ledger_info(self.storage.clone())?;
        let waypoint_version = self.driver_configuration.waypoint.version();
        if latest_ledger_info.ledger_info().version() >= waypoint_version {
            self.verified_epoch_states
                .set_verified_waypoint(waypoint_version);
            return Ok(());
        }

        // 读取网络广告的最高 synced ledger info。
        let highest_advertised_ledger_info = global_data_summary
            .advertised_data
            .highest_synced_ledger_info()
            .ok_or_else(|| {
                Error::UnsatisfiableWaypoint(
                    "Unable to check waypoint satisfiability! No highest advertised ledger info found in the network!".into(),
                )
            })?;
        let highest_advertised_version = highest_advertised_ledger_info.ledger_info().version();

        // 网络最高版本必须不低于 waypoint，否则无法建立信任链。
        if highest_advertised_version < waypoint_version {
            Err(Error::UnsatisfiableWaypoint(
                format!(
                    "The waypoint is not satisfiable! No advertised version higher than our waypoint! Highest version: {:?}, waypoint version: {:?}.",
                    highest_advertised_version, waypoint_version
                )
            ))
        } else {
            Ok(())
        }
    }

    /// 校验 state value chunk 的起止 index。
    ///
    /// chunk 必须从 `next_state_index_to_process` 开始，并且 `raw_values` 数量必须与
    /// `[first_index, last_index]` 闭区间一致；不匹配会终止 stream。
    async fn verify_states_values_indices(
        &mut self,
        notification_id: NotificationId,
        state_value_chunk_with_proof: &StateValueChunkWithProof,
    ) -> Result<(), Error> {
        // 校验 chunk 起始 index。
        let expected_start_index = self.state_value_syncer.next_state_index_to_process;
        if expected_start_index != state_value_chunk_with_proof.first_index {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::VerificationError(format!(
                "The start index of the state values was invalid! Expected: {:?}, received: {:?}",
                expected_start_index, state_value_chunk_with_proof.first_index
            )));
        }

        // 校验闭区间长度和实际 state value 数量。
        let expected_num_state_values = state_value_chunk_with_proof
            .last_index
            .checked_sub(state_value_chunk_with_proof.first_index)
            .and_then(|version| version.checked_add(1)) // expected_num_state_values = last_index - first_index + 1
            .ok_or_else(|| {
                Error::IntegerOverflow("The expected number of state values has overflown!".into())
            })?;
        let num_state_values = state_value_chunk_with_proof.raw_values.len() as u64;
        if expected_num_state_values != num_state_values {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::VerificationError(format!(
                "The expected number of state values was invalid! Expected: {:?}, received: {:?}",
                expected_num_state_values, num_state_values,
            )));
        }

        Ok(())
    }

    /// 处理单个带证明的 state value chunk。
    ///
    /// 该路径只允许 fast sync state snapshot 阶段使用。首次收到 state values 时会初始化
    /// state snapshot receiver；之后校验 index、root hash，再把 chunk 交给 storage synchronizer。
    async fn process_state_values_payload(
        &mut self,
        notification_id: NotificationId,
        state_value_chunk_with_proof: StateValueChunkWithProof,
    ) -> Result<(), Error> {
        // 当前阶段必须正在进行 fast sync，且已经完成 epoch proof 和目标 output proof 获取。
        let bootstrapping_mode = self.get_bootstrapping_mode();
        if self.should_fetch_epoch_ending_ledger_infos() || !bootstrapping_mode.is_fast_sync() {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::InvalidPayload(
                "Received an unexpected state values payload!".into(),
            ));
        }

        // 读取 fast sync 的目标 ledger info 和目标 transaction output proof。
        let ledger_info_to_sync = self.get_ledger_info_to_sync()?;
        let transaction_output_to_sync = self.get_transaction_output_to_sync()?;

        // 首次处理 state values 时初始化 snapshot receiver。
        if !self.state_value_syncer.initialized_state_snapshot_receiver {
            // 组装目标版本所需的已验证 epoch change proofs。
            let version_to_sync = ledger_info_to_sync.ledger_info().version();
            let epoch_change_proofs = if version_to_sync == GENESIS_TRANSACTION_VERSION {
                vec![ledger_info_to_sync.clone()] // 同步到 genesis。
            } else {
                self.verified_epoch_states.all_epoch_ending_ledger_infos() // 同步到 genesis 之后。
            };

            // 启动 snapshot receiver，让 storage synchronizer 接收后续 state value chunks。
            let _join_handle = self.storage_synchronizer.initialize_state_synchronizer(
                epoch_change_proofs,
                ledger_info_to_sync,
                transaction_output_to_sync.clone(),
            )?;
            self.state_value_syncer.initialized_state_snapshot_receiver = true;
        }

        // 校验 state value chunk 的 index 边界。
        self.verify_states_values_indices(notification_id, &state_value_chunk_with_proof)
            .await?;

        // 校验 chunk root hash 是否等于目标 transaction info 中的 state checkpoint hash。
        let first_transaction_info = transaction_output_to_sync
            .get_output_list_with_proof()
            .proof
            .transaction_infos
            .first()
            .ok_or_else(|| {
                Error::UnexpectedError("Target transaction info does not exist!".into())
            })?;
        let expected_root_hash = first_transaction_info
            .ensure_state_checkpoint_hash()
            .map_err(|error| {
                Error::UnexpectedError(format!("State checkpoint must exist! Error: {:?}", error))
            })?;
        if state_value_chunk_with_proof.root_hash != expected_root_hash {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::VerificationError(format!(
                "The states chunk with proof root hash: {:?} didn't match the expected hash: {:?}!",
                state_value_chunk_with_proof.root_hash, expected_root_hash,
            )));
        }

        // 把 state value chunk 交给 storage synchronizer 保存。
        let last_state_value_index = state_value_chunk_with_proof.last_index;
        if let Err(error) = self
            .storage_synchronizer
            .save_state_values(notification_id, state_value_chunk_with_proof)
            .await
        {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::InvalidPayload(format!(
                "The states chunk with proof was invalid! Error: {:?}",
                error,
            )));
        }

        // 推进下一条待处理 state value index。
        self.state_value_syncer.next_state_index_to_process =
            last_state_value_index.checked_add(1).ok_or_else(|| {
                Error::IntegerOverflow(
                    "The next state value index to process has overflown!".into(),
                )
            })?;

        Ok(())
    }

    /// 处理单个 epoch ending ledger info payload。
    ///
    /// 该 payload 只在 bootstrap 建立 epoch 信任链阶段合法；空 payload 或证明失败都会终止 stream。
    async fn process_epoch_ending_payload(
        &mut self,
        notification_id: NotificationId,
        epoch_ending_ledger_infos: Vec<LedgerInfoWithSignatures>,
    ) -> Result<(), Error> {
        // 当前必须仍处于获取 epoch ending ledger info 的阶段。
        if !self.should_fetch_epoch_ending_ledger_infos() {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::InvalidPayload(
                "Received an unexpected epoch ending payload!".into(),
            ));
        }

        // 空 payload 无法推进 epoch 信任链。
        if epoch_ending_ledger_infos.is_empty() {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::EmptyPayloadData,
            )))
            .await?;
            return Err(Error::VerificationError(
                "The epoch ending payload was empty!".into(),
            ));
        }

        // 逐个验证 epoch change proof，更新本地可信 epoch state，并尝试验证 waypoint。
        for epoch_ending_ledger_info in epoch_ending_ledger_infos {
            if let Err(error) = self.verified_epoch_states.update_verified_epoch_states(
                &epoch_ending_ledger_info,
                &self.driver_configuration.waypoint,
            ) {
                self.reset_active_stream(Some(NotificationAndFeedback::new(
                    notification_id,
                    NotificationFeedback::PayloadProofFailed,
                )))
                .await?;
                return Err(error);
            }
        }

        // TODO(joshlind): 评估是否需要在这里提前通知其他组件新的 reconfiguration。

        Ok(())
    }

    /// 处理单个交易或交易输出 payload。
    ///
    /// 非 fast-sync 模式会按版本连续性和 epoch 边界验证 payload，然后执行交易或应用 outputs。
    /// fast-sync 模式下该函数只用于获取目标版本的单个 transaction output proof。
    async fn process_transaction_or_output_payload(
        &mut self,
        notification_metadata: NotificationMetadata,
        transaction_list_with_proof: Option<TransactionListWithProofV2>,
        transaction_outputs_with_proof: Option<TransactionOutputListWithProofV2>,
        payload_start_version: Option<Version>,
    ) -> Result<(), Error> {
        // 当前阶段必须允许交易/output payload。
        let bootstrapping_mode = self.get_bootstrapping_mode();
        if self.should_fetch_epoch_ending_ledger_infos()
            || (bootstrapping_mode.is_fast_sync()
                && self.state_value_syncer.transaction_output_to_sync.is_some())
        {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_metadata.notification_id,
                NotificationFeedback::InvalidPayloadData,
            )))
            .await?;
            return Err(Error::InvalidPayload(
                "Received an unexpected transaction or output payload!".into(),
            ));
        }

        // fast sync 这里只期望目标版本的一条 transaction output proof，用于后续 state snapshot 验证。
        if bootstrapping_mode.is_fast_sync() {
            return self
                .verify_transaction_info_to_sync(
                    notification_metadata.notification_id,
                    transaction_outputs_with_proof,
                    payload_start_version,
                )
                .await;
        }

        // 校验 payload 起始版本是否等于 speculative stream 期望版本。
        let expected_start_version = self
            .get_speculative_stream_state()?
            .expected_next_version()?;
        let payload_start_version = self
            .verify_payload_start_version(
                notification_metadata.notification_id,
                payload_start_version,
                expected_start_version,
            )
            .await?;

        // 获取该 payload 应使用的 proof ledger info。
        let proof_ledger_info = self
            .get_speculative_stream_state()?
            .get_proof_ledger_info()?;

        // 如果 payload 结束于 epoch 边界，取出对应 epoch ending ledger info。
        let end_of_epoch_ledger_info = self
            .get_end_of_epoch_ledger_info(
                notification_metadata.notification_id,
                payload_start_version,
                transaction_list_with_proof.as_ref(),
                transaction_outputs_with_proof.as_ref(),
            )
            .await?;

        // 根据 bootstrap 模式执行交易或应用 outputs，并写入 storage synchronizer pipeline。
        let num_transactions_or_outputs = match bootstrapping_mode {
            BootstrappingMode::ApplyTransactionOutputsFromGenesis => {
                if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof {
                    utils::apply_transaction_outputs(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        proof_ledger_info,
                        end_of_epoch_ledger_info,
                        transaction_outputs_with_proof,
                    )
                    .await?
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_metadata.notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transaction outputs with proof!".into(),
                    ));
                }
            },
            BootstrappingMode::ExecuteTransactionsFromGenesis => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    utils::execute_transactions(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        proof_ledger_info,
                        end_of_epoch_ledger_info,
                        transaction_list_with_proof,
                    )
                    .await?
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_metadata.notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transactions with proof!".into(),
                    ));
                }
            },
            BootstrappingMode::ExecuteOrApplyFromGenesis => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    utils::execute_transactions(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        proof_ledger_info,
                        end_of_epoch_ledger_info,
                        transaction_list_with_proof,
                    )
                    .await?
                } else if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof
                {
                    utils::apply_transaction_outputs(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        proof_ledger_info,
                        end_of_epoch_ledger_info,
                        transaction_outputs_with_proof,
                    )
                    .await?
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_metadata.notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transactions or outputs with proof!".into(),
                    ));
                }
            },
            bootstrapping_mode => {
                unreachable!("Bootstrapping mode not supported: {:?}", bootstrapping_mode)
            },
        };
        let synced_version = payload_start_version
            .checked_add(num_transactions_or_outputs as u64)
            .and_then(|version| version.checked_sub(1)) // synced_version = 起始版本 + 数量 - 1。
            .ok_or_else(|| Error::IntegerOverflow("The synced version has overflown!".into()))?;
        self.get_speculative_stream_state()?
            .update_synced_version(synced_version);

        Ok(())
    }

    /// 校验 fast sync 所需的目标 transaction output proof。
    ///
    /// state snapshot 需要目标版本的 `TransactionInfo` 来取得 state checkpoint hash，因此 payload
    /// 必须只包含目标版本的一条 output，并能被目标 ledger info 验证。
    async fn verify_transaction_info_to_sync(
        &mut self,
        notification_id: NotificationId,
        transaction_outputs_with_proof: Option<TransactionOutputListWithProofV2>,
        payload_start_version: Option<Version>,
    ) -> Result<(), Error> {
        // 校验 payload 起始版本必须等于目标 ledger info 版本。
        let ledger_info_to_sync = self.get_ledger_info_to_sync()?;
        let expected_start_version = ledger_info_to_sync.ledger_info().version();
        let _ = self
            .verify_payload_start_version(
                notification_id,
                payload_start_version,
                expected_start_version,
            )
            .await?;

        // ledger info 已经验证过；这里验证 output proof，并保存目标 output proof。
        if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof {
            if transaction_outputs_with_proof
                .get_output_list_with_proof()
                .proof
                .transaction_infos
                .len()
                == 1
            {
                match transaction_outputs_with_proof.verify(
                    ledger_info_to_sync.ledger_info(),
                    Some(expected_start_version),
                ) {
                    Ok(()) => {
                        self.state_value_syncer
                            .set_transaction_output_to_sync(transaction_outputs_with_proof);
                    },
                    Err(error) => {
                        self.reset_active_stream(Some(NotificationAndFeedback::new(
                            notification_id,
                            NotificationFeedback::PayloadProofFailed,
                        )))
                        .await?;
                        return Err(Error::VerificationError(format!(
                            "Transaction outputs with proof is invalid! Error: {:?}",
                            error
                        )));
                    },
                }
            } else {
                self.reset_active_stream(Some(NotificationAndFeedback::new(
                    notification_id,
                    NotificationFeedback::InvalidPayloadData,
                )))
                .await?;
                return Err(Error::InvalidPayload(
                    "Payload does not contain a single transaction info!".into(),
                ));
            }
        } else {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::PayloadTypeIsIncorrect,
            )))
            .await?;
            return Err(Error::InvalidPayload(
                "Did not receive transaction outputs with proof!".into(),
            ));
        }

        Ok(())
    }

    /// 校验 payload 首版本是否等于期望版本。
    ///
    /// 失败时终止 stream，避免 bootstrap 出现版本空洞或重复处理。
    async fn verify_payload_start_version(
        &mut self,
        notification_id: NotificationId,
        payload_start_version: Option<Version>,
        expected_start_version: Version,
    ) -> Result<Version, Error> {
        if let Some(payload_start_version) = payload_start_version {
            if payload_start_version != expected_start_version {
                self.reset_active_stream(Some(NotificationAndFeedback::new(
                    notification_id,
                    NotificationFeedback::InvalidPayloadData,
                )))
                .await?;
                Err(Error::VerificationError(format!(
                    "The payload start version does not match the expected version! Start: {:?}, expected: {:?}",
                    payload_start_version, expected_start_version
                )))
            } else {
                Ok(payload_start_version)
            }
        } else {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::EmptyPayloadData,
            )))
            .await?;
            Err(Error::VerificationError(
                "The playload starting version is missing!".into(),
            ))
        }
    }

    /// 如果 payload 结束在 epoch 边界，返回对应 epoch ending ledger info。
    ///
    /// 该函数假设 `payload_start_version` 已经存在且通过校验。计算失败会终止当前 stream，因为
    /// bootstrap 无法证明该 chunk 的 epoch 边界。
    async fn get_end_of_epoch_ledger_info(
        &mut self,
        notification_id: NotificationId,
        payload_start_version: Version,
        transaction_list_with_proof: Option<&TransactionListWithProofV2>,
        transaction_outputs_with_proof: Option<&TransactionOutputListWithProofV2>,
    ) -> Result<Option<LedgerInfoWithSignatures>, Error> {
        // 根据 payload 类型计算包含的版本数量。
        let num_versions = match self.get_bootstrapping_mode() {
            BootstrappingMode::ApplyTransactionOutputsFromGenesis => {
                if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof {
                    transaction_outputs_with_proof.get_num_outputs()
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transaction outputs with proof!".into(),
                    ));
                }
            },
            BootstrappingMode::ExecuteTransactionsFromGenesis => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    transaction_list_with_proof.get_num_transactions()
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transactions with proof!".into(),
                    ));
                }
            },
            BootstrappingMode::ExecuteOrApplyFromGenesis => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    transaction_list_with_proof.get_num_transactions()
                } else if let Some(output_list_with_proof) = transaction_outputs_with_proof {
                    output_list_with_proof.get_num_outputs()
                } else {
                    self.reset_active_stream(Some(NotificationAndFeedback::new(
                        notification_id,
                        NotificationFeedback::PayloadTypeIsIncorrect,
                    )))
                    .await?;
                    return Err(Error::InvalidPayload(
                        "Did not receive transactions or outputs with proof!".into(),
                    ));
                }
            },
            bootstrapping_mode => {
                unimplemented!("Bootstrapping mode not supported: {:?}", bootstrapping_mode)
            },
        };
        let payload_end_version = payload_start_version
            .checked_add(num_versions as u64)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| {
                Error::IntegerOverflow("The payload end version has overflown!".into())
            })?; // payload_end_version = 起始版本 + 数量 - 1。

        // 如果结束版本正好是 epoch 结束点，返回已验证的 ledger info。
        Ok(self
            .verified_epoch_states
            .get_epoch_ending_ledger_info(payload_end_version))
    }

    /// 返回当前最高已知 ledger info，包括本地存储和刚从网络验证过的 epoch ending ledger info。
    fn get_highest_known_ledger_info(&self) -> Result<LedgerInfoWithSignatures, Error> {
        // 先读取本地 committed ledger info。
        let mut highest_known_ledger_info =
            utils::fetch_latest_synced_ledger_info(self.storage.clone())?;

        // 再合并网络上已验证的最高 ledger info，取版本更高者。
        if let Some(verified_ledger_info) =
            self.verified_epoch_states.get_highest_known_ledger_info()?
        {
            if verified_ledger_info.ledger_info().version()
                > highest_known_ledger_info.ledger_info().version()
            {
                highest_known_ledger_info = verified_ledger_info;
            }
        }
        Ok(highest_known_ledger_info)
    }

    /// 处理 stream 结束或意外 payload。
    ///
    /// 正常 `EndOfStream` 只重置 stream；其他 payload 类型说明 streaming service 返回了与请求不匹配
    /// 的数据，需要返回错误并重新建流。
    async fn handle_end_of_stream_or_invalid_payload(
        &mut self,
        data_notification: DataNotification,
    ) -> Result<(), Error> {
        // 根据 payload 类型构造反馈。
        let notification_feedback = match data_notification.data_payload {
            DataPayload::EndOfStream => NotificationFeedback::EndOfStream,
            _ => NotificationFeedback::PayloadTypeIsIncorrect,
        };
        let notification_and_feedback =
            NotificationAndFeedback::new(data_notification.notification_id, notification_feedback);

        // 终止 stream 并清理本地 speculative state。
        self.reset_active_stream(Some(notification_and_feedback))
            .await?;

        // 只有正常结束不算错误；payload 类型错误需要让 driver 记录失败。
        match data_notification.data_payload {
            DataPayload::EndOfStream => Ok(()),
            _ => Err(Error::InvalidPayload("Unexpected payload type!".into())),
        }
    }

    /// 返回当前 transaction/output stream 的 speculative state。
    fn get_speculative_stream_state(&mut self) -> Result<&mut SpeculativeStreamState, Error> {
        self.speculative_stream_state.as_mut().ok_or_else(|| {
            Error::UnexpectedError("Speculative stream state does not exist!".into())
        })
    }

    /// 返回 fast sync 当前目标 ledger info。
    fn get_ledger_info_to_sync(&mut self) -> Result<LedgerInfoWithSignatures, Error> {
        self.state_value_syncer
            .ledger_info_to_sync
            .clone()
            .ok_or_else(|| Error::UnexpectedError("The ledger info to sync is missing!".into()))
    }

    /// 返回 fast sync 当前目标 transaction output proof。
    fn get_transaction_output_to_sync(
        &mut self,
    ) -> Result<TransactionOutputListWithProofV2, Error> {
        self.state_value_syncer
            .transaction_output_to_sync
            .clone()
            .ok_or_else(|| {
                Error::UnexpectedError("The transaction output to sync is missing!".into())
            })
    }

    /// 处理 driver 转发的 storage synchronizer 错误。
    ///
    /// 错误会终止当前 stream；在 `ExecuteOrApplyFromGenesis` 模式下还会切换到 outputs fallback，
    /// 让后续 bootstrap 避开本地执行路径。
    pub async fn handle_storage_synchronizer_error(
        &mut self,
        notification_and_feedback: NotificationAndFeedback,
    ) -> Result<(), Error> {
        // 先终止当前 stream 并反馈错误 payload。
        self.reset_active_stream(Some(notification_and_feedback))
            .await?;

        // 需要时切换到 outputs fallback。
        if let BootstrappingMode::ExecuteOrApplyFromGenesis = self.get_bootstrapping_mode() {
            self.output_fallback_handler.fallback_to_outputs();
            metrics::set_gauge(
                &metrics::DRIVER_FALLBACK_MODE,
                ExecutingComponent::Bootstrapper.get_label(),
                1,
            );
        }

        Ok(())
    }

    /// 重置当前 active data stream 和 speculative state。
    ///
    /// 提供 feedback 时会通知 streaming service 终止对应 stream；无反馈重置用于本地状态切换或关闭。
    pub async fn reset_active_stream(
        &mut self,
        notification_and_feedback: Option<NotificationAndFeedback>,
    ) -> Result<(), Error> {
        if let Some(active_data_stream) = &self.active_data_stream {
            let data_stream_id = active_data_stream.data_stream_id;
            utils::terminate_stream_with_feedback(
                &mut self.streaming_client,
                data_stream_id,
                notification_and_feedback,
            )
            .await?;
        }

        self.active_data_stream = None;
        self.speculative_stream_state = None;
        Ok(())
    }

    /// 测试用：返回可变的 verified epoch states。
    #[cfg(test)]
    pub(crate) fn get_verified_epoch_states(&mut self) -> &mut VerifiedEpochStates {
        &mut self.verified_epoch_states
    }

    /// 测试用：返回可变的 state value syncer。
    #[cfg(test)]
    pub(crate) fn get_state_value_syncer(&mut self) -> &mut StateValueSyncer {
        &mut self.state_value_syncer
    }

    /// 测试用：手动替换 waypoint。
    #[cfg(test)]
    pub(crate) fn set_waypoint(&mut self, waypoint: Waypoint) {
        self.driver_configuration.waypoint = waypoint;
    }
}
