// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    driver::DriverConfiguration,
    error::Error,
    metrics,
    metrics::ExecutingComponent,
    notification_handlers::ConsensusSyncRequest,
    storage_synchronizer::{NotificationMetadata, StorageSynchronizerInterface},
    utils,
    utils::{OutputFallbackHandler, SpeculativeStreamState, PENDING_DATA_LOG_FREQ_SECS},
};
use aptos_config::config::ContinuousSyncingMode;
use aptos_data_streaming_service::{
    data_notification::{DataNotification, DataPayload, NotificationId},
    data_stream::DataStreamListener,
    streaming_client::{DataStreamingClient, Epoch, NotificationAndFeedback, NotificationFeedback},
};
use aptos_infallible::Mutex;
use aptos_logger::{prelude::*, sample, sample::SampleRate};
use aptos_storage_interface::DbReader;
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
};
use std::{sync::Arc, time::Duration};

/// 管理节点 bootstrap 之后的连续同步。
///
/// `ContinuousSyncer` 维护当前 data stream 和一份 speculative stream state。它从 data streaming
/// service 拉取交易或输出，先验证 payload 版本和 ledger proof，再交给 `StorageSynchronizer`
/// 执行或 apply。stream 失败、payload 不匹配或 storage synchronizer 报错时，会终止当前 stream，
/// 并在下一轮 progress tick 重新选择数据流。
pub struct ContinuousSyncer<StorageSyncer, StreamingClient> {
    // 当前活跃 data stream，由 data streaming service 创建并在 reset 时显式终止。
    active_data_stream: Option<DataStreamListener>,

    // driver 配置快照，决定同步模式、超时和单轮处理通知数量。
    driver_configuration: DriverConfiguration,

    // 输出回退控制器；交易执行失败或超时后可切换为 apply outputs。
    output_fallback_handler: OutputFallbackHandler,

    // 当前 stream 的推测状态，记录预期下一个版本和已验证 epoch state。
    speculative_stream_state: Option<SpeculativeStreamState>,

    // 通过它从网络创建/终止 data stream。
    streaming_client: StreamingClient,

    // 只读存储接口，用于获取本地 pre-committed 版本和 epoch state。
    storage: Arc<dyn DbReader>,

    // 将验证后的交易或输出写入本地存储的同步器。
    storage_synchronizer: StorageSyncer,
}

impl<
        StorageSyncer: StorageSynchronizerInterface + Clone,
        StreamingClient: DataStreamingClient + Clone,
    > ContinuousSyncer<StorageSyncer, StreamingClient>
{
    pub fn new(
        driver_configuration: DriverConfiguration,
        streaming_client: StreamingClient,
        output_fallback_handler: OutputFallbackHandler,
        storage: Arc<dyn DbReader>,
        storage_synchronizer: StorageSyncer,
    ) -> Self {
        Self {
            active_data_stream: None,
            driver_configuration,
            output_fallback_handler,
            speculative_stream_state: None,
            streaming_client,
            storage,
            storage_synchronizer,
        }
    }

    /// 推动连续同步前进一小步。
    ///
    /// 如果已有 stream，则尽量消费待处理 notification；如果 storage synchronizer 仍有 pending
    /// chunk，则等待它 drain；否则创建新的 stream。这样可以避免在上一个 chunk 尚未提交时启动
    /// 新的推测状态。
    pub async fn drive_progress(
        &mut self,
        consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,
    ) -> Result<(), Error> {
        if self.active_data_stream.is_some() {
            // 已有 stream，直接处理其中可用的数据通知。
            self.process_active_stream_notifications(consensus_sync_request)
                .await
        } else if self.storage_synchronizer.pending_storage_data() {
            // synchronizer pipeline 尚未清空，等待下一次 tick，避免建立新 stream 后与旧 chunk 交错。
            sample!(
                SampleRate::Duration(Duration::from_secs(PENDING_DATA_LOG_FREQ_SECS)),
                info!("Waiting for the storage synchronizer to handle pending data!")
            );
            Ok(())
        } else {
            // 没有活跃 stream 且本地 pipeline 已清空，可以重新向 streaming service 请求数据。
            self.initialize_active_data_stream(consensus_sync_request)
                .await
        }
    }

    /// 初始化一个新的活跃 data stream。
    ///
    /// 初始化前会 reset chunk executor，清掉上一个 stream 可能遗留的推测执行状态。新 stream 的起点
    /// 来自本地 pre-committed version/epoch；如果 consensus 有 active target request，会把 target
    /// 传给 streaming service 作为上界。
    async fn initialize_active_data_stream(
        &mut self,
        consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,
    ) -> Result<(), Error> {
        // 清空 chunk executor 的内存状态，避免旧 stream 的失败执行影响新 stream。
        self.storage_synchronizer.reset_chunk_executor()?;

        // 从存储读取当前同步起点。
        let (highest_synced_version, highest_synced_epoch) =
            self.get_highest_synced_version_and_epoch()?;

        // 读取当前最高 epoch state，用于后续验证 ledger info 签名链。
        let highest_epoch_state = utils::fetch_latest_epoch_state(self.storage.clone())?;

        // 如果 consensus 正在等待特定目标，把目标传给 streaming service 限制数据流范围。
        let sync_request_target = consensus_sync_request
            .lock()
            .as_ref()
            .and_then(|sync_request| sync_request.get_sync_target());

        // 根据配置模式创建 stream：执行交易、应用输出，或二者自动回退。
        let active_data_stream = match self.get_continuous_syncing_mode() {
            ContinuousSyncingMode::ApplyTransactionOutputs => {
                self.streaming_client
                    .continuously_stream_transaction_outputs(
                        highest_synced_version,
                        highest_synced_epoch,
                        sync_request_target,
                    )
                    .await?
            },
            ContinuousSyncingMode::ExecuteTransactions => {
                self.streaming_client
                    .continuously_stream_transactions(
                        highest_synced_version,
                        highest_synced_epoch,
                        false,
                        sync_request_target,
                    )
                    .await?
            },
            ContinuousSyncingMode::ExecuteTransactionsOrApplyOutputs => {
                if self.output_fallback_handler.in_fallback_mode() {
                    metrics::set_gauge(
                        &metrics::DRIVER_FALLBACK_MODE,
                        ExecutingComponent::ContinuousSyncer.get_label(),
                        1,
                    );
                    self.streaming_client
                        .continuously_stream_transaction_outputs(
                            highest_synced_version,
                            highest_synced_epoch,
                            sync_request_target,
                        )
                        .await?
                } else {
                    metrics::set_gauge(
                        &metrics::DRIVER_FALLBACK_MODE,
                        ExecutingComponent::ContinuousSyncer.get_label(),
                        0,
                    );
                    self.streaming_client
                        .continuously_stream_transactions_or_outputs(
                            highest_synced_version,
                            highest_synced_epoch,
                            false,
                            sync_request_target,
                        )
                        .await?
                }
            },
        };
        self.speculative_stream_state = Some(SpeculativeStreamState::new(
            highest_epoch_state,
            None,
            highest_synced_version,
        ));
        self.active_data_stream = Some(active_data_stream);

        Ok(())
    }

    /// 从当前活跃 stream 拉取下一条 data notification。
    ///
    /// 如果连续超时超过配置上限，会终止当前 stream 并返回错误；下一轮 progress 会重新建流并选择
    /// 新的 peer/request。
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
            // 超时次数过多说明该 stream 不再可靠，终止它并让下一轮重新选择。
            warn!("Resetting the currently active data stream due to too many timeouts!");
            self.reset_active_stream(None).await?;
        }
        result
    }

    /// 处理当前 stream 上已经可用的一批 notification。
    ///
    /// 单轮最多处理 `max_consecutive_stream_notifications` 条，防止 state sync 长时间占用 driver 主
    /// 循环而饿死 consensus/client/error 通知。
    async fn process_active_stream_notifications(
        &mut self,
        consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,
    ) -> Result<(), Error> {
        let state_sync_driver_config = &self.driver_configuration.config;
        for _ in 0..state_sync_driver_config.max_consecutive_stream_notifications {
            // 拉取一条通知并按 payload 类型分发。
            let data_notification = self.fetch_next_data_notification().await?;
            match data_notification.data_payload {
                DataPayload::ContinuousTransactionOutputsWithProof(
                    ledger_info_with_sigs,
                    transaction_outputs_with_proof,
                ) => {
                    let payload_start_version =
                        transaction_outputs_with_proof.get_first_output_version();
                    let notification_metadata = NotificationMetadata::new(
                        data_notification.creation_time,
                        data_notification.notification_id,
                    );
                    self.process_transaction_or_output_payload(
                        consensus_sync_request.clone(),
                        notification_metadata,
                        ledger_info_with_sigs,
                        None,
                        Some(transaction_outputs_with_proof),
                        payload_start_version,
                    )
                    .await?;
                },
                DataPayload::ContinuousTransactionsWithProof(
                    ledger_info_with_sigs,
                    transactions_with_proof,
                ) => {
                    let payload_start_version =
                        transactions_with_proof.get_first_transaction_version();
                    let notification_metadata = NotificationMetadata::new(
                        data_notification.creation_time,
                        data_notification.notification_id,
                    );
                    self.process_transaction_or_output_payload(
                        consensus_sync_request.clone(),
                        notification_metadata,
                        ledger_info_with_sigs,
                        Some(transactions_with_proof),
                        None,
                        payload_start_version,
                    )
                    .await?;
                },
                _ => {
                    return self
                        .handle_end_of_stream_or_invalid_payload(data_notification)
                        .await;
                },
            }
        }

        Ok(())
    }

    /// 返回当前节点配置的连续同步模式。
    fn get_continuous_syncing_mode(&self) -> ContinuousSyncingMode {
        self.driver_configuration.config.continuous_syncing_mode
    }

    /// 返回存储中最高 pre-committed 版本和当前 epoch。
    ///
    /// 该版本作为下一个 stream 的起点，可能领先于 latest committed ledger info；driver 在与
    /// consensus 交接时会额外等待二者对齐。
    fn get_highest_synced_version_and_epoch(&self) -> Result<(Version, Epoch), Error> {
        let highest_synced_version = utils::fetch_pre_committed_version(self.storage.clone())?;
        let highest_synced_epoch = utils::fetch_latest_epoch_state(self.storage.clone())?.epoch;

        Ok((highest_synced_version, highest_synced_epoch))
    }

    /// 处理单个交易或交易输出 payload。
    ///
    /// 先校验 payload 起始版本，再校验证明 ledger info；验证通过后才把数据交给
    /// `StorageSynchronizer`。成功后更新 speculative stream state，使下一条 payload 必须从紧邻
    /// 后续版本开始。
    async fn process_transaction_or_output_payload(
        &mut self,
        consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,
        notification_metadata: NotificationMetadata,
        ledger_info_with_signatures: LedgerInfoWithSignatures,
        transaction_list_with_proof: Option<TransactionListWithProofV2>,
        transaction_outputs_with_proof: Option<TransactionOutputListWithProofV2>,
        payload_start_version: Option<Version>,
    ) -> Result<(), Error> {
        // 校验 payload 起始版本是否等于本 stream 预期的下一版本。
        let payload_start_version = self
            .verify_payload_start_version(
                notification_metadata.notification_id,
                payload_start_version,
            )
            .await?;

        // 校验 payload 使用的证明 ledger info 是否处在可信 epoch 链上，且没有越过 consensus 目标。
        self.verify_proof_ledger_info(
            consensus_sync_request.clone(),
            notification_metadata.notification_id,
            &ledger_info_with_signatures,
        )
        .await?;

        // 按配置执行交易或应用输出，并把结果送入 storage synchronizer pipeline。
        let num_transactions_or_outputs = match self.get_continuous_syncing_mode() {
            ContinuousSyncingMode::ApplyTransactionOutputs => {
                if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof {
                    utils::apply_transaction_outputs(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        ledger_info_with_signatures.clone(),
                        None,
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
            ContinuousSyncingMode::ExecuteTransactions => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    utils::execute_transactions(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        ledger_info_with_signatures.clone(),
                        None,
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
            ContinuousSyncingMode::ExecuteTransactionsOrApplyOutputs => {
                if let Some(transaction_list_with_proof) = transaction_list_with_proof {
                    utils::execute_transactions(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        ledger_info_with_signatures.clone(),
                        None,
                        transaction_list_with_proof,
                    )
                    .await?
                } else if let Some(transaction_outputs_with_proof) = transaction_outputs_with_proof
                {
                    utils::apply_transaction_outputs(
                        &mut self.storage_synchronizer,
                        notification_metadata,
                        ledger_info_with_signatures.clone(),
                        None,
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
                        "No transactions or output with proof was provided!".into(),
                    ));
                }
            },
        };
        let synced_version = payload_start_version
            .checked_add(num_transactions_or_outputs as u64)
            .and_then(|version| version.checked_sub(1)) // synced_version = 起始版本 + 数量 - 1。
            .ok_or_else(|| Error::IntegerOverflow("The synced version has overflown!".into()))?;
        let speculative_stream_state = self.get_speculative_stream_state()?;
        speculative_stream_state.update_synced_version(synced_version);
        speculative_stream_state.maybe_update_epoch_state(ledger_info_with_signatures);

        Ok(())
    }

    /// 校验 payload 的首版本是否等于当前 stream 期望同步的版本。
    ///
    /// 缺失或不匹配都会终止 stream 并把反馈发回 data streaming service；继续使用该 stream 可能会
    /// 在本地制造版本空洞或重复执行。
    async fn verify_payload_start_version(
        &mut self,
        notification_id: NotificationId,
        payload_start_version: Option<Version>,
    ) -> Result<Version, Error> {
        // 与 speculative state 维护的下一版本进行比较。
        let expected_version = self
            .get_speculative_stream_state()?
            .expected_next_version()?;
        if let Some(payload_start_version) = payload_start_version {
            if payload_start_version != expected_version {
                self.reset_active_stream(Some(NotificationAndFeedback::new(
                    notification_id,
                    NotificationFeedback::InvalidPayloadData,
                )))
                .await?;
                Err(Error::VerificationError(format!(
                    "The payload start version does not match the expected version! Start: {:?}, expected: {:?}",
                    payload_start_version, expected_version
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

    /// 校验交易或输出 chunk 使用的证明 ledger info。
    ///
    /// 如果 consensus 正在等待指定 target，证明版本不能高于该 target；随后再用 speculative epoch
    /// state 验证 ledger info 签名链。任何失败都会终止当前 stream。
    async fn verify_proof_ledger_info(
        &mut self,
        consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,
        notification_id: NotificationId,
        ledger_info_with_signatures: &LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        // target sync request 存在时，禁止 stream 交付超过 target 的 ledger proof。
        let sync_request_target = consensus_sync_request
            .lock()
            .as_ref()
            .and_then(|sync_request| sync_request.get_sync_target());
        if let Some(sync_request_target) = sync_request_target {
            let sync_request_version = sync_request_target.ledger_info().version();
            let proof_version = ledger_info_with_signatures.ledger_info().version();
            if sync_request_version < proof_version {
                self.reset_active_stream(Some(NotificationAndFeedback::new(
                    notification_id,
                    NotificationFeedback::PayloadProofFailed,
                )))
                .await?;
                return Err(Error::VerificationError(format!(
                    "Proof version is higher than the sync target. Proof version: {:?}, sync version: {:?}.",
                    proof_version, sync_request_version
                )));
            }
        }

        // 使用当前 speculative epoch state 验证 ledger info 和签名。
        if let Err(error) = self
            .get_speculative_stream_state()?
            .verify_ledger_info_with_signatures(ledger_info_with_signatures)
        {
            self.reset_active_stream(Some(NotificationAndFeedback::new(
                notification_id,
                NotificationFeedback::PayloadProofFailed,
            )))
            .await?;
            Err(error)
        } else {
            Ok(())
        }
    }

    /// 处理 stream 结束或意外 payload。
    ///
    /// `EndOfStream` 是正常关闭，其他 payload 类型表示 streaming service 违反了当前 request 的
    /// 约定，需要以错误反馈终止 stream。
    async fn handle_end_of_stream_or_invalid_payload(
        &mut self,
        data_notification: DataNotification,
    ) -> Result<(), Error> {
        // 根据 payload 类型构造返回给 streaming service 的反馈。
        let notification_feedback = match data_notification.data_payload {
            DataPayload::EndOfStream => NotificationFeedback::EndOfStream,
            _ => NotificationFeedback::PayloadTypeIsIncorrect,
        };
        let notification_and_feedback =
            NotificationAndFeedback::new(data_notification.notification_id, notification_feedback);

        // 终止 stream 并清理 speculative state。
        self.reset_active_stream(Some(notification_and_feedback))
            .await?;

        // 正常结束不算错误；payload 类型不匹配需要让 driver 记录失败并下轮重试。
        match data_notification.data_payload {
            DataPayload::EndOfStream => Ok(()),
            _ => Err(Error::InvalidPayload("Unexpected payload type!".into())),
        }
    }

    /// 返回当前 stream 的 speculative state。
    ///
    /// 没有活跃 stream 时该状态必须不存在；调用者若在未初始化 stream 时访问，会得到
    /// `UnexpectedError`，说明 driver 状态机调用顺序错误。
    fn get_speculative_stream_state(&mut self) -> Result<&mut SpeculativeStreamState, Error> {
        self.speculative_stream_state.as_mut().ok_or_else(|| {
            Error::UnexpectedError("Speculative stream state does not exist!".into())
        })
    }

    /// 处理 driver 转发的 storage synchronizer 错误。
    ///
    /// 错误会使当前 stream 被反馈为无效；如果配置允许交易/输出二选一，则进入 outputs fallback，
    /// 后续重新建流会优先请求 transaction outputs。
    pub async fn handle_storage_synchronizer_error(
        &mut self,
        notification_and_feedback: NotificationAndFeedback,
    ) -> Result<(), Error> {
        // 先终止当前 stream，确保后续不会继续消费同一 notification 序列。
        self.reset_active_stream(Some(notification_and_feedback))
            .await?;

        // 需要时切换到输出同步，避免继续走本地 VM 执行路径。
        if let ContinuousSyncingMode::ExecuteTransactionsOrApplyOutputs =
            self.get_continuous_syncing_mode()
        {
            self.output_fallback_handler.fallback_to_outputs();
            metrics::set_gauge(
                &metrics::DRIVER_FALLBACK_MODE,
                ExecutingComponent::ContinuousSyncer.get_label(),
                1,
            );
        }

        Ok(())
    }

    /// 重置当前 active data stream 和 speculative state。
    ///
    /// 如果提供 `notification_and_feedback`，会先通知 streaming service 终止对应 stream；无反馈重置
    /// 用于本地超时或控制流切换。函数返回后不会保留任何旧 stream 的版本预期。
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
}
