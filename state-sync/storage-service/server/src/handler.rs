// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    logging::{LogEntry, LogSchema},
    metrics,
    metrics::{
        increment_counter, LRU_CACHE_HIT, LRU_CACHE_PROBE, OPTIMISTIC_FETCH_ADD, SUBSCRIPTION_ADD,
        SUBSCRIPTION_FAILURE, SUBSCRIPTION_NEW_STREAM,
    },
    moderator::RequestModerator,
    network::ResponseSender,
    optimistic_fetch::OptimisticFetchRequest,
    storage::StorageReaderInterface,
    subscription::{SubscriptionRequest, SubscriptionStreamRequests},
    utils,
};
use aptos_config::{config::StorageServiceConfig, network_id::PeerNetworkId};
use aptos_logger::{debug, sample, sample::SampleRate, trace, warn};
use aptos_network::protocols::wire::handshake::v1::ProtocolId;
use aptos_storage_service_types::{
    requests::{
        DataRequest, EpochEndingLedgerInfoRequest, GetTransactionDataWithProofRequest,
        StateValuesWithProofRequest, StorageServiceRequest, TransactionOutputsWithProofRequest,
        TransactionsOrOutputsWithProofRequest, TransactionsWithProofRequest,
    },
    responses::{
        DataResponse, ServerProtocolVersion, StorageServerSummary, StorageServiceResponse,
    },
    StorageServiceError,
};
use aptos_time_service::TimeService;
use aptos_types::transaction::Version;
use arc_swap::ArcSwap;
use dashmap::{mapref::entry::Entry, DashMap};
use mini_moka::sync::Cache;
use std::{sync::Arc, time::Duration};

/// Storage server 常量。
const ERROR_LOG_FREQUENCY_SECS: u64 = 5; // 错误日志采样间隔。
const STORAGE_SERVER_VERSION: u64 = 1;
const SUMMARY_LOG_FREQUENCY_SECS: u64 = 5; // storage server summary 日志采样间隔。

/// storage service 入站请求处理器。
///
/// `Handler` 聚合构造响应所需的上下文：storage reader、request moderator、LRU response cache、
/// optimistic fetch map 和 subscription map。通常每个网络请求 clone 一个 handler，clone 只复制
/// Arc/cache 句柄，不复制底层存储。
#[derive(Clone)]
pub struct Handler<T> {
    /// 最新 storage server summary 缓存。
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,

    /// peer 到 active optimistic fetch 的映射。
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,

    /// 可缓存 storage response 的 LRU cache。
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,

    /// 请求审核器，在读取存储前做限流和可服务性检查。
    request_moderator: Arc<RequestModerator>,

    /// storage reader 实现。
    storage: T,

    /// peer 到 subscription stream 请求队列的映射。
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,

    /// 时间源，用于构造 optimistic/subscription request。
    time_service: TimeService,
}

impl<T: StorageReaderInterface> Handler<T> {
    pub fn new(
        cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
        optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
        lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
        request_moderator: Arc<RequestModerator>,
        storage: T,
        subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
        time_service: TimeService,
    ) -> Self {
        Self {
            cached_storage_server_summary,
            optimistic_fetches,
            lru_response_cache,
            request_moderator,
            storage,
            subscriptions,
            time_service,
        }
    }

    /// 处理单个 storage service request，并通过 RPC sender 直接回复。
    ///
    /// 该入口会先记录请求和指标，再按请求类型分流：unsupported v2 直接丢弃、optimistic fetch 和
    /// subscription 会进入等待新数据路径，其它请求同步读取 storage 并回复。
    pub fn process_request_and_respond(
        &self,
        storage_service_config: StorageServiceConfig,
        peer_network_id: PeerNetworkId,
        protocol_id: ProtocolId,
        request: StorageServiceRequest,
        response_sender: ResponseSender,
    ) {
        // 记录收到的请求，trace 级别避免常规同步路径噪声过大。
        trace!(LogSchema::new(LogEntry::ReceivedStorageRequest)
            .request(&request)
            .message(&format!(
                "Received storage request. Peer: {:?}, protocol: {:?}.",
                peer_network_id, protocol_id,
            )));

        // 按网络和请求类型记录入站请求数。
        increment_counter(
            &metrics::STORAGE_REQUESTS_RECEIVED,
            peer_network_id.network_id(),
            request.get_label(),
        );

        // v2 transaction data 请求只有在本节点显式启用时才处理；未启用时直接丢弃该 RPC。
        if request.data_request.is_transaction_data_v2_request()
            && !storage_service_config.enable_transaction_data_v2
        {
            warn!(LogSchema::new(LogEntry::StorageServiceError)
                .error(&Error::InvalidRequest(format!(
                    "Received a v2 data request ({}), which is not supported!",
                    request.get_label()
                )))
                .peer_network_id(&peer_network_id));
            return;
        }

        // optimistic fetch 请求不立即回复；它会挂起，直到本地同步到 peer 缺失的数据。
        if request.data_request.is_optimistic_fetch() {
            self.handle_optimistic_fetch_request(peer_network_id, request, response_sender);
            return;
        }

        // subscription 请求加入该 peer 的订阅流，后续由 subscription worker 在数据可用时回复。
        if request.data_request.is_subscription_request() {
            self.handle_subscription_request(
                storage_service_config,
                peer_network_id,
                request,
                response_sender,
            );
            return;
        }

        // 普通请求同步处理并回复。
        let response = self.process_request(&peer_network_id, request.clone(), false);
        self.send_response(request, response, response_sender);
    }

    /// 处理请求并返回 storage service response。
    ///
    /// `optimistic_fetch_related` 只影响日志字段，便于区分普通 peer 请求和后台 optimistic fetch 回复路径。
    pub(crate) fn process_request(
        &self,
        peer_network_id: &PeerNetworkId,
        request: StorageServiceRequest,
        optimistic_fetch_related: bool,
    ) -> aptos_storage_service_types::Result<StorageServiceResponse> {
        // 把完整处理过程纳入 latency 指标。
        let process_request = || {
            // 先 validate，再分派到具体读取逻辑。
            match self.validate_and_handle_request(peer_network_id, &request) {
                Err(error) => {
                    // 按错误类型计数。
                    increment_counter(
                        &metrics::STORAGE_ERRORS_ENCOUNTERED,
                        peer_network_id.network_id(),
                        error.get_label().into(),
                    );

                    // 错误日志采样输出，避免坏 peer 高频刷日志。
                    sample!(
                            SampleRate::Duration(Duration::from_secs(ERROR_LOG_FREQUENCY_SECS)),
                            warn!(LogSchema::new(LogEntry::StorageServiceError)
                                .error(&error)
                                .peer_network_id(peer_network_id)
                                .request(&request)
                                .optimistic_fetch_related(optimistic_fetch_related)
                        );
                    );

                    // 错误稍后会转换成对客户端可见的 storage service error。
                    Err(error)
                },
                Ok(response) => {
                    // 成功响应按网络和响应类型打点。
                    increment_counter(
                        &metrics::STORAGE_RESPONSES_SENT,
                        peer_network_id.network_id(),
                        response.get_label(),
                    );

                    // 返回原始 data response，外层负责 error 映射。
                    Ok(response)
                },
            }
        };
        let process_result = utils::execute_and_time_duration(
            &metrics::STORAGE_REQUEST_PROCESSING_LATENCY,
            Some((peer_network_id, &request)),
            None,
            process_request,
            None,
        );

        // 将内部错误转换为协议层 storage service error。
        process_result.map_err(|error| match error {
            Error::InvalidRequest(error) => StorageServiceError::InvalidRequest(error),
            Error::TooManyInvalidRequests(error) => {
                StorageServiceError::TooManyInvalidRequests(error)
            },
            Error::TooManyRequests(error) => StorageServiceError::TooManyRequests(error),
            error => StorageServiceError::InternalError(error.to_string()),
        })
    }

    /// 先通过 moderator 验证请求，再执行具体处理。
    ///
    /// summary/protocol version 这类轻量请求不走 LRU cache；其它读取请求会先查 cache 再访问 storage。
    fn validate_and_handle_request(
        &self,
        peer_network_id: &PeerNetworkId,
        request: &StorageServiceRequest,
    ) -> Result<StorageServiceResponse, Error> {
        // moderator 会做限流、ignored peer 和可服务性检查。
        self.request_moderator
            .validate_request(peer_network_id, request)?;

        // 按 data request 类型分派。
        match &request.data_request {
            DataRequest::GetServerProtocolVersion => {
                let data_response = self.get_server_protocol_version();
                StorageServiceResponse::new(data_response, request.use_compression)
                    .map_err(|error| error.into())
            },
            DataRequest::GetStorageServerSummary => {
                let data_response = self.get_storage_server_summary();
                StorageServiceResponse::new(data_response, request.use_compression)
                    .map_err(|error| error.into())
            },
            _ => self.process_cachable_request(peer_network_id, request),
        }
    }

    /// 通过给定 sender 发送响应。
    ///
    /// sender 会消费自身并完成 RPC oneshot；调用后无法再次回复同一请求。
    pub(crate) fn send_response(
        &self,
        request: StorageServiceRequest,
        response: aptos_storage_service_types::Result<StorageServiceResponse>,
        response_sender: ResponseSender,
    ) {
        log_storage_response(request, &response);
        response_sender.send(response);
    }

    /// 处理 optimistic fetch request。
    ///
    /// 该请求会替换同一 peer 之前的 active optimistic fetch。实际回复由 optimistic fetch worker 在
    /// 本地同步到目标版本后完成。
    pub fn handle_optimistic_fetch_request(
        &self,
        peer_network_id: PeerNetworkId,
        request: StorageServiceRequest,
        response_sender: ResponseSender,
    ) {
        // 保存原始 request、response sender 和创建时间，供超时与后续回复使用。
        let optimistic_fetch = OptimisticFetchRequest::new(
            request.clone(),
            response_sender,
            self.time_service.clone(),
        );

        // 同一 peer 只保留一个 active optimistic fetch；新的请求覆盖旧请求。被覆盖的旧
        // `ResponseSender` 会随旧 entry drop，远端对应 RPC 只能观察到取消或超时。
        if self
            .optimistic_fetches
            .insert(peer_network_id, optimistic_fetch)
            .is_some()
        {
            sample!(
                SampleRate::Duration(Duration::from_secs(ERROR_LOG_FREQUENCY_SECS)),
                trace!(LogSchema::new(LogEntry::OptimisticFetchRequest)
                    .error(&Error::InvalidRequest(
                        "An active optimistic fetch was already found for the peer!".into()
                    ))
                    .peer_network_id(&peer_network_id)
                    .request(&request)
                );
            );
        }

        // 记录新增 optimistic fetch 事件。
        increment_counter(
            &metrics::OPTIMISTIC_FETCH_EVENTS,
            peer_network_id.network_id(),
            OPTIMISTIC_FETCH_ADD.into(),
        );
    }

    /// 处理 subscription request。
    ///
    /// 同一 peer 的请求按 subscription stream id 分组。stream id 不匹配时创建新订阅流；
    /// 匹配时把请求追加到已有流。追加失败会立即通知客户端。
    pub fn handle_subscription_request(
        &self,
        storage_service_config: StorageServiceConfig,
        peer_network_id: PeerNetworkId,
        request: StorageServiceRequest,
        response_sender: ResponseSender,
    ) {
        // 构造 subscription request，并读取其所属 stream id。
        let subscription_request =
            SubscriptionRequest::new(request.clone(), response_sender, self.time_service.clone());
        let request_stream_id = subscription_request.subscription_stream_id();

        // 记录收到新的 subscription request。
        update_new_subscription_metrics(peer_network_id);

        // 获取该 peer 的 stream entry；DashMap entry 会保护同一 peer 的订阅队列修改。
        let subscription_stream_entry = self.subscriptions.entry(peer_network_id);

        // 空 entry 或 stream id 不匹配时创建新流；stream id 匹配时追加到现有流。
        match subscription_stream_entry {
            Entry::Occupied(mut occupied_entry) => {
                // 不同 stream id 表示客户端开启了新的订阅生命周期，应替换旧流。
                let existing_stream_id = occupied_entry.get().subscription_stream_id();
                if existing_stream_id != request_stream_id {
                    // 创建新的 subscription stream，并替换旧 entry。
                    let subscription_stream = SubscriptionStreamRequests::new(
                        subscription_request,
                        self.time_service.clone(),
                    );
                    occupied_entry.replace_entry(subscription_stream);

                    // 记录新 stream 创建。
                    update_created_stream_metrics(&peer_network_id);
                } else {
                    // 同一 stream id 下，请求按 index 追加到现有队列。
                    if let Err((error, subscription_request)) = occupied_entry
                        .get_mut()
                        .add_subscription_request(storage_service_config, subscription_request)
                    {
                        // 追加失败需要释放 sender 并通知客户端。
                        self.handle_subscription_request_failure(
                            peer_network_id,
                            request,
                            error,
                            subscription_request,
                        );
                    }
                }
            },
            Entry::Vacant(vacant_entry) => {
                // 该 peer 尚无 active stream，创建一个新的 subscription stream。
                let subscription_stream = SubscriptionStreamRequests::new(
                    subscription_request,
                    self.time_service.clone(),
                );
                vacant_entry.insert(subscription_stream);

                // 记录新 stream 创建。
                update_created_stream_metrics(&peer_network_id);
            },
        }
    }

    /// 处理 subscription request 入队失败。
    ///
    /// 失败通常表示 request index 不连续或 stream 状态不匹配。函数会记录指标，并用原 sender 回复错误，
    /// 避免客户端一直等待。
    fn handle_subscription_request_failure(
        &self,
        peer_network_id: PeerNetworkId,
        request: StorageServiceRequest,
        error: Error,
        subscription_request: SubscriptionRequest,
    ) {
        // 采样记录失败，避免异常客户端刷日志。
        sample!(
            SampleRate::Duration(Duration::from_secs(ERROR_LOG_FREQUENCY_SECS)),
            warn!(LogSchema::new(LogEntry::SubscriptionRequest)
                .error(&error)
                .peer_network_id(&peer_network_id)
                .request(&request)
            );
        );

        // 记录失败事件。
        update_failed_subscription_metrics(peer_network_id);

        // 取回 subscription request 持有的 sender，立即回复错误。
        self.send_response(
            request,
            Err(StorageServiceError::InvalidRequest(error.to_string())),
            subscription_request.take_response_sender(),
        );
    }

    /// 处理可缓存的 storage service request。
    ///
    /// 缓存 key 包含完整 `StorageServiceRequest`，包括是否压缩；命中时直接 clone response。
    /// 未命中时读取 storage、构造可选压缩响应，并写回 LRU cache。
    fn process_cachable_request(
        &self,
        peer_network_id: &PeerNetworkId,
        request: &StorageServiceRequest,
    ) -> aptos_storage_service_types::Result<StorageServiceResponse, Error> {
        // 每次可缓存请求都会计一次 probe。
        increment_counter(
            &metrics::LRU_CACHE_EVENT,
            peer_network_id.network_id(),
            LRU_CACHE_PROBE.into(),
        );

        // 命中 cache 时无需访问 storage。
        if let Some(response) = self.lru_response_cache.get(request) {
            increment_counter(
                &metrics::LRU_CACHE_EVENT,
                peer_network_id.network_id(),
                LRU_CACHE_HIT.into(),
            );
            return Ok(response.clone());
        }

        // cache miss 后访问 storage，并按请求类型记录 fetch latency。
        let fetch_data_response = || match &request.data_request {
            DataRequest::GetStateValuesWithProof(request) => {
                self.get_state_value_chunk_with_proof(request)
            },
            DataRequest::GetEpochEndingLedgerInfos(request) => {
                self.get_epoch_ending_ledger_infos(request)
            },
            DataRequest::GetNumberOfStatesAtVersion(version) => {
                self.get_number_of_states_at_version(*version)
            },
            DataRequest::GetTransactionOutputsWithProof(request) => {
                self.get_transaction_outputs_with_proof(request)
            },
            DataRequest::GetTransactionsWithProof(request) => {
                self.get_transactions_with_proof(request)
            },
            DataRequest::GetTransactionsOrOutputsWithProof(request) => {
                self.get_transactions_or_outputs_with_proof(request)
            },
            DataRequest::GetTransactionDataWithProof(request) => {
                self.get_transaction_data_with_proof(request)
            },
            _ => Err(Error::UnexpectedErrorEncountered(format!(
                "Received an unexpected request: {:?}",
                request
            ))),
        };
        let data_response = utils::execute_and_time_duration(
            &metrics::STORAGE_FETCH_PROCESSING_LATENCY,
            Some((peer_network_id, request)),
            None,
            fetch_data_response,
            None,
        )?;

        // 构造协议响应，可能包含压缩，单独计时。
        let create_storage_response = || {
            StorageServiceResponse::new(data_response, request.use_compression)
                .map_err(|error| error.into())
        };
        let storage_response = utils::execute_and_time_duration(
            &metrics::STORAGE_RESPONSE_CREATION_LATENCY,
            Some((peer_network_id, request)),
            None,
            create_storage_response,
            None,
        )?;

        // 写入 LRU cache，后续相同请求可复用。
        self.lru_response_cache
            .insert(request.clone(), storage_response.clone());

        // 返回已构造的 response。
        Ok(storage_response)
    }

    fn get_state_value_chunk_with_proof(
        &self,
        request: &StateValuesWithProofRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let state_value_chunk_with_proof = self.storage.get_state_value_chunk_with_proof(
            request.version,
            request.start_index,
            request.end_index,
        )?;

        Ok(DataResponse::StateValueChunkWithProof(
            state_value_chunk_with_proof,
        ))
    }

    fn get_epoch_ending_ledger_infos(
        &self,
        request: &EpochEndingLedgerInfoRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let epoch_change_proof = self
            .storage
            .get_epoch_ending_ledger_infos(request.start_epoch, request.expected_end_epoch)?;

        Ok(DataResponse::EpochEndingLedgerInfos(epoch_change_proof))
    }

    fn get_number_of_states_at_version(
        &self,
        version: Version,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let number_of_states = self.storage.get_number_of_states(version)?;

        Ok(DataResponse::NumberOfStatesAtVersion(number_of_states))
    }

    fn get_server_protocol_version(&self) -> DataResponse {
        let server_protocol_version = ServerProtocolVersion {
            protocol_version: STORAGE_SERVER_VERSION,
        };
        DataResponse::ServerProtocolVersion(server_protocol_version)
    }

    fn get_storage_server_summary(&self) -> DataResponse {
        let storage_server_summary = self.cached_storage_server_summary.load().clone();
        DataResponse::StorageServerSummary(storage_server_summary.as_ref().clone())
    }

    fn get_transaction_outputs_with_proof(
        &self,
        request: &TransactionOutputsWithProofRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let response = self.storage.get_transaction_outputs_with_proof(
            request.proof_version,
            request.start_version,
            request.end_version,
        )?;

        Ok(DataResponse::TransactionOutputsWithProof(
            response
                .transaction_output_list_with_proof
                .unwrap()
                .consume_output_list_with_proof(),
        ))
    }

    fn get_transactions_with_proof(
        &self,
        request: &TransactionsWithProofRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let response = self.storage.get_transactions_with_proof(
            request.proof_version,
            request.start_version,
            request.end_version,
            request.include_events,
        )?;

        Ok(DataResponse::TransactionsWithProof(
            response
                .transaction_list_with_proof
                .unwrap()
                .consume_transaction_list_with_proof(),
        ))
    }

    fn get_transactions_or_outputs_with_proof(
        &self,
        request: &TransactionsOrOutputsWithProofRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let response = self.storage.get_transactions_or_outputs_with_proof(
            request.proof_version,
            request.start_version,
            request.end_version,
            request.include_events,
            request.max_num_output_reductions,
        )?;

        Ok(DataResponse::TransactionsOrOutputsWithProof((
            response
                .transaction_list_with_proof
                .map(|t| t.consume_transaction_list_with_proof()),
            response
                .transaction_output_list_with_proof
                .map(|t| t.consume_output_list_with_proof()),
        )))
    }

    fn get_transaction_data_with_proof(
        &self,
        request: &GetTransactionDataWithProofRequest,
    ) -> aptos_storage_service_types::Result<DataResponse, Error> {
        let transaction_data_with_proof = self.storage.get_transaction_data_with_proof(request)?;
        Ok(DataResponse::TransactionDataWithProof(
            transaction_data_with_proof,
        ))
    }
}

/// 记录创建 subscription stream 事件。
fn update_created_stream_metrics(peer_network_id: &PeerNetworkId) {
    increment_counter(
        &metrics::SUBSCRIPTION_EVENTS,
        peer_network_id.network_id(),
        SUBSCRIPTION_NEW_STREAM.into(),
    );
}

/// 记录 subscription request 失败事件。
fn update_failed_subscription_metrics(peer_network_id: PeerNetworkId) {
    increment_counter(
        &metrics::SUBSCRIPTION_EVENTS,
        peer_network_id.network_id(),
        SUBSCRIPTION_FAILURE.into(),
    );
}

/// 记录新的 subscription request 事件。
fn update_new_subscription_metrics(peer_network_id: PeerNetworkId) {
    increment_counter(
        &metrics::SUBSCRIPTION_EVENTS,
        peer_network_id.network_id(),
        SUBSCRIPTION_ADD.into(),
    );
}

/// 记录 storage service 发出的响应。
///
/// summary 响应通常被 peer 高频轮询，因此只采样记录；错误响应保持 trace 级别输出。
fn log_storage_response(
    storage_request: StorageServiceRequest,
    storage_response: &aptos_storage_service_types::Result<
        StorageServiceResponse,
        StorageServiceError,
    >,
) {
    match storage_response {
        Ok(storage_response) => {
            // peer 会频繁轮询 summary，采样记录即可。
            if matches!(
                storage_request.data_request,
                DataRequest::GetStorageServerSummary
            ) {
                sample!(
                    SampleRate::Duration(Duration::from_secs(SUMMARY_LOG_FREQUENCY_SECS)),
                    {
                        if let Ok(data_response) = storage_response.get_data_response() {
                            let response = format!("{}", data_response);
                            debug!(
                                LogSchema::new(LogEntry::SentStorageResponse).response(&response)
                            );
                        }
                    }
                );
            }
        },
        Err(storage_error) => {
            let storage_error = format!("{:?}", storage_error);
            trace!(LogSchema::new(LogEntry::SentStorageResponse).response(&storage_error));
        },
    };
}
