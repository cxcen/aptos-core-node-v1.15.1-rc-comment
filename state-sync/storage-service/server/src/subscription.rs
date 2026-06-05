// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    metrics,
    metrics::{increment_counter, SUBSCRIPTION_EXPIRE},
    moderator::RequestModerator,
    network::ResponseSender,
    optimistic_fetch::OptimisticFetchRequest,
    storage::StorageReaderInterface,
    utils, LogEntry, LogSchema,
};
use aptos_config::{
    config::StorageServiceConfig,
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_infallible::Mutex;
use aptos_logger::{error, warn};
use aptos_storage_service_types::{
    requests::{
        DataRequest, GetTransactionDataWithProofRequest, StorageServiceRequest,
        SubscriptionStreamMetadata, TransactionDataRequestType, TransactionOutputsWithProofRequest,
        TransactionsOrOutputsWithProofRequest, TransactionsWithProofRequest,
    },
    responses::{
        DataResponse, StorageServerSummary, StorageServiceResponse, TransactionDataResponseType,
    },
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use futures::future::join_all;
use mini_moka::sync::Cache;
use std::{
    cmp::min,
    collections::{BTreeMap, HashMap},
    fmt::Debug,
    ops::Deref,
    sync::Arc,
    time::Instant,
};
use tokio::runtime::Handle;

/// subscription stream 中的单个请求。
///
/// 请求由客户端按同一 stream id 和递增 stream index 连续发送。server 持有 response sender，
/// 直到本地有新数据可满足该 index，或请求因过期/无效被拒绝。
pub struct SubscriptionRequest {
    /// 原始请求，保留 compression、请求类型和 subscription metadata。
    request: StorageServiceRequest,

    /// 用于回复该 subscription request 的 RPC sender。
    response_sender: ResponseSender,

    /// 请求被接收的时间，用于判断队头请求是否阻塞过久。
    request_start_time: Instant,
}

impl SubscriptionRequest {
    pub fn new(
        request: StorageServiceRequest,
        response_sender: ResponseSender,
        time_service: TimeService,
    ) -> Self {
        Self {
            request,
            response_sender,
            request_start_time: time_service.now(),
        }
    }

    /// 根据 `target_ledger_info` 创建满足该 subscription request 的普通 storage request。
    ///
    /// subscription 语义是“从当前 stream known version 之后拉取新数据”。返回范围为
    /// `(known_version, target_version]` 的前缀，并按请求类型的 chunk size 截断。
    fn get_storage_request_for_missing_data(
        &self,
        config: StorageServiceConfig,
        known_version: u64,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> aptos_storage_service_types::Result<StorageServiceRequest, Error> {
        // 计算 stream 当前 known version 与目标版本之间的缺失数量。
        let target_version = target_ledger_info.ledger_info().version();
        let mut num_versions_to_fetch =
            target_version.checked_sub(known_version).ok_or_else(|| {
                Error::UnexpectedErrorEncountered(
                    "Number of versions to fetch has overflown!".into(),
                )
            })?;

        // 受请求类型对应 chunk size 限制，避免单次 subscription 响应过大。
        num_versions_to_fetch = min(
            num_versions_to_fetch,
            self.max_chunk_size_for_request(config),
        );

        // 构造闭区间 `(known_version, target_version]` 的前缀。
        let start_version = known_version.checked_add(1).ok_or_else(|| {
            Error::UnexpectedErrorEncountered("Start version has overflown!".into())
        })?;
        let end_version = known_version
            .checked_add(num_versions_to_fetch)
            .ok_or_else(|| {
                Error::UnexpectedErrorEncountered("End version has overflown!".into())
            })?;

        // 按 subscription 请求类型转换为普通 get 请求。
        let data_request = match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(_) => {
                DataRequest::GetTransactionOutputsWithProof(TransactionOutputsWithProofRequest {
                    proof_version: target_version,
                    start_version,
                    end_version,
                })
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                DataRequest::GetTransactionsWithProof(TransactionsWithProofRequest {
                    proof_version: target_version,
                    start_version,
                    end_version,
                    include_events: request.include_events,
                })
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                DataRequest::GetTransactionsOrOutputsWithProof(
                    TransactionsOrOutputsWithProofRequest {
                        proof_version: target_version,
                        start_version,
                        end_version,
                        include_events: request.include_events,
                        max_num_output_reductions: request.max_num_output_reductions,
                    },
                )
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                DataRequest::GetTransactionDataWithProof(GetTransactionDataWithProofRequest {
                    transaction_data_request_type: request.transaction_data_request_type,
                    proof_version: target_version,
                    start_version,
                    end_version,
                    max_response_bytes: request.max_response_bytes,
                })
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        };
        let storage_request =
            StorageServiceRequest::new(data_request, self.request.use_compression);
        Ok(storage_request)
    }

    /// 返回该 subscription stream 创建时 peer 声明的最高已知 version。
    fn highest_known_version_at_stream_start(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_version_at_stream_start
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_version_at_stream_start
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_version_at_stream_start
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_version_at_stream_start
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 返回该 subscription stream 创建时 peer 声明的最高已知 epoch。
    fn highest_known_epoch_at_stream_start(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_epoch_at_stream_start
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_epoch_at_stream_start
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_epoch_at_stream_start
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request
                    .subscription_stream_metadata
                    .known_epoch_at_stream_start
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 根据请求类型返回 subscription 响应允许的最大 chunk size。
    fn max_chunk_size_for_request(&self, config: StorageServiceConfig) -> u64 {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(_) => {
                config.max_transaction_output_chunk_size
            },
            DataRequest::SubscribeTransactionsWithProof(_) => config.max_transaction_chunk_size,
            DataRequest::SubscribeTransactionsOrOutputsWithProof(_) => {
                config.max_transaction_output_chunk_size
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                match request.transaction_data_request_type {
                    TransactionDataRequestType::TransactionData(_) => {
                        config.max_transaction_chunk_size
                    },
                    TransactionDataRequestType::TransactionOutputData => {
                        config.max_transaction_output_chunk_size
                    },
                    TransactionDataRequestType::TransactionOrOutputData(_) => {
                        config.max_transaction_output_chunk_size
                    },
                }
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 返回请求所属 subscription stream id。
    pub fn subscription_stream_id(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request.subscription_stream_metadata.subscription_stream_id
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 返回该请求在 subscription stream 内的 index。
    fn subscription_stream_index(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request.subscription_stream_index
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request.subscription_stream_index
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request.subscription_stream_index
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request.subscription_stream_index
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 返回请求携带的 subscription stream metadata。
    fn subscription_stream_metadata(&self) -> SubscriptionStreamMetadata {
        match &self.request.data_request {
            DataRequest::SubscribeTransactionOutputsWithProof(request) => {
                request.subscription_stream_metadata
            },
            DataRequest::SubscribeTransactionsWithProof(request) => {
                request.subscription_stream_metadata
            },
            DataRequest::SubscribeTransactionsOrOutputsWithProof(request) => {
                request.subscription_stream_metadata
            },
            DataRequest::SubscribeTransactionDataWithProof(request) => {
                request.subscription_stream_metadata
            },
            request => unreachable!("Unexpected subscription request: {:?}", request),
        }
    }

    /// 消费请求并取出 response sender。
    ///
    /// sender 是 oneshot，取出后必须用于回复或被 drop。
    pub fn take_response_sender(self) -> ResponseSender {
        self.response_sender
    }
}

impl Debug for SubscriptionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SubscriptionRequest: {{ request_start_time: {:?}, request: {:?} }}",
            self.request_start_time, self.request
        )
    }
}

/// 同一 peer、同一 subscription stream id 下的 pending 请求集合。
///
/// 集合用 stream index 排序，只会按 `next_index_to_serve` 处理队头请求。这样即使客户端提前发送多个
/// subscription request，server 也能按 index 顺序回复。
#[derive(Debug)]
pub struct SubscriptionStreamRequests {
    /// 客户端指定的 subscription stream metadata。
    subscription_stream_metadata: SubscriptionStreamMetadata,

    /// 当前 stream 视角下 peer 已知的最高 version。
    highest_known_version: u64,

    /// 当前 stream 视角下 peer 已知的最高 epoch。
    highest_known_epoch: u64,

    /// 下一个可服务的 subscription stream index。
    next_index_to_serve: u64,

    /// 按 stream index 排序的 pending requests。
    pending_subscription_requests: BTreeMap<u64, SubscriptionRequest>,

    /// stream 最近一次收到请求或成功回复的时间。
    last_stream_update_time: Instant,

    /// 时间源，测试可注入 mock time。
    time_service: TimeService,
}

impl SubscriptionStreamRequests {
    pub fn new(subscription_request: SubscriptionRequest, time_service: TimeService) -> Self {
        // 第一个请求定义 stream metadata 和初始 known version/epoch。
        let highest_known_version = subscription_request.highest_known_version_at_stream_start();
        let highest_known_epoch = subscription_request.highest_known_epoch_at_stream_start();
        let subscription_stream_metadata = subscription_request.subscription_stream_metadata();

        // 使用第一个请求初始化 pending map，key 是请求的 stream index。
        let mut pending_subscription_requests = BTreeMap::new();
        pending_subscription_requests.insert(
            subscription_request.subscription_stream_index(),
            subscription_request,
        );

        Self {
            highest_known_version,
            highest_known_epoch,
            next_index_to_serve: 0,
            pending_subscription_requests,
            subscription_stream_metadata,
            last_stream_update_time: time_service.now(),
            time_service,
        }
    }

    /// 向现有 subscription stream 追加请求。
    ///
    /// 失败时返回原请求，调用方需要用其中的 sender 通知客户端。函数会验证 metadata、index 单调性和
    /// active 请求上限，避免单个 peer 提前堆积无限 pending RPC。
    pub fn add_subscription_request(
        &mut self,
        storage_service_config: StorageServiceConfig,
        subscription_request: SubscriptionRequest,
    ) -> Result<(), (Error, SubscriptionRequest)> {
        // 同一 stream 内 metadata 必须完全一致。
        let subscription_stream_metadata = subscription_request.subscription_stream_metadata();
        if subscription_stream_metadata != self.subscription_stream_metadata {
            return Err((
                Error::InvalidRequest(format!(
                    "The subscription request stream metadata is invalid! Expected: {:?}, found: {:?}",
                    self.subscription_stream_metadata, subscription_stream_metadata
                )),
                subscription_request,
            ));
        }

        // 已经服务过的 index 不允许重新入队。
        let subscription_request_index = subscription_request.subscription_stream_index();
        if subscription_request_index < self.next_index_to_serve {
            return Err((
                Error::InvalidRequest(format!(
                    "The subscription request index is too low! Next index to serve: {:?}, found: {:?}",
                    self.next_index_to_serve, subscription_request_index
                )),
                subscription_request,
            ));
        }

        // 限制单个 stream 的 active pending request 数。
        let max_num_active_subscriptions =
            storage_service_config.max_num_active_subscriptions as usize;
        if self.pending_subscription_requests.len() >= max_num_active_subscriptions {
            return Err((
                Error::InvalidRequest(format!(
                    "The maximum number of active subscriptions has been reached! Max: {:?}, found: {:?}",
                    max_num_active_subscriptions, self.pending_subscription_requests.len()
                )),
                subscription_request,
            ));
        }

        // 按 index 插入 pending map。
        let existing_request = self.pending_subscription_requests.insert(
            subscription_request.subscription_stream_index(),
            subscription_request,
        );

        // 收到新请求后刷新 stream 活跃时间，避免空闲过期。
        self.refresh_last_stream_update_time();

        // 相同 index 已存在说明客户端重复发送；返回旧请求以便调用方回复错误。
        if let Some(existing_request) = existing_request {
            return Err((
                Error::InvalidRequest(format!(
                    "Overwriting an existing subscription request for the given index: {:?}",
                    subscription_request_index
                )),
                existing_request,
            ));
        }

        Ok(())
    }

    /// 返回 stream 中 index 最小的 pending request。
    pub fn first_pending_request(&self) -> Option<&SubscriptionRequest> {
        self.pending_subscription_requests
            .first_key_value()
            .map(|(_, request)| request)
    }

    /// 判断 subscription stream 是否已过期。
    ///
    /// 有两种过期方式：队头请求长时间无法服务，或 stream 长时间没有任何 pending request/更新。
    fn is_expired(&self, timeout_ms: u64) -> bool {
        // 有 pending 请求时使用队头请求时间；否则使用最近 stream 更新时间。
        let time_when_first_blocked =
            if let Some(subscription_request) = self.first_pending_request() {
                // stream 被队头请求阻塞。
                subscription_request.request_start_time
            } else {
                // stream 空闲且长时间没有更新。
                self.last_stream_update_time
            };

        // 超过配置 timeout 即认为过期。
        let current_time = self.time_service.now();
        let elapsed_time = current_time
            .duration_since(time_when_first_blocked)
            .as_millis();
        elapsed_time > (timeout_ms as u128)
    }

    /// 判断队头 pending request 是否正好是下一个可服务 index。
    ///
    /// 如果客户端提前发送了未来 index，请求会保留在 map 中，但不会 ready。
    fn first_request_ready_to_be_served(&self) -> bool {
        if let Some(subscription_request) = self.first_pending_request() {
            subscription_request.subscription_stream_index() == self.next_index_to_serve
        } else {
            false
        }
    }

    /// 弹出 index 最小的 pending subscription request。
    fn pop_first_pending_request(&mut self) -> Option<SubscriptionRequest> {
        self.pending_subscription_requests
            .pop_first()
            .map(|(_, request)| request)
    }

    /// 将 stream 最近更新时间刷新为当前时间。
    fn refresh_last_stream_update_time(&mut self) {
        self.last_stream_update_time = self.time_service.now();
    }

    /// 返回当前 subscription stream id。
    pub fn subscription_stream_id(&self) -> u64 {
        self.subscription_stream_metadata.subscription_stream_id
    }

    /// 使用已发送给客户端的最新 data response 推进 stream 的 known version/epoch。
    ///
    /// 每成功回复一个 subscription request，stream index、known version 和可能的 epoch 都会前移。
    /// 这保证下一次请求从刚发送的数据之后继续。
    fn update_known_version_and_epoch(
        &mut self,
        data_response: &DataResponse,
    ) -> Result<(), Error> {
        // 从新数据响应中提取发送的数据项数量和目标 ledger info。
        let (num_data_items, target_ledger_info) = match data_response {
            DataResponse::NewTransactionOutputsWithProof((
                transaction_output_list,
                target_ledger_info,
            )) => (
                transaction_output_list.get_num_outputs(),
                target_ledger_info,
            ),
            DataResponse::NewTransactionsWithProof((transaction_list, target_ledger_info)) => {
                (transaction_list.get_num_transactions(), target_ledger_info)
            },
            DataResponse::NewTransactionsOrOutputsWithProof((
                (transaction_list, transaction_output_list),
                target_ledger_info,
            )) => {
                if let Some(transaction_list) = transaction_list {
                    (transaction_list.get_num_transactions(), target_ledger_info)
                } else if let Some(transaction_output_list) = transaction_output_list {
                    (
                        transaction_output_list.get_num_outputs(),
                        target_ledger_info,
                    )
                } else {
                    return Err(Error::UnexpectedErrorEncountered(format!(
                        "New transactions or outputs response is missing data: {:?}",
                        data_response
                    )));
                }
            },
            DataResponse::NewTransactionDataWithProof(response) => {
                let num_data_items = match response.transaction_data_response_type {
                    TransactionDataResponseType::TransactionData => {
                        if let Some(transaction_list_with_proof_v2) =
                            &response.transaction_list_with_proof
                        {
                            transaction_list_with_proof_v2
                                .get_transaction_list_with_proof()
                                .get_num_transactions()
                        } else {
                            return Err(Error::UnexpectedErrorEncountered(format!(
                                "Transaction data response is missing transaction list: {:?}",
                                data_response
                            )));
                        }
                    },
                    TransactionDataResponseType::TransactionOutputData => {
                        if let Some(output_list_with_proof_v2) =
                            &response.transaction_output_list_with_proof
                        {
                            output_list_with_proof_v2
                                .get_output_list_with_proof()
                                .get_num_outputs()
                        } else {
                            return Err(Error::UnexpectedErrorEncountered(format!(
                                "Transaction output data response is missing output list: {:?}",
                                data_response
                            )));
                        }
                    },
                };
                let target_ledger_info = &response.ledger_info_with_signatures;

                (num_data_items, target_ledger_info)
            },
            _ => {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Unexpected data response type: {:?}",
                    data_response
                )))
            },
        };

        // 已知最高 version 前移本次实际发送的数据项数量。
        self.highest_known_version += num_data_items as u64;

        // 如果刚好发送到 epoch ending 版本，则 peer 已进入下一 epoch。
        if self.highest_known_version == target_ledger_info.ledger_info().version()
            && target_ledger_info.ledger_info().ends_epoch()
        {
            self.highest_known_epoch += 1;
        }

        // 成功回复一个 request 后，下一个可服务 index 前移。
        self.next_index_to_serve += 1;

        // 回复成功也算 stream 更新，刷新空闲过期时间。
        self.refresh_last_stream_update_time();

        Ok(())
    }

    #[cfg(test)]
    /// 返回测试用的 highest known version/epoch。
    pub fn get_highest_known_version_and_epoch(&self) -> (u64, u64) {
        (self.highest_known_version, self.highest_known_epoch)
    }

    #[cfg(test)]
    /// 返回测试用的 next index to serve。
    pub fn get_next_index_to_serve(&self) -> u64 {
        self.next_index_to_serve
    }

    #[cfg(test)]
    /// 返回测试用的 pending subscription request map。
    pub fn get_pending_subscription_requests(&mut self) -> &mut BTreeMap<u64, SubscriptionRequest> {
        &mut self.pending_subscription_requests
    }

    #[cfg(test)]
    /// 设置测试用的 next index to serve。
    pub fn set_next_index_to_serve(&mut self, next_index_to_serve: u64) {
        self.next_index_to_serve = next_index_to_serve;
    }
}

/// 处理 active subscriptions。
///
/// 函数会循环执行，直到当前没有 ready subscription。每轮只处理已经可回复的队头请求；
/// 处理完成后可能让同一 stream 的下一个 index 立即 ready，因此需要循环。
pub(crate) async fn handle_active_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    config: StorageServiceConfig,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
) -> Result<(), Error> {
    // 持续处理 ready subscription，直到当前轮找不到可服务请求。
    loop {
        // 按网络更新 active subscription 数量。
        update_active_subscription_metrics(subscriptions.clone());

        // 找出队头 request 已 ready 的 peer。
        let peers_with_ready_subscriptions = get_peers_with_ready_subscriptions(
            runtime.clone(),
            config,
            cached_storage_server_summary.clone(),
            optimistic_fetches.clone(),
            lru_response_cache.clone(),
            request_moderator.clone(),
            storage.clone(),
            subscriptions.clone(),
            time_service.clone(),
        )
        .await?;

        // 没有 ready 请求时，本轮 subscription 处理完成。
        if peers_with_ready_subscriptions.is_empty() {
            return Ok(());
        }

        // 弹出 ready 请求并回复 peer。
        handle_ready_subscriptions(
            runtime.clone(),
            cached_storage_server_summary.clone(),
            config,
            optimistic_fetches.clone(),
            lru_response_cache.clone(),
            request_moderator.clone(),
            storage.clone(),
            subscriptions.clone(),
            time_service.clone(),
            peers_with_ready_subscriptions,
        )
        .await;
    }
}

/// 处理 ready subscription requests。
///
/// 对每个 ready peer，函数会从其 stream 中弹出队头请求，在 blocking task 中读取缺失数据并回复；
/// 回复成功后再推进 stream 的 known version/epoch 和 next index。
async fn handle_ready_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    config: StorageServiceConfig,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
    peers_with_ready_subscriptions: Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
) {
    // 为所有 ready peer 创建后台处理任务。
    let mut active_tasks = vec![];
    for (peer_network_id, target_ledger_info) in peers_with_ready_subscriptions {
        // 从该 peer 的 active stream 中弹出队头请求，并记录当前 known version。
        let subscription_request_and_known_version =
            subscriptions
                .get_mut(&peer_network_id)
                .map(|mut subscription_stream_requests| {
                    (
                        subscription_stream_requests.pop_first_pending_request(),
                        subscription_stream_requests.highest_known_version,
                    )
                });

        // 如果队头请求仍存在，则处理并回复。
        if let Some((Some(subscription_request), known_version)) =
            subscription_request_and_known_version
        {
            // clone 后台任务需要的共享状态。
            let cached_storage_server_summary = cached_storage_server_summary.clone();
            let optimistic_fetches = optimistic_fetches.clone();
            let lru_response_cache = lru_response_cache.clone();
            let request_moderator = request_moderator.clone();
            let storage = storage.clone();
            let subscriptions = subscriptions.clone();
            let time_service = time_service.clone();

            // storage 读取和响应构造可能阻塞，放入 blocking pool。
            let active_task = runtime.spawn_blocking(move || {
                // 保存请求起始时间和原始请求，用于 latency 指标。
                let subscription_start_time = subscription_request.request_start_time;
                let subscription_data_request = subscription_request.request.clone();

                // 构造缺失数据请求、回复 peer，并记录完整处理耗时。
                let handle_request = || {
                    // 根据当前 stream known version 和 target ledger info 构造普通 get 请求。
                    let missing_data_request = subscription_request
                        .get_storage_request_for_missing_data(
                            config,
                            known_version,
                            &target_ledger_info,
                        )?;

                    // 复用通用 notify helper，执行 request moderation、storage 读取和 RPC 回复。
                    let data_response = utils::notify_peer_of_new_data(
                        cached_storage_server_summary,
                        optimistic_fetches,
                        subscriptions.clone(),
                        lru_response_cache,
                        request_moderator,
                        storage,
                        time_service.clone(),
                        &peer_network_id,
                        missing_data_request,
                        target_ledger_info,
                        subscription_request.take_response_sender(),
                    )?;

                    // 回复成功后推进该 peer 的 subscription stream 状态。
                    if let Some(mut subscription_stream_requests) =
                        subscriptions.get_mut(&peer_network_id)
                    {
                        subscription_stream_requests
                            .update_known_version_and_epoch(&data_response)?;
                    }

                    Ok(())
                };
                let result = utils::execute_and_time_duration(
                    &metrics::SUBSCRIPTION_LATENCIES,
                    Some((&peer_network_id, &subscription_data_request)),
                    None,
                    handle_request,
                    Some(subscription_start_time),
                );

                // 失败只记录日志；请求 sender 已经在 notify helper 中被消费或随错误 drop。
                if let Err(error) = result {
                    warn!(LogSchema::new(LogEntry::SubscriptionResponse)
                        .error(&Error::UnexpectedErrorEncountered(error.to_string())));
                }
            });

            // 保存 task handle，稍后等待本轮所有 ready 请求完成。
            active_tasks.push(active_task);
        }
    }

    // 等待本轮所有 subscription 回复任务完成。
    join_all(active_tasks).await;
}

/// 找出当前可以处理的 subscriptions。
///
/// 返回 peer 及其应同步到的目标 ledger info。过期和无效 stream 会在本函数内从 active map 移除。
pub(crate) async fn get_peers_with_ready_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    config: StorageServiceConfig,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
) -> aptos_storage_service_types::Result<Vec<(PeerNetworkId, LedgerInfoWithSignatures)>, Error> {
    // 读取最新 summary；本节点没有 synced ledger info 时没有 subscription 可 ready。
    let latest_storage_summary = cached_storage_server_summary.load().clone();
    let highest_synced_ledger_info = match &latest_storage_summary.data_summary.synced_ledger_info {
        Some(ledger_info) => ledger_info.clone(),
        None => return Ok(vec![]),
    };
    let highest_synced_version = highest_synced_ledger_info.ledger_info().version();
    let highest_synced_epoch = highest_synced_ledger_info.ledger_info().epoch();

    // 将 active subscriptions 分为 expired、invalid 和 ready 三类。
    let (
        peers_with_expired_subscriptions,
        peers_with_invalid_subscriptions,
        peers_with_ready_subscriptions,
    ) = identify_expired_invalid_and_ready_subscriptions(
        runtime.clone(),
        config,
        cached_storage_server_summary.clone(),
        optimistic_fetches.clone(),
        subscriptions.clone(),
        lru_response_cache.clone(),
        request_moderator.clone(),
        storage.clone(),
        time_service.clone(),
        highest_synced_ledger_info,
        highest_synced_version,
        highest_synced_epoch,
    )
    .await;

    // 移除过期 stream。
    remove_expired_subscriptions(subscriptions.clone(), peers_with_expired_subscriptions);

    // 移除无效 stream。
    remove_invalid_subscriptions(subscriptions.clone(), peers_with_invalid_subscriptions);

    // ready stream 由调用方弹出队头请求并回复。
    Ok(peers_with_ready_subscriptions)
}

/// 从 active map 中识别 expired、invalid 和 ready subscriptions。
///
/// expired 只依赖 stream 时间；ready/invalid 还要看 peer known version/epoch 与本节点最高 synced
/// ledger info 的关系。
async fn identify_expired_invalid_and_ready_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    config: StorageServiceConfig,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    time_service: TimeService,
    highest_synced_ledger_info: LedgerInfoWithSignatures,
    highest_synced_version: Version,
    highest_synced_epoch: u64,
) -> (
    Vec<PeerNetworkId>,
    Vec<PeerNetworkId>,
    Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
) {
    // 收集未过期且队头 index ready 的 peer 进度。
    let mut peers_and_highest_synced_data = HashMap::new();
    let mut peers_with_expired_subscriptions = vec![];
    for subscription in subscriptions.iter() {
        // DashMap iterator 持有 entry guard，只复制必要值。
        let peer_network_id = *subscription.key();
        let subscription_stream_requests = subscription.value();

        // 未过期 stream 才可能 ready。
        if !subscription_stream_requests.is_expired(config.max_subscription_period_ms) {
            // 只有队头 index 等于 next index to serve 时才可服务。
            if subscription_stream_requests.first_request_ready_to_be_served() {
                let highest_known_version = subscription_stream_requests.highest_known_version;
                let highest_known_epoch = subscription_stream_requests.highest_known_epoch;

                // 保存 peer 当前已知进度，供 ready/invalid 判定。
                peers_and_highest_synced_data.insert(
                    peer_network_id,
                    (highest_known_version, highest_known_epoch),
                );
            }
        } else {
            // 过期 stream 稍后会被移除。
            peers_with_expired_subscriptions.push(peer_network_id);
        }
    }

    // 并行判断 ready 和 invalid。
    let (peers_with_ready_subscriptions, peers_with_invalid_subscriptions) =
        identify_ready_and_invalid_subscriptions(
            runtime,
            cached_storage_server_summary,
            optimistic_fetches,
            subscriptions,
            lru_response_cache,
            request_moderator,
            storage,
            time_service,
            highest_synced_ledger_info,
            highest_synced_version,
            highest_synced_epoch,
            peers_and_highest_synced_data,
        )
        .await;

    // 返回三类 peer，调用方负责移除和回复。
    (
        peers_with_expired_subscriptions,
        peers_with_invalid_subscriptions,
        peers_with_ready_subscriptions,
    )
}

/// 根据 peer known version/epoch 判断 subscription 是否 ready 或 invalid。
///
/// 跨 epoch 时必须先读取 peer 当前 epoch 的 ending ledger info，并让 peer 同步到该边界；
/// 如果 peer known version 已经不小于该 epoch ending version，则请求不尊重 epoch 边界，视为 invalid。
async fn identify_ready_and_invalid_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    time_service: TimeService,
    highest_synced_ledger_info: LedgerInfoWithSignatures,
    highest_synced_version: Version,
    highest_synced_epoch: u64,
    peers_and_highest_synced_data: HashMap<PeerNetworkId, (u64, u64)>,
) -> (
    Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
    Vec<PeerNetworkId>,
) {
    // 多个 blocking task 共享结果列表，用 mutex 保护 push。
    let peers_with_ready_subscriptions = Arc::new(Mutex::new(vec![]));
    let peers_with_invalid_subscriptions = Arc::new(Mutex::new(vec![]));

    // 为每个 peer 独立判断，避免单个 storage 读取阻塞其它 peer。
    let mut active_tasks = vec![];
    for (peer_network_id, (highest_known_version, highest_known_epoch)) in
        peers_and_highest_synced_data.into_iter()
    {
        // clone task 所需共享状态。
        let runtime = runtime.clone();
        let cached_storage_server_summary = cached_storage_server_summary.clone();
        let highest_synced_ledger_info = highest_synced_ledger_info.clone();
        let optimistic_fetches = optimistic_fetches.clone();
        let subscriptions = subscriptions.clone();
        let lru_response_cache = lru_response_cache.clone();
        let request_moderator = request_moderator.clone();
        let storage = storage.clone();
        let time_service = time_service.clone();
        let peers_with_invalid_subscriptions = peers_with_invalid_subscriptions.clone();
        let peers_with_ready_subscriptions = peers_with_ready_subscriptions.clone();

        // 可能需要同步读取 storage，因此在 blocking pool 中执行。
        let active_task = runtime.spawn_blocking(move || {
            // 只有本节点版本高于 peer known version，subscription 才可能 ready。
            if highest_known_version < highest_synced_version {
                if highest_known_epoch < highest_synced_epoch {
                    // peer 落在旧 epoch，需要先同步到其 epoch ending ledger info。
                    let epoch_ending_ledger_info = match utils::get_epoch_ending_ledger_info(
                        cached_storage_server_summary.clone(),
                        optimistic_fetches.clone(),
                        subscriptions.clone(),
                        highest_known_epoch,
                        lru_response_cache.clone(),
                        request_moderator.clone(),
                        &peer_network_id,
                        storage.clone(),
                        time_service.clone(),
                    ) {
                        Ok(epoch_ending_ledger_info) => epoch_ending_ledger_info,
                        Err(error) => {
                            // 读取 epoch ending 失败时跳过本轮，后续周期可重试。
                            error!(LogSchema::new(LogEntry::SubscriptionRefresh)
                                .error(&error)
                                .message(&format!(
                                    "Failed to get the epoch ending ledger info for epoch: {:?} !",
                                    highest_known_epoch
                                )));

                            return;
                        },
                    };

                    // peer known version 若已经越过 epoch ending，则该 subscription 不尊重 epoch 边界。
                    if epoch_ending_ledger_info.ledger_info().version() <= highest_known_version {
                        peers_with_invalid_subscriptions
                            .lock()
                            .push(peer_network_id);
                    } else {
                        peers_with_ready_subscriptions
                            .lock()
                            .push((peer_network_id, epoch_ending_ledger_info));
                    }
                } else {
                    peers_with_ready_subscriptions
                        .lock()
                        .push((peer_network_id, highest_synced_ledger_info.clone()));
                };
            }
        });

        // 保存 task handle，稍后等待所有判断完成。
        active_tasks.push(active_task);
    }

    // 等待所有 peer 判定结束。
    join_all(active_tasks).await;

    // 收集 ready/invalid 结果。
    let peers_with_invalid_subscriptions = peers_with_invalid_subscriptions.lock().deref().clone();
    let peers_with_ready_subscriptions = peers_with_ready_subscriptions.lock().deref().clone();

    (
        peers_with_ready_subscriptions,
        peers_with_invalid_subscriptions,
    )
}

/// 从 active map 中移除过期 subscription streams。
fn remove_expired_subscriptions(
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    peers_with_expired_subscriptions: Vec<PeerNetworkId>,
) {
    for peer_network_id in peers_with_expired_subscriptions {
        if subscriptions.remove(&peer_network_id).is_some() {
            increment_counter(
                &metrics::SUBSCRIPTION_EVENTS,
                peer_network_id.network_id(),
                SUBSCRIPTION_EXPIRE.into(),
            );
        }
    }
}

/// 从 active map 中移除无效 subscription streams。
fn remove_invalid_subscriptions(
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    peers_with_invalid_subscriptions: Vec<PeerNetworkId>,
) {
    for peer_network_id in peers_with_invalid_subscriptions {
        if let Some((peer_network_id, subscription_stream_requests)) =
            subscriptions.remove(&peer_network_id)
        {
            warn!(LogSchema::new(LogEntry::SubscriptionRefresh)
                .error(&Error::InvalidRequest(
                    "Mismatch between known version and epoch!".into()
                ))
                .message(&format!(
                    "Dropping invalid subscription stream with ID: {:?}, for peer: {:?}!",
                    subscription_stream_requests.subscription_stream_id(),
                    peer_network_id
                )));
        }
    }
}

/// 按网络更新 active subscription 数量指标。
fn update_active_subscription_metrics(
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
) {
    // 统计每个网络上的 active subscription 数。
    let mut num_validator_subscriptions = 0;
    let mut num_vfn_subscriptions = 0;
    let mut num_public_subscriptions = 0;
    for subscription in subscriptions.iter() {
        // subscription key 中包含 peer 网络类型。
        let peer_network_id = *subscription.key();

        // 按网络累加。
        match peer_network_id.network_id() {
            NetworkId::Validator => num_validator_subscriptions += 1,
            NetworkId::Vfn => num_vfn_subscriptions += 1,
            NetworkId::Public => num_public_subscriptions += 1,
        }
    }

    // 更新 gauge，缺少某网络请求时显式写 0。
    metrics::set_gauge(
        &metrics::SUBSCRIPTION_COUNT,
        NetworkId::Validator.as_str(),
        num_validator_subscriptions as u64,
    );
    metrics::set_gauge(
        &metrics::SUBSCRIPTION_COUNT,
        NetworkId::Vfn.as_str(),
        num_vfn_subscriptions as u64,
    );
    metrics::set_gauge(
        &metrics::SUBSCRIPTION_COUNT,
        NetworkId::Public.as_str(),
        num_public_subscriptions as u64,
    );
}
