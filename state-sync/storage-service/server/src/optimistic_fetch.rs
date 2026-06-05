// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    metrics,
    metrics::{increment_counter, OPTIMISTIC_FETCH_EXPIRE},
    moderator::RequestModerator,
    network::ResponseSender,
    storage::StorageReaderInterface,
    subscription::SubscriptionStreamRequests,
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
        TransactionDataRequestType, TransactionOutputsWithProofRequest,
        TransactionsOrOutputsWithProofRequest, TransactionsWithProofRequest,
    },
    responses::{StorageServerSummary, StorageServiceResponse},
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use futures::future::join_all;
use mini_moka::sync::Cache;
use std::{cmp::min, collections::HashMap, ops::Deref, sync::Arc, time::Instant};
use tokio::runtime::Handle;

/// peer 发起的 optimistic fetch 请求。
///
/// 请求表示 peer 已经同步到某个 known version/epoch，愿意等待本节点同步到更新数据后再回复。
/// handler 会把它放入 active map，后台 worker 周期性检查是否可满足或已超时。
pub struct OptimisticFetchRequest {
    /// 原始 storage service request，保留请求类型和 compression 标志。
    request: StorageServiceRequest,

    /// RPC response sender，被消费后用于回复等待中的 peer。
    response_sender: ResponseSender,

    /// optimistic fetch 创建时间，用于超时判断和 latency 指标。
    fetch_start_time: Instant,

    /// 时间源，测试可注入 mock time。
    time_service: TimeService,
}

impl OptimisticFetchRequest {
    pub fn new(
        request: StorageServiceRequest,
        response_sender: ResponseSender,
        time_service: TimeService,
    ) -> Self {
        Self {
            request,
            response_sender,
            fetch_start_time: time_service.now(),
            time_service,
        }
    }

    /// 根据新的 `target_ledger_info` 构造满足 optimistic fetch 的普通 storage request。
    ///
    /// optimistic fetch 请求只携带 peer 的 known version/epoch。真正回复时需要把它转换为
    /// `GetTransactions*` 或 v2 transaction data 请求，范围为 `(known_version, target_version]`，
    /// 并受对应 chunk size 限制。
    pub fn get_storage_request_for_missing_data(
        &self,
        config: StorageServiceConfig,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> aptos_storage_service_types::Result<StorageServiceRequest, Error> {
        // target 必须高于 peer 已知版本，否则没有新数据可返回。
        let known_version = self.highest_known_version();
        let target_version = target_ledger_info.ledger_info().version();
        if target_version <= known_version {
            return Err(Error::InvalidRequest(format!(
                "Target version: {:?} is not higher than known version: {:?}!",
                target_version, known_version
            )));
        }

        // 计算 peer 缺失的版本数量。
        let mut num_versions_to_fetch =
            target_version.checked_sub(known_version).ok_or_else(|| {
                Error::UnexpectedErrorEncountered(
                    "Number of versions to fetch has overflown!".into(),
                )
            })?;

        // 受请求类型对应 chunk size 限制，避免单次回复过大。
        num_versions_to_fetch = min(
            num_versions_to_fetch,
            self.max_chunk_size_for_request(config),
        );

        // 回复范围是 peer known version 之后的闭区间前缀。
        let start_version = known_version.checked_add(1).ok_or_else(|| {
            Error::UnexpectedErrorEncountered("Start version has overflown!".into())
        })?;
        let end_version = known_version
            .checked_add(num_versions_to_fetch)
            .ok_or_else(|| {
                Error::UnexpectedErrorEncountered("End version has overflown!".into())
            })?;

        // 按 optimistic fetch 原始请求类型构造普通 storage 请求。
        let data_request = match &self.request.data_request {
            DataRequest::GetNewTransactionOutputsWithProof(_) => {
                DataRequest::GetTransactionOutputsWithProof(TransactionOutputsWithProofRequest {
                    proof_version: target_version,
                    start_version,
                    end_version,
                })
            },
            DataRequest::GetNewTransactionsWithProof(request) => {
                DataRequest::GetTransactionsWithProof(TransactionsWithProofRequest {
                    proof_version: target_version,
                    start_version,
                    end_version,
                    include_events: request.include_events,
                })
            },
            DataRequest::GetNewTransactionsOrOutputsWithProof(request) => {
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
            DataRequest::GetNewTransactionDataWithProof(request) => {
                DataRequest::GetTransactionDataWithProof(GetTransactionDataWithProofRequest {
                    transaction_data_request_type: request.transaction_data_request_type,
                    proof_version: target_version,
                    start_version,
                    end_version,
                    max_response_bytes: request.max_response_bytes,
                })
            },
            request => unreachable!("Unexpected optimistic fetch request: {:?}", request),
        };
        let storage_request =
            StorageServiceRequest::new(data_request, self.request.use_compression);
        Ok(storage_request)
    }

    /// 返回 peer 在发起 optimistic fetch 时声明的最高已知 version。
    fn highest_known_version(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::GetNewTransactionOutputsWithProof(request) => request.known_version,
            DataRequest::GetNewTransactionsWithProof(request) => request.known_version,
            DataRequest::GetNewTransactionsOrOutputsWithProof(request) => request.known_version,
            DataRequest::GetNewTransactionDataWithProof(request) => request.known_version,
            request => unreachable!("Unexpected optimistic fetch request: {:?}", request),
        }
    }

    /// 返回 peer 在发起 optimistic fetch 时声明的最高已知 epoch。
    fn highest_known_epoch(&self) -> u64 {
        match &self.request.data_request {
            DataRequest::GetNewTransactionOutputsWithProof(request) => request.known_epoch,
            DataRequest::GetNewTransactionsWithProof(request) => request.known_epoch,
            DataRequest::GetNewTransactionsOrOutputsWithProof(request) => request.known_epoch,
            DataRequest::GetNewTransactionDataWithProof(request) => request.known_epoch,
            request => unreachable!("Unexpected optimistic fetch request: {:?}", request),
        }
    }

    /// 根据请求类型返回 optimistic fetch 回复允许的最大 chunk size。
    ///
    /// transactions-or-outputs 和 output 请求使用 output chunk 上限，transaction 请求使用 transaction 上限。
    fn max_chunk_size_for_request(&self, config: StorageServiceConfig) -> u64 {
        match &self.request.data_request {
            DataRequest::GetNewTransactionOutputsWithProof(_) => {
                config.max_transaction_output_chunk_size
            },
            DataRequest::GetNewTransactionsWithProof(_) => config.max_transaction_chunk_size,
            DataRequest::GetNewTransactionsOrOutputsWithProof(_) => {
                config.max_transaction_output_chunk_size
            },
            DataRequest::GetNewTransactionDataWithProof(request) => {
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
            request => unreachable!("Unexpected optimistic fetch request: {:?}", request),
        }
    }

    /// 判断 optimistic fetch 是否已经超过等待时间。
    fn is_expired(&self, timeout_ms: u64) -> bool {
        let current_time = self.time_service.now();
        let elapsed_time = current_time
            .duration_since(self.fetch_start_time)
            .as_millis();
        elapsed_time > timeout_ms as u128
    }

    /// 消费请求并取出 response sender。
    ///
    /// sender 是 oneshot，取出后必须要么发送响应，要么让它 drop 以关闭 RPC。
    pub fn take_response_sender(self) -> ResponseSender {
        self.response_sender
    }
}

/// 处理当前 active optimistic fetches。
///
/// 函数先更新 active 数量指标，再找出已经 ready 的请求，并把它们移出 active map 后回复 peer。
pub(crate) async fn handle_active_optimistic_fetches<T: StorageReaderInterface>(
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
    // 按网络更新 active optimistic fetch 数量。
    update_optimistic_fetch_metrics(optimistic_fetches.clone());

    // 找出已经可回复的 optimistic fetch。
    let peers_with_ready_optimistic_fetches = get_peers_with_ready_optimistic_fetches(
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

    // 从 active map 中移除并异步回复 ready 请求。
    handle_ready_optimistic_fetches(
        runtime,
        cached_storage_server_summary,
        config,
        optimistic_fetches,
        lru_response_cache,
        request_moderator,
        storage,
        subscriptions,
        time_service,
        peers_with_ready_optimistic_fetches,
    )
    .await;

    Ok(())
}

/// 处理 ready optimistic fetches。
///
/// 对每个 ready peer，只有当 active map 中的请求仍落后于目标版本时才移除并回复。这避免检查期间
/// peer 发来更新的 optimistic fetch 被旧 ready 结果误删。
pub(crate) async fn handle_ready_optimistic_fetches<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    config: StorageServiceConfig,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
    peers_with_ready_optimistic_fetches: Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
) {
    for (peer_network_id, target_ledger_info) in peers_with_ready_optimistic_fetches {
        // 仅在 active 请求仍低于目标版本时移除，防止覆盖检查期间的新请求。
        let ready_optimistic_fetch =
            optimistic_fetches.remove_if(&peer_network_id, |_, optimistic_fetch| {
                optimistic_fetch.highest_known_version()
                    < target_ledger_info.ledger_info().version()
            });

        // 移除成功后，在 blocking task 中构造响应并回复 peer。
        if let Some((_, optimistic_fetch)) = ready_optimistic_fetch {
            // clone 后台任务需要的共享状态。
            let cached_storage_server_summary = cached_storage_server_summary.clone();
            let optimistic_fetches = optimistic_fetches.clone();
            let lru_response_cache = lru_response_cache.clone();
            let request_moderator = request_moderator.clone();
            let storage = storage.clone();
            let subscriptions = subscriptions.clone();
            let time_service = time_service.clone();

            // storage 读取和响应构造可能阻塞，因此放入 blocking pool。
            runtime.spawn_blocking(move || {
                // 保留创建时间和原请求，用于 latency 指标 label。
                let optimistic_fetch_start_time = optimistic_fetch.fetch_start_time;
                let optimistic_fetch_request = optimistic_fetch.request.clone();

                // 构造缺失数据请求并回复 peer，整个过程计入 optimistic fetch latency。
                let handle_request = || {
                    // 根据 target ledger info 转换为普通 storage request。
                    let missing_data_request = optimistic_fetch
                        .get_storage_request_for_missing_data(config, &target_ledger_info)?;

                    // 复用通用 notify helper，执行 request moderation、storage 读取和 RPC 回复。
                    utils::notify_peer_of_new_data(
                        cached_storage_server_summary.clone(),
                        optimistic_fetches.clone(),
                        subscriptions.clone(),
                        lru_response_cache.clone(),
                        request_moderator.clone(),
                        storage.clone(),
                        time_service.clone(),
                        &peer_network_id,
                        missing_data_request,
                        target_ledger_info,
                        optimistic_fetch.take_response_sender(),
                    )
                };
                let result = utils::execute_and_time_duration(
                    &metrics::OPTIMISTIC_FETCH_LATENCIES,
                    Some((&peer_network_id, &optimistic_fetch_request)),
                    None,
                    handle_request,
                    Some(optimistic_fetch_start_time),
                );

                // 回复失败只记录日志；sender 已被消费，无法再重试同一 RPC。
                if let Err(error) = result {
                    warn!(LogSchema::new(LogEntry::OptimisticFetchResponse)
                        .error(&Error::UnexpectedErrorEncountered(error.to_string())));
                }
            });
        }
    }
}

/// 找出当前可以处理的 optimistic fetches。
///
/// 返回 peer 及其应同步到的目标 ledger info。过期和无效请求会在本函数内从 active map 移除。
pub(crate) async fn get_peers_with_ready_optimistic_fetches<T: StorageReaderInterface>(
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
    // 读取最新 summary；如果本节点还没有 synced ledger info，则没有请求可 ready。
    let latest_storage_summary = cached_storage_server_summary.load().clone();
    let highest_synced_ledger_info = match &latest_storage_summary.data_summary.synced_ledger_info {
        Some(ledger_info) => ledger_info.clone(),
        None => return Ok(vec![]),
    };

    // 把 active 请求分为 expired、invalid 和 ready 三类。
    let (
        peers_with_expired_optimistic_fetches,
        peers_with_invalid_optimistic_fetches,
        peers_with_ready_optimistic_fetches,
    ) = identify_expired_invalid_and_ready_fetches(
        runtime,
        config,
        cached_storage_server_summary,
        optimistic_fetches.clone(),
        subscriptions,
        lru_response_cache,
        request_moderator,
        storage,
        time_service,
        highest_synced_ledger_info,
    )
    .await;

    // 过期请求直接移除并记录 expire 指标。
    removed_expired_optimistic_fetches(
        optimistic_fetches.clone(),
        peers_with_expired_optimistic_fetches,
    );

    // 无效请求移除并记录日志。
    remove_invalid_optimistic_fetches(optimistic_fetches, peers_with_invalid_optimistic_fetches);

    // ready 请求由调用方负责回复。
    Ok(peers_with_ready_optimistic_fetches)
}

/// 从 active map 中识别 expired、invalid 和 ready optimistic fetches。
///
/// expired 只依赖请求创建时间；invalid/ready 需要读取 epoch ending 信息，因此拆给后续并行任务处理。
async fn identify_expired_invalid_and_ready_fetches<T: StorageReaderInterface>(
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
) -> (
    Vec<PeerNetworkId>,
    Vec<PeerNetworkId>,
    Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
) {
    // 先收集未过期请求中 peer 声明的 known version/epoch。
    let mut peers_and_highest_synced_data = HashMap::new();
    let mut peers_with_expired_optimistic_fetches = vec![];
    for optimistic_fetch in optimistic_fetches.iter() {
        // DashMap iterator 持有 entry guard，只复制必要值。
        let peer_network_id = *optimistic_fetch.key();
        let optimistic_fetch = optimistic_fetch.value();

        // 未过期请求进入 ready/invalid 判定。
        if !optimistic_fetch.is_expired(config.max_optimistic_fetch_period_ms) {
            let highest_known_version = optimistic_fetch.highest_known_version();
            let highest_known_epoch = optimistic_fetch.highest_known_epoch();

            // 保存 peer 视角的同步进度。
            peers_and_highest_synced_data.insert(
                peer_network_id,
                (highest_known_version, highest_known_epoch),
            );
        } else {
            // 已过期请求稍后会从 active map 删除。
            peers_with_expired_optimistic_fetches.push(peer_network_id);
        }
    }

    // 对未过期请求并行判断 ready/invalid。
    let (peers_with_ready_optimistic_fetches, peers_with_invalid_optimistic_fetches) =
        identify_ready_and_invalid_optimistic_fetches(
            runtime,
            cached_storage_server_summary,
            optimistic_fetches,
            subscriptions,
            lru_response_cache,
            request_moderator,
            storage,
            time_service,
            highest_synced_ledger_info,
            peers_and_highest_synced_data,
        )
        .await;

    // 返回三类 peer，调用方负责移除和回复。
    (
        peers_with_expired_optimistic_fetches,
        peers_with_invalid_optimistic_fetches,
        peers_with_ready_optimistic_fetches,
    )
}

/// 根据 peer known version/epoch 判断 optimistic fetch 是否 ready 或 invalid。
///
/// 如果本节点已跨越 peer known epoch，需要先读取该 epoch 的 ending ledger info，确保回复遵守 epoch 边界；
/// 如果 peer known version 已经不小于该 epoch ending version，则请求无效。
async fn identify_ready_and_invalid_optimistic_fetches<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    time_service: TimeService,
    highest_synced_ledger_info: LedgerInfoWithSignatures,
    peers_and_highest_synced_data: HashMap<PeerNetworkId, (u64, u64)>,
) -> (
    Vec<(PeerNetworkId, LedgerInfoWithSignatures)>,
    Vec<PeerNetworkId>,
) {
    // 多个 blocking task 共享结果列表，用 mutex 保护 push。
    let peers_with_ready_optimistic_fetches = Arc::new(Mutex::new(vec![]));
    let peers_with_invalid_optimistic_fetches = Arc::new(Mutex::new(vec![]));

    // 本节点当前最高 synced 位置。
    let highest_synced_version = highest_synced_ledger_info.ledger_info().version();
    let highest_synced_epoch = highest_synced_ledger_info.ledger_info().epoch();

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
        let peers_with_invalid_optimistic_fetches = peers_with_invalid_optimistic_fetches.clone();
        let peers_with_ready_optimistic_fetches = peers_with_ready_optimistic_fetches.clone();

        // 可能需要同步读取 storage，因此在 blocking pool 中执行。
        let active_task = runtime.spawn_blocking(move || {
            // 只有本节点版本高于 peer known version，fetch 才可能 ready。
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
                            error!(LogSchema::new(LogEntry::OptimisticFetchRefresh)
                                .error(&error)
                                .message(&format!(
                                    "Failed to get the epoch ending ledger info for epoch: {:?} !",
                                    highest_known_epoch
                                )));

                            return;
                        },
                    };

                    // peer known version 若已经越过 epoch ending，则该 optimistic fetch 不尊重 epoch 边界。
                    if epoch_ending_ledger_info.ledger_info().version() <= highest_known_version {
                        peers_with_invalid_optimistic_fetches
                            .lock()
                            .push(peer_network_id);
                    } else {
                        peers_with_ready_optimistic_fetches
                            .lock()
                            .push((peer_network_id, epoch_ending_ledger_info));
                    }
                } else {
                    peers_with_ready_optimistic_fetches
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
    let peers_with_invalid_optimistic_fetches =
        peers_with_invalid_optimistic_fetches.lock().deref().clone();
    let peers_with_ready_optimistic_fetches =
        peers_with_ready_optimistic_fetches.lock().deref().clone();

    (
        peers_with_ready_optimistic_fetches,
        peers_with_invalid_optimistic_fetches,
    )
}

/// 从 active map 中移除已过期 optimistic fetches。
fn removed_expired_optimistic_fetches(
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    peers_with_expired_optimistic_fetches: Vec<PeerNetworkId>,
) {
    for peer_network_id in peers_with_expired_optimistic_fetches {
        if optimistic_fetches.remove(&peer_network_id).is_some() {
            increment_counter(
                &metrics::OPTIMISTIC_FETCH_EVENTS,
                peer_network_id.network_id(),
                OPTIMISTIC_FETCH_EXPIRE.into(),
            );
        }
    }
}

/// 从 active map 中移除无效 optimistic fetches。
fn remove_invalid_optimistic_fetches(
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    peers_with_invalid_optimistic_fetches: Vec<PeerNetworkId>,
) {
    for peer_network_id in peers_with_invalid_optimistic_fetches {
        if let Some((peer_network_id, optimistic_fetch)) =
            optimistic_fetches.remove(&peer_network_id)
        {
            warn!(LogSchema::new(LogEntry::OptimisticFetchRefresh)
                .error(&Error::InvalidRequest(
                    "Mismatch between known version and epoch!".into()
                ))
                .request(&optimistic_fetch.request)
                .message(&format!(
                    "Dropping invalid optimistic fetch request for peer: {:?}!",
                    peer_network_id
                )));
        }
    }
}

/// 按网络更新 active optimistic fetch 数量指标。
fn update_optimistic_fetch_metrics(
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
) {
    // 统计每个网络上的 active optimistic fetch 数。
    let mut num_validator_optimistic_fetches = 0;
    let mut num_vfn_optimistic_fetches = 0;
    let mut num_public_optimistic_fetches = 0;
    for optimistic_fetch in optimistic_fetches.iter() {
        // optimistic fetch key 中包含 peer 网络类型。
        let peer_network_id = optimistic_fetch.key();

        // 按网络累加。
        match peer_network_id.network_id() {
            NetworkId::Validator => num_validator_optimistic_fetches += 1,
            NetworkId::Vfn => num_vfn_optimistic_fetches += 1,
            NetworkId::Public => num_public_optimistic_fetches += 1,
        }
    }

    // 更新 gauge，缺少某网络请求时显式写 0。
    metrics::set_gauge(
        &metrics::OPTIMISTIC_FETCH_COUNT,
        NetworkId::Validator.as_str(),
        num_validator_optimistic_fetches as u64,
    );
    metrics::set_gauge(
        &metrics::OPTIMISTIC_FETCH_COUNT,
        NetworkId::Vfn.as_str(),
        num_vfn_optimistic_fetches as u64,
    );
    metrics::set_gauge(
        &metrics::OPTIMISTIC_FETCH_COUNT,
        NetworkId::Public.as_str(),
        num_public_optimistic_fetches as u64,
    );
}
