// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::{
    logging::{LogEntry, LogSchema},
    network::StorageServiceNetworkEvents,
    subscription::SubscriptionStreamRequests,
};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::{
    config::{StateSyncConfig, StorageServiceConfig},
    network_id::PeerNetworkId,
};
use aptos_logger::prelude::*;
use aptos_network::application::storage::PeersAndMetadata;
use aptos_storage_service_notifications::StorageServiceNotificationListener;
use aptos_storage_service_types::{
    requests::StorageServiceRequest,
    responses::{ProtocolMetadata, StorageServerSummary, StorageServiceResponse},
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use error::Error;
use futures::stream::StreamExt;
use handler::Handler;
use mini_moka::sync::Cache;
use moderator::RequestModerator;
use optimistic_fetch::OptimisticFetchRequest;
use std::{ops::Deref, sync::Arc, time::Duration};
use storage::StorageReaderInterface;
use thiserror::Error;
use tokio::runtime::Handle;

mod error;
mod handler;
mod logging;
pub mod metrics;
mod moderator;
pub mod network;
mod optimistic_fetch;
pub mod storage;
mod subscription;
mod utils;

#[cfg(test)]
mod tests;

// cache 更新通知队列深度限制为 1：optimistic/subscription handler 每次都会读取最新 summary 缓存，
// 因此没有必要为每次 commit 都排队。若有 X 个 pending notifications，第一个会基于最新版本刷新，
// 后续 X-1 个看到的版本不变，只会空转并浪费 CPU。
const CACHED_SUMMARY_UPDATE_CHANNEL_SIZE: usize = 1;

/// storage service 的 server-side actor。
///
/// 该 actor 接收网络 RPC，请求本地 storage，维护 summary cache、LRU response cache、optimistic fetch
/// 和 subscription 等等待新数据状态，并周期性刷新 request moderator。
pub struct StorageServiceServer<T> {
    /// 来自网络层的 storage service request stream。
    network_requests: StorageServiceNetworkEvents,

    /// 本地 storage reader。
    storage: T,

    /// storage service 配置。
    storage_service_config: StorageServiceConfig,

    /// 时间源，用于 ticker、timeout 和测试。
    time_service: TimeService,

    /// storage server summary 缓存，避免每个请求都访问 DB。
    ///
    /// 该缓存会周期性刷新，也会在 state sync commit notification 到达时刷新。
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,

    /// 常见 storage response 的 LRU cache。
    ///
    /// 这里缓存的是已经序列化/压缩策略确定后的协议 response，不只是原始 DB 数据。
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,

    /// 等待新数据的 active optimistic fetches。
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,

    /// 等待新数据的 active subscriptions。
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,

    /// 入站 peer 请求审核器。
    request_moderator: Arc<RequestModerator>,

    /// state sync commit notification listener。
    storage_service_listener: Option<StorageServiceNotificationListener>,

    /// 用于 spawn async 和 blocking task 的 Tokio runtime handle。
    runtime: Handle,
}

impl<T: StorageReaderInterface + Send + Sync> StorageServiceServer<T> {
    pub fn new(
        config: StateSyncConfig,
        runtime: Handle,
        storage: T,
        time_service: TimeService,
        peers_and_metadata: Arc<PeersAndMetadata>,
        network_requests: StorageServiceNetworkEvents,
        storage_service_listener: StorageServiceNotificationListener,
    ) -> Self {
        // 拆分 state sync 配置中的 data client 与 storage service 子配置。
        let aptos_data_client_config = config.aptos_data_client;
        let storage_service_config = config.storage_service;

        // 初始化共享组件；summary 初始为空，后续 refresher 会填充真实数据。
        let cached_storage_server_summary =
            Arc::new(ArcSwap::from(Arc::new(StorageServerSummary::default())));
        let optimistic_fetches = Arc::new(DashMap::new());
        let lru_response_cache = Cache::new(storage_service_config.max_lru_cache_size);
        let subscriptions = Arc::new(DashMap::new());
        let request_moderator = Arc::new(RequestModerator::new(
            aptos_data_client_config,
            cached_storage_server_summary.clone(),
            peers_and_metadata,
            storage_service_config,
            time_service.clone(),
        ));
        let storage_service_listener = Some(storage_service_listener);

        Self {
            network_requests,
            storage,
            storage_service_config,
            time_service,
            cached_storage_server_summary,
            lru_response_cache,
            optimistic_fetches,
            subscriptions,
            request_moderator,
            storage_service_listener,
            runtime,
        }
    }

    /// 启动所有持续运行的后台任务。
    ///
    /// 包括 summary cache refresher、optimistic fetch handler、subscription handler 和 request moderator
    /// 的 peer 状态 refresher。
    async fn spawn_continuous_storage_summary_tasks(&mut self) {
        // 创建 summary 更新通知 channel，用于唤醒 optimistic fetch 和 subscription handler。
        let (cache_update_notifier_optimistic_fetch, cache_update_listener_optimistic_fetch) =
            aptos_channel::new(QueueStyle::LIFO, CACHED_SUMMARY_UPDATE_CHANNEL_SIZE, None);
        let (cache_update_notifier_subscription, cache_update_listener_subscription) =
            aptos_channel::new(QueueStyle::LIFO, CACHED_SUMMARY_UPDATE_CHANNEL_SIZE, None);

        // 启动 summary cache refresher。
        let cache_update_notifiers = vec![
            cache_update_notifier_optimistic_fetch.clone(),
            cache_update_notifier_subscription.clone(),
        ];
        self.spawn_storage_summary_refresher(cache_update_notifiers)
            .await;

        // 启动 optimistic fetch handler。
        self.spawn_optimistic_fetch_handler(cache_update_listener_optimistic_fetch)
            .await;

        // 启动 subscription handler。
        self.spawn_subscription_handler(cache_update_listener_subscription)
            .await;

        // 启动 request moderator 的状态刷新任务。
        self.spawn_moderator_peer_refresher().await;
    }

    /// 启动持续刷新 cached storage server summary 的任务。
    ///
    /// 任务同时监听周期 ticker 和 state sync commit notification。summary 变化时会更新 `ArcSwap`
    /// 缓存并通知等待新数据的后台 handler。
    async fn spawn_storage_summary_refresher(
        &mut self,
        cache_update_notifiers: Vec<aptos_channel::Sender<(), CachedSummaryUpdateNotification>>,
    ) {
        // clone 任务需要的共享状态。
        let cached_storage_server_summary = self.cached_storage_server_summary.clone();
        let config = self.storage_service_config;
        let storage = self.storage.clone();
        let time_service = self.time_service.clone();

        // listener 只能被一个任务消费，因此从 server 中 take 出来。
        let mut storage_service_listener = self
            .storage_service_listener
            .take()
            .expect("The storage service listener must be present!");

        // spawn 非终止任务，生命周期跟随 runtime。
        self.runtime.spawn(async move {
            // 创建周期刷新 ticker。
            let duration = Duration::from_millis(config.storage_summary_refresh_interval_ms);
            let ticker = time_service.interval(duration);
            futures::pin_mut!(ticker);

            // 周期或 commit notification 任一触发都会刷新 summary。
            loop {
                futures::select! {
                    _ = ticker.select_next_some() => {
                        // 周期刷新 summary cache。
                        refresh_cached_storage_summary(
                            cached_storage_server_summary.clone(),
                            storage.clone(),
                            config,
                            cache_update_notifiers.clone(),
                        )
                    },
                    notification = storage_service_listener.select_next_some() => {
                        trace!(LogSchema::new(LogEntry::ReceivedCommitNotification)
                            .message(&format!(
                                "Received commit notification for highest synced version: {:?}.",
                                notification.highest_synced_version
                            ))
                        );

                        // commit 后立即刷新，减少等待新数据请求的额外延迟。
                        refresh_cached_storage_summary(
                            cached_storage_server_summary.clone(),
                            storage.clone(),
                            config,
                            cache_update_notifiers.clone(),
                        )
                    },
                }
            }
        });
    }

    /// 启动持续处理 optimistic fetches 的任务。
    ///
    /// 任务在周期 ticker 或 summary 更新通知到达时扫描 active optimistic fetch map。
    async fn spawn_optimistic_fetch_handler(
        &mut self,
        mut cached_summary_update_listener: aptos_channel::Receiver<
            (),
            CachedSummaryUpdateNotification,
        >,
    ) {
        // clone 任务需要的共享状态。
        let runtime = self.runtime.clone();
        let cached_storage_server_summary = self.cached_storage_server_summary.clone();
        let config = self.storage_service_config;
        let optimistic_fetches = self.optimistic_fetches.clone();
        let lru_response_cache = self.lru_response_cache.clone();
        let request_moderator = self.request_moderator.clone();
        let storage = self.storage.clone();
        let subscriptions = self.subscriptions.clone();
        let time_service = self.time_service.clone();

        // spawn 非终止任务，生命周期跟随 runtime。
        self.runtime
            .spawn(async move {
                // 使用 summary refresh interval 作为兜底扫描周期。
                let duration = Duration::from_millis(config.storage_summary_refresh_interval_ms);
                let ticker = time_service.interval(duration);
                futures::pin_mut!(ticker);

                // 周期和 cache update 都会触发 active optimistic fetch 检查。
                loop {
                    futures::select! {
                        _ = ticker.select_next_some() => {
                            // 周期处理 optimistic fetches。
                            handle_active_optimistic_fetches(
                                runtime.clone(),
                                cached_storage_server_summary.clone(),
                                config,
                                optimistic_fetches.clone(),
                                lru_response_cache.clone(),
                                request_moderator.clone(),
                                storage.clone(),
                                subscriptions.clone(),
                                time_service.clone(),
                            ).await;
                        },
                        notification = cached_summary_update_listener.select_next_some() => {
                            trace!(LogSchema::new(LogEntry::ReceivedCacheUpdateNotification)
                                .message(&format!("Received cache update notification for optimistic fetch handler! Highest synced version: {:?}", notification.highest_synced_version))
                            );

                            // summary 更新后立即处理 optimistic fetches。
                            handle_active_optimistic_fetches(
                                runtime.clone(),
                                cached_storage_server_summary.clone(),
                                config,
                                optimistic_fetches.clone(),
                                lru_response_cache.clone(),
                                request_moderator.clone(),
                                storage.clone(),
                                subscriptions.clone(),
                                time_service.clone(),
                            ).await;
                        },
                    }
                }
            });
    }

    /// 启动持续处理 subscriptions 的任务。
    ///
    /// 任务在周期 ticker 或 summary 更新通知到达时扫描 active subscription streams。
    async fn spawn_subscription_handler(
        &mut self,
        mut cached_summary_update_listener: aptos_channel::Receiver<
            (),
            CachedSummaryUpdateNotification,
        >,
    ) {
        // clone 任务需要的共享状态。
        let runtime = self.runtime.clone();
        let cached_storage_server_summary = self.cached_storage_server_summary.clone();
        let config = self.storage_service_config;
        let optimistic_fetches = self.optimistic_fetches.clone();
        let lru_response_cache = self.lru_response_cache.clone();
        let request_moderator = self.request_moderator.clone();
        let storage = self.storage.clone();
        let subscriptions = self.subscriptions.clone();
        let time_service = self.time_service.clone();

        // spawn 非终止任务，生命周期跟随 runtime。
        self.runtime
            .spawn(async move {
                // 使用 summary refresh interval 作为兜底扫描周期。
                let duration = Duration::from_millis(config.storage_summary_refresh_interval_ms);
                let ticker = time_service.interval(duration);
                futures::pin_mut!(ticker);

                // 周期和 cache update 都会触发 active subscription 检查。
                loop {
                    futures::select! {
                        _ = ticker.select_next_some() => {
                            // 周期处理 subscriptions。
                            handle_active_subscriptions(
                                runtime.clone(),
                                cached_storage_server_summary.clone(),
                                config,
                                optimistic_fetches.clone(),
                                lru_response_cache.clone(),
                                request_moderator.clone(),
                                storage.clone(),
                                subscriptions.clone(),
                                time_service.clone(),
                            ).await;
                        },
                        notification = cached_summary_update_listener.select_next_some() => {
                            trace!(LogSchema::new(LogEntry::ReceivedCacheUpdateNotification)
                                .message(&format!("Received cache update notification for subscription handler! Highest synced version: {:?}", notification.highest_synced_version))
                            );

                            // summary 更新后立即处理 subscriptions。
                            handle_active_subscriptions(
                                                                runtime.clone(),
                                cached_storage_server_summary.clone(),
                                config,
                                optimistic_fetches.clone(),
                                lru_response_cache.clone(),
                                request_moderator.clone(),
                                storage.clone(),
                                subscriptions.clone(),
                                time_service.clone(),
                            ).await;
                        },
                    }
                }
            });
    }

    /// 启动持续刷新 request moderator 中 unhealthy peer 状态的任务。
    ///
    /// 任务会解封达到退避时间的 peer，并回收已断连 peer 的状态。
    async fn spawn_moderator_peer_refresher(&mut self) {
        // clone 任务需要的共享状态。
        let config = self.storage_service_config;
        let request_moderator = self.request_moderator.clone();
        let time_service = self.time_service.clone();

        // spawn 非终止任务，生命周期跟随 runtime。
        self.runtime.spawn(async move {
            // 创建 moderator refresh ticker。
            let duration = Duration::from_millis(config.request_moderator_refresh_interval_ms);
            let ticker = time_service.interval(duration);
            futures::pin_mut!(ticker);

            // 周期刷新 peer 状态。
            loop {
                ticker.next().await;

                // 执行 ignored peer 解封和断连 peer 回收。
                if let Err(error) = request_moderator.refresh_unhealthy_peer_states() {
                    error!(LogSchema::new(LogEntry::RequestModeratorRefresh)
                        .error(&error)
                        .message("Failed to refresh the request moderator!"));
                }
            }
        });
    }

    /// 启动 storage service server 主循环。
    ///
    /// 后台任务先启动，然后主循环持续消费网络请求。每个请求在 blocking pool 中处理，避免同步 storage
    /// 读取阻塞 async runtime。
    pub async fn start(mut self) {
        // 启动 summary、optimistic fetch、subscription 和 moderator 后台任务。
        self.spawn_continuous_storage_summary_tasks().await;

        // 持续处理网络请求。
        while let Some(network_request) = self.network_requests.next().await {
            // handler 内部包含同步 DB 读取和响应构造，放入 blocking pool 避免饿死同 runtime 的 async 任务。
            let storage = self.storage.clone();
            let config = self.storage_service_config;
            let cached_storage_server_summary = self.cached_storage_server_summary.clone();
            let optimistic_fetches = self.optimistic_fetches.clone();
            let subscriptions = self.subscriptions.clone();
            let lru_response_cache = self.lru_response_cache.clone();
            let request_moderator = self.request_moderator.clone();
            let time_service = self.time_service.clone();
            self.runtime.spawn_blocking(move || {
                Handler::new(
                    cached_storage_server_summary,
                    optimistic_fetches,
                    lru_response_cache,
                    request_moderator,
                    storage,
                    subscriptions,
                    time_service,
                )
                .process_request_and_respond(
                    config,
                    network_request.peer_network_id,
                    network_request.protocol_id,
                    network_request.storage_service_request,
                    network_request.response_sender,
                );
            });
        }
    }

    #[cfg(test)]
    /// 返回 request moderator，供测试检查内部状态。
    pub(crate) fn get_request_moderator(&self) -> Arc<RequestModerator> {
        self.request_moderator.clone()
    }

    #[cfg(test)]
    /// 返回 active optimistic fetch map，供测试检查内部状态。
    pub(crate) fn get_optimistic_fetches(
        &self,
    ) -> Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>> {
        self.optimistic_fetches.clone()
    }

    #[cfg(test)]
    /// 返回 active subscription map，供测试检查内部状态。
    pub(crate) fn get_subscriptions(
        &self,
    ) -> Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>> {
        self.subscriptions.clone()
    }
}

/// 包装 active optimistic fetch 处理，并记录错误。
async fn handle_active_optimistic_fetches<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    config: StorageServiceConfig,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
) {
    if let Err(error) = optimistic_fetch::handle_active_optimistic_fetches(
        runtime,
        cached_storage_server_summary,
        config,
        optimistic_fetches,
        lru_response_cache,
        request_moderator,
        storage,
        subscriptions,
        time_service,
    )
    .await
    {
        error!(LogSchema::new(LogEntry::OptimisticFetchRefresh)
            .error(&error)
            .message("Failed to handle active optimistic fetches!"));
    }
}

/// 包装 active subscription 处理，并记录错误。
async fn handle_active_subscriptions<T: StorageReaderInterface>(
    runtime: Handle,
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    config: StorageServiceConfig,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    time_service: TimeService,
) {
    if let Err(error) = subscription::handle_active_subscriptions(
        runtime,
        cached_storage_server_summary,
        config,
        optimistic_fetches,
        lru_response_cache,
        request_moderator,
        storage,
        subscriptions,
        time_service,
    )
    .await
    {
        error!(LogSchema::new(LogEntry::SubscriptionRequest)
            .error(&error)
            .message("Failed to handle active subscriptions!"));
    }
}

/// 刷新 cached storage server summary，并向等待新数据 handler 发送通知。
///
/// 只有新 summary 与旧 summary 不同时才更新缓存和发送通知，避免无意义唤醒。
pub(crate) fn refresh_cached_storage_summary<T: StorageReaderInterface>(
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    storage: T,
    storage_config: StorageServiceConfig,
    cache_update_notifiers: Vec<aptos_channel::Sender<(), CachedSummaryUpdateNotification>>,
) {
    // 从 storage 读取新的 data summary。
    let new_data_summary = match storage.get_data_summary() {
        Ok(data_summary) => data_summary,
        Err(error) => {
            error!(LogSchema::new(LogEntry::StorageSummaryRefresh)
                .error(&Error::StorageErrorEncountered(error.to_string()))
                .message("Failed to refresh the cached storage summary!"));
            return;
        },
    };

    // protocol metadata 来自本地配置，描述 server 可接受的最大 chunk。
    let new_protocol_metadata = ProtocolMetadata {
        max_epoch_chunk_size: storage_config.max_epoch_chunk_size,
        max_transaction_chunk_size: storage_config.max_transaction_chunk_size,
        max_state_chunk_size: storage_config.max_state_chunk_size,
        max_transaction_output_chunk_size: storage_config.max_transaction_output_chunk_size,
    };

    // 组合协议能力和当前数据范围。
    let new_storage_server_summary = StorageServerSummary {
        protocol_metadata: new_protocol_metadata,
        data_summary: new_data_summary,
    };

    // summary 变化时才发布新快照并通知等待新数据的 handler。
    let existing_storage_server_summary = cached_storage_server_summary.load().clone();
    if existing_storage_server_summary.deref().clone() != new_storage_server_summary {
        // 原子替换 summary 缓存。
        cached_storage_server_summary.store(Arc::new(new_storage_server_summary.clone()));

        // 通知携带新的最高 synced version，方便日志定位。
        let highest_synced_version = new_storage_server_summary
            .data_summary
            .get_synced_ledger_info_version();
        let update_notification = CachedSummaryUpdateNotification::new(highest_synced_version);

        // 唤醒 optimistic fetch 和 subscription handler；队列满时底层 LIFO 只保留最新通知。
        for cached_summary_update_notifier in cache_update_notifiers {
            if let Err(error) = cached_summary_update_notifier.push((), update_notification) {
                error!(LogSchema::new(LogEntry::StorageSummaryRefresh)
                    .error(&Error::StorageErrorEncountered(error.to_string()))
                    .message("Failed to send an update notification for the new cached summary!"));
            }
        }
    }
}

/// cached storage summary 更新通知。
///
/// 通知同时发送给 optimistic fetch 和 subscription handler，表示可以重新检查等待新数据的请求。
#[derive(Clone, Copy)]
pub struct CachedSummaryUpdateNotification {
    /// 新 summary 中的最高 synced version；没有 synced ledger info 时为 `None`。
    highest_synced_version: Option<u64>,
}

impl CachedSummaryUpdateNotification {
    pub fn new(highest_synced_version: Option<u64>) -> Self {
        Self {
            highest_synced_version,
        }
    }
}
