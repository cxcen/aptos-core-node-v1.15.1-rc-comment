// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    client::AptosDataClient,
    error::Error,
    global_summary::GlobalDataSummary,
    interface::{AptosDataClientInterface, Response},
    latency_monitor::LatencyMonitor,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
    metrics::{set_gauge, DataType, PRIORITIZED_PEER, REGULAR_PEER},
    utils,
};
use aptos_config::{
    config::{AptosDataClientConfig, AptosDataPollerConfig},
    network_id::PeerNetworkId,
};
use aptos_logger::{debug, error, info, sample, sample::SampleRate, warn};
use aptos_network::application::storage::PeersAndMetadata;
use aptos_storage_interface::DbReader;
use aptos_storage_service_types::{
    requests::{DataRequest, StorageServiceRequest},
    responses::StorageServerSummary,
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use dashmap::DashSet;
use futures::StreamExt;
use maplit::hashset;
use rand::Rng;
use std::{cmp, collections::HashSet, sync::Arc, time::Duration};
use tokio::{runtime::Handle, task::JoinHandle};

// 常量：poller 循环、日志和指标采样间隔。
const GLOBAL_DATA_LOG_FREQ_SECS: u64 = 10;
const GLOBAL_DATA_METRIC_FREQ_SECS: u64 = 1;
const IN_FLIGHT_METRICS_SAMPLE_FREQ: u64 = 5;
const NUM_MILLISECONDS_IN_SECONDS: f64 = 1000.0;
const POLLER_LOG_FREQ_SECS: u64 = 2;

/// 维护 peer storage summary 轮询状态的后台组件。
///
/// poller 周期性选择部分 peer，发送 `GetStorageServerSummary` 请求，并把结果写回
/// `AptosDataClient` 的 `PeerStates`。它同时限制 in-flight poll 数量，避免同一 peer
/// 被并发重复 poll，也避免 summary 刷新占满网络请求容量。
#[derive(Clone)]
pub struct DataSummaryPoller {
    /// data client 配置，决定 poll 频率、并发和超时。
    data_client_config: Arc<AptosDataClientConfig>,
    /// 用于发送 summary 请求并更新 peer 状态的 data client。
    data_client: AptosDataClient,
    /// 正在 poll 的高优先级 peer 集合。
    in_flight_priority_polls: Arc<DashSet<PeerNetworkId>>,
    /// 正在 poll 的普通 peer 集合。
    in_flight_regular_polls: Arc<DashSet<PeerNetworkId>>,
    /// 网络层 peer metadata，用于延迟加权和连接状态读取。
    peers_and_metadata: Arc<PeersAndMetadata>,
    /// 可选 Tokio runtime；未提供时使用当前 runtime spawn。
    runtime: Option<Handle>,
    /// latency monitor 读取本地同步版本和 block timestamp 的 storage 句柄。
    storage: Arc<dyn DbReader>,
    /// poller 和 latency monitor 使用的时间源，测试中可替换为 mock。
    time_service: TimeService,
}

impl DataSummaryPoller {
    pub fn new(
        data_client_config: Arc<AptosDataClientConfig>,
        data_client: AptosDataClient,
        peers_and_metadata: Arc<PeersAndMetadata>,
        runtime: Option<Handle>,
        storage: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        Self {
            data_client_config,
            data_client,
            in_flight_priority_polls: Arc::new(DashSet::new()),
            in_flight_regular_polls: Arc::new(DashSet::new()),
            peers_and_metadata,
            runtime,
            storage,
            time_service,
        }
    }

    /// 根据本轮是否处理高优先级 peer，返回下一批要 poll 的 peer。
    ///
    /// 该函数只做选择，不修改 in-flight 集合；实际标记在 `poll_peer()` spawn 前完成。
    pub(crate) fn identify_peers_to_poll(
        &self,
        poll_priority_peers: bool,
    ) -> Result<HashSet<PeerNetworkId>, Error> {
        // 从 data client 当前连接视图中分离高优先级与普通 peer。
        let (priority_peers, regular_peers) = self.data_client.get_priority_and_regular_peers()?;

        // 根据本轮类型选择对应集合。
        let peers_to_poll = if poll_priority_peers {
            self.get_priority_peers_to_poll(priority_peers)
        } else {
            self.get_regular_peers_to_poll(regular_peers)
        };

        Ok(peers_to_poll)
    }

    /// 从所有高优先级 peer 中选择下一批要 poll 的 peer。
    fn get_priority_peers_to_poll(
        &self,
        all_priority_peers: HashSet<PeerNetworkId>,
    ) -> HashSet<PeerNetworkId> {
        // 读取当前高优先级 in-flight poll 数并更新指标。
        let num_in_flight_polls = self.in_flight_priority_polls.len() as u64;
        update_in_flight_metrics(PRIORITIZED_PEER, num_in_flight_polls);

        // 已达到并发上限时，本轮不再选择新的高优先级 peer。
        let data_poller_config = self.data_client_config.data_poller_config;
        let max_num_in_flight_polls = data_poller_config.max_num_in_flight_priority_polls;
        if num_in_flight_polls >= max_num_in_flight_polls {
            return hashset![];
        }

        // 根据剩余并发额度和 peer 总数计算本轮目标 poll 数。
        let max_num_peers_to_poll = max_num_in_flight_polls.saturating_sub(num_in_flight_polls);
        let num_peers_to_poll = calculate_num_peers_to_poll(
            &all_priority_peers,
            max_num_peers_to_poll,
            self.data_client_config.data_poller_config,
        );

        // 在目标数量内选择实际 peer。
        self.select_peers_to_poll(all_priority_peers, num_peers_to_poll as usize)
    }

    /// 从所有普通 peer 中选择下一批要 poll 的 peer。
    fn get_regular_peers_to_poll(
        &self,
        all_regular_peers: HashSet<PeerNetworkId>,
    ) -> HashSet<PeerNetworkId> {
        // 读取当前普通 peer in-flight poll 数并更新指标。
        let num_in_flight_polls = self.in_flight_regular_polls.len() as u64;
        update_in_flight_metrics(REGULAR_PEER, num_in_flight_polls);

        // 已达到普通 peer 并发上限时，本轮不再选择。
        let data_poller_config = self.data_client_config.data_poller_config;
        let max_num_in_flight_polls = data_poller_config.max_num_in_flight_regular_polls;
        if num_in_flight_polls >= max_num_in_flight_polls {
            return hashset![];
        }

        // 根据剩余并发额度和 peer 总数计算本轮目标 poll 数。
        let max_num_peers_to_poll = max_num_in_flight_polls.saturating_sub(num_in_flight_polls);
        let num_peers_to_poll = calculate_num_peers_to_poll(
            &all_regular_peers,
            max_num_peers_to_poll,
            self.data_client_config.data_poller_config,
        );

        // 在目标数量内选择实际 peer。
        self.select_peers_to_poll(all_regular_peers, num_peers_to_poll as usize)
    }

    /// 从给定候选集合中选择本轮要 poll 的 peer。
    ///
    /// 先排除所有已经有 in-flight poll 的 peer，避免同一 peer 被重复请求。目标数量大于 1 时，
    /// 一半随机选择，一半按延迟加权选择，使新 peer 和低延迟 peer 都有机会被刷新。
    fn select_peers_to_poll(
        &self,
        mut potential_peers: HashSet<PeerNetworkId>,
        num_peers_to_poll: usize,
    ) -> HashSet<PeerNetworkId> {
        // 过滤掉所有正在被 poll 的 peer。
        let peers_with_in_flight_polls = self.all_peers_with_in_flight_polls();
        potential_peers = potential_peers
            .difference(&peers_with_in_flight_polls)
            .cloned()
            .collect();

        // 根据目标数量选择 peer。
        let maybe_peers_to_poll = match num_peers_to_poll {
            0 => None, // 本轮不 poll 任何 peer。
            1 => {
                // 单 peer 情况直接随机选择，避免对缺少 latency metadata 的 peer 不公平。
                utils::choose_random_peer(potential_peers).map(|peer| hashset![peer])
            },
            num_peers_to_poll => {
                // 多 peer 情况随机和延迟加权各占一部分。
                let num_peers_to_poll_randomly = num_peers_to_poll / 2;
                let num_peers_to_poll_by_latency = num_peers_to_poll - num_peers_to_poll_randomly;

                // 先随机选择一部分，保证新连接或无 latency 样本的 peer 也会被探测。
                let random_peers_to_poll =
                    utils::choose_random_peers(num_peers_to_poll_randomly, potential_peers.clone());

                // 从候选中移除已随机选中的 peer，避免重复。
                let potential_peers = potential_peers
                    .difference(&random_peers_to_poll)
                    .cloned()
                    .collect();

                // 剩余部分按 latency 加权，倾向刷新响应更快的 peer。
                let peers_to_poll_by_latency = utils::choose_peers_by_latency(
                    self.data_client_config.clone(),
                    num_peers_to_poll_by_latency as u64,
                    potential_peers,
                    self.peers_and_metadata.clone(),
                    false,
                );

                // 合并随机选择和延迟选择结果。
                let all_peers_to_poll = random_peers_to_poll
                    .union(&peers_to_poll_by_latency)
                    .cloned()
                    .collect();
                Some(all_peers_to_poll)
            },
        };
        maybe_peers_to_poll.unwrap_or(hashset![])
    }

    /// 标记指定 peer 已有 in-flight poll 请求。
    ///
    /// 该标记在 spawn peer poller 前完成，用于阻止主 poll loop 在请求完成前再次选择同一 peer。
    pub(crate) fn in_flight_request_started(&self, is_priority_peer: bool, peer: &PeerNetworkId) {
        // 根据 peer 分类选择对应 in-flight 集合。
        let in_flight_polls = if is_priority_peer {
            self.in_flight_priority_polls.clone()
        } else {
            self.in_flight_regular_polls.clone()
        };

        // 插入失败表示已有同 peer 请求未完成，记录错误但保持既有状态。
        if !in_flight_polls.insert(*peer) {
            error!(
                (LogSchema::new(LogEntry::PeerStates)
                    .event(LogEvent::PriorityAndRegularPeers)
                    .message(&format!(
                        "Peer already found with an in-flight poll! Priority: {:?}",
                        is_priority_peer
                    ))
                    .peer(peer))
            );
        }
    }

    /// 标记指定 peer 的 in-flight poll 已完成。
    pub(crate) fn in_flight_request_complete(&self, peer: &PeerNetworkId) {
        // peer 的优先级可能在 poll 期间变化，因此同时尝试从两个 in-flight 集合中删除。
        if self.in_flight_priority_polls.remove(peer).is_none()
            && self.in_flight_regular_polls.remove(peer).is_none()
        {
            error!(
                (LogSchema::new(LogEntry::PeerStates)
                    .event(LogEvent::PriorityAndRegularPeers)
                    .message("Peer not found with an in-flight poll!")
                    .peer(peer))
            );
        }
    }

    /// 返回所有当前存在 in-flight poll 的 peer。
    pub(crate) fn all_peers_with_in_flight_polls(&self) -> HashSet<PeerNetworkId> {
        // 收集高优先级 in-flight peer。
        let mut peers_with_in_flight_polls = hashset![];
        for peer in self.in_flight_priority_polls.iter() {
            peers_with_in_flight_polls.insert(*peer);
        }

        // 收集普通 in-flight peer。
        for peer in self.in_flight_regular_polls.iter() {
            peers_with_in_flight_polls.insert(*peer);
        }

        peers_with_in_flight_polls
    }
}

/// 启动持续 poll peer 并刷新全局 data summary 的后台循环。
///
/// 循环会先启动 latency monitor，然后按配置间隔交替 poll 高优先级和普通 peer。函数不会主动返回；
/// 任务生命周期由 Tokio runtime 和进程 shutdown 控制。
pub async fn start_poller(poller: DataSummaryPoller) {
    // 创建并启动 latency monitor，与 summary poll loop 并行运行。
    start_latency_monitor(
        poller.data_client_config.clone(),
        poller.data_client.clone(),
        poller.storage.clone(),
        poller.time_service.clone(),
        poller.runtime.clone(),
    );

    // 创建 poll loop ticker，控制 summary 刷新节奏。
    let data_poller_config = poller.data_client_config.data_poller_config;
    let data_polling_interval = Duration::from_millis(data_poller_config.poll_loop_interval_ms);
    let poll_loop_ticker = poller.time_service.interval(data_polling_interval);
    futures::pin_mut!(poll_loop_ticker);

    // 启动主 poll loop。
    let mut polling_round: u64 = 0;
    info!((LogSchema::new(LogEntry::DataSummaryPoller).message("Starting the Aptos data poller!")));
    loop {
        // 等待下一轮 poll tick。
        poll_loop_ticker.next().await;

        // 轮次计数 wrapping 增加，只用于奇偶交替，不承载持久状态。
        polling_round = polling_round.wrapping_add(1);

        // 先基于上一轮 peer summaries 刷新全局 summary 缓存。
        if let Err(error) = poller.data_client.update_global_summary_cache() {
            sample!(
                SampleRate::Duration(Duration::from_secs(POLLER_LOG_FREQ_SECS)),
                warn!(
                    (LogSchema::new(LogEntry::DataSummaryPoller)
                        .event(LogEvent::AggregateSummary)
                        .message("Unable to update global summary cache!")
                        .error(&error))
                );
            );
        }

        // 刷新 peer 状态相关的指标和日志。
        poller.data_client.update_peer_metrics_and_logs();

        // 偶数轮 poll 高优先级 peer，奇数轮 poll 普通 peer，以固定节奏在两类 peer 间分配负载。
        let poll_priority_peers = polling_round.is_multiple_of(2);

        // 选择本轮要 poll 的 peer。
        let peers_to_poll = match poller.identify_peers_to_poll(poll_priority_peers) {
            Ok(peers_to_poll) => peers_to_poll,
            Err(error) => {
                sample!(
                    SampleRate::Duration(Duration::from_secs(POLLER_LOG_FREQ_SECS)),
                    warn!(
                        (LogSchema::new(LogEntry::DataSummaryPoller)
                            .event(LogEvent::PeerPollingError)
                            .message("Unable to identify peers to poll!")
                            .error(&error))
                    );
                );
                continue;
            },
        };

        // 没有候选 peer 时本轮跳过。
        if peers_to_poll.is_empty() {
            sample!(
                SampleRate::Duration(Duration::from_secs(POLLER_LOG_FREQ_SECS)),
                debug!(
                    (LogSchema::new(LogEntry::DataSummaryPoller)
                        .event(LogEvent::NoPeersToPoll)
                        .message("No peers to poll this round!"))
                );
            );
            continue;
        }

        // 为每个 peer 启动独立 poll task。
        for peer in peers_to_poll {
            poll_peer(poller.clone(), poll_priority_peers, peer);
        }
    }
}

/// 计算本轮应 poll 的 peer 数量。
///
/// 目标 poll 速率按 peer 数量分桶增长，并受配置的每秒最大 poll 数和当前 in-flight 剩余额度约束。
/// 小数部分用概率取整，使长期平均值接近配置目标。
pub(crate) fn calculate_num_peers_to_poll(
    potential_peers: &HashSet<PeerNetworkId>,
    max_num_peers_to_poll: u64,
    data_poller_config: AptosDataPollerConfig,
) -> u64 {
    // 先根据候选 peer 数量计算目标每秒 poll 数。
    let min_polls_per_second = data_poller_config.min_polls_per_second;
    let peer_bucket_sizes = data_poller_config.peer_bucket_size;
    let additional_polls_per_bucket = data_poller_config.additional_polls_per_peer_bucket;
    let total_polls_per_second = min_polls_per_second
        + (additional_polls_per_bucket * (potential_peers.len() as u64 / peer_bucket_sizes));

    // 受配置的每秒最大 poll 数约束。
    let polls_per_second = cmp::min(
        total_polls_per_second,
        data_poller_config.max_polls_per_second,
    );

    // 计算每秒 loop 执行次数。由于高优先级和普通 peer 交替 poll，每类只获得一半 loop。
    let mut loops_per_second =
        NUM_MILLISECONDS_IN_SECONDS / (data_poller_config.poll_loop_interval_ms as f64);
    loops_per_second /= 2.0; // 高优先级和普通 peer 交替 poll，因此除以 2。

    // 把每秒 poll 数转换为每轮 poll 数。
    let num_peers_to_poll = (polls_per_second as f64) / loops_per_second;

    // 将小数轮询数概率取整。例如小数部分为 0.7，则以 70% 概率向上取整，长期平均符合目标速率。
    let round_up = rand::thread_rng().gen_bool(num_peers_to_poll.fract());
    let num_peers_to_poll = if round_up {
        num_peers_to_poll.ceil() as u64
    } else {
        num_peers_to_poll.floor() as u64
    };

    // 最终受当前剩余 in-flight 容量约束。
    cmp::min(num_peers_to_poll, max_num_peers_to_poll)
}

/// 为指定 peer spawn 一个独立 poll task。
///
/// task 完成后必须清理 in-flight 标记；即使请求失败也不能让 peer 永久留在 in-flight 集合中。
pub(crate) fn poll_peer(
    data_summary_poller: DataSummaryPoller,
    is_priority_peer: bool,
    peer: PeerNetworkId,
) -> JoinHandle<()> {
    // spawn 前标记 in-flight，阻止主 loop 并发选择同一 peer。
    data_summary_poller.in_flight_request_started(is_priority_peer, &peer);

    // 构造该 peer 的 poll future。
    let runtime = data_summary_poller.runtime.clone();
    let poller = async move {
        // 构造 storage summary 请求。
        let data_request = DataRequest::GetStorageServerSummary;
        let use_compression = data_summary_poller.data_client_config.use_compression;
        let storage_request = StorageServiceRequest::new(data_request, use_compression);

        // 请求该 peer 的 storage summary，并解码为具体响应类型。
        let request_timeout = data_summary_poller.data_client_config.response_timeout_ms;
        let result: crate::error::Result<StorageServerSummary> = data_summary_poller
            .data_client
            .send_request_to_peer_and_decode(peer, storage_request, request_timeout)
            .await
            .map(Response::into_payload);

        // 请求完成后立即清理 in-flight 标记，避免错误路径泄漏。
        data_summary_poller.in_flight_request_complete(&peer);

        // 处理 storage summary 响应错误；失败 peer 不更新 summary。
        let storage_summary = match result {
            Ok(storage_summary) => storage_summary,
            Err(error) => {
                warn!(
                    (LogSchema::new(LogEntry::StorageSummaryResponse)
                        .event(LogEvent::PeerPollingError)
                        .message("Error encountered when polling peer!")
                        .error(&error)
                        .peer(&peer))
                );
                return;
            },
        };

        // 成功响应写入 data client 的 peer summary。
        data_summary_poller
            .data_client
            .update_peer_storage_summary(peer, storage_summary);

        // 采样输出新的全局 summary，并刷新 advertised data 指标。
        sample!(
            SampleRate::Duration(Duration::from_secs(GLOBAL_DATA_LOG_FREQ_SECS)),
            info!(
                (LogSchema::new(LogEntry::PeerStates)
                    .event(LogEvent::AggregateSummary)
                    .message(&format!(
                        "Global data summary: {}",
                        data_summary_poller.data_client.get_global_data_summary()
                    )))
            );
        );
        sample!(
            SampleRate::Duration(Duration::from_secs(GLOBAL_DATA_METRIC_FREQ_SECS)),
            let global_data_summary = data_summary_poller.data_client.get_global_data_summary();
            update_advertised_data_metrics(global_data_summary);
        );
    };

    // 在指定 runtime 或当前 runtime 上启动该 peer poll task。
    if let Some(runtime) = runtime {
        runtime.spawn(poller)
    } else {
        tokio::spawn(poller)
    }
}

/// spawn 专用 latency monitor。
fn start_latency_monitor(
    data_client_config: Arc<AptosDataClientConfig>,
    data_client: AptosDataClient,
    storage: Arc<dyn DbReader>,
    time_service: TimeService,
    runtime: Option<Handle>,
) -> JoinHandle<()> {
    // latency monitor 读取 data client summary 和本地 storage，同步计算链上数据延迟。
    let latency_monitor = LatencyMonitor::new(
        data_client_config,
        Arc::new(data_client),
        storage,
        time_service,
    );

    // 在指定 runtime 或当前 runtime 上启动 monitor。
    if let Some(runtime) = runtime {
        runtime.spawn(async move { latency_monitor.start_latency_monitor().await })
    } else {
        tokio::spawn(async move { latency_monitor.start_latency_monitor().await })
    }
}

/// 使用给定全局 data summary 更新 advertised data 指标。
///
/// 该函数只写 gauge，不修改 data client 状态；传入值是一次 summary 快照。
fn update_advertised_data_metrics(global_data_summary: GlobalDataSummary) {
    // 更新各数据类型的建议 chunk size。
    let optimal_chunk_sizes = &global_data_summary.optimal_chunk_sizes;
    for data_type in DataType::get_all_types() {
        let optimal_chunk_size = match data_type {
            DataType::LedgerInfos => optimal_chunk_sizes.epoch_chunk_size,
            DataType::States => optimal_chunk_sizes.state_chunk_size,
            DataType::TransactionOutputs => optimal_chunk_sizes.transaction_output_chunk_size,
            DataType::Transactions => optimal_chunk_sizes.transaction_chunk_size,
        };
        set_gauge(
            &metrics::OPTIMAL_CHUNK_SIZES,
            data_type.as_str(),
            optimal_chunk_size,
        );
    }

    // 最高 advertised version 当前由最高 synced ledger info 推导，并写到所有数据类型上。
    let advertised_data = &global_data_summary.advertised_data;
    let highest_advertised_version = advertised_data
        .highest_synced_ledger_info()
        .map(|ledger_info| ledger_info.ledger_info().version());
    if let Some(highest_advertised_version) = highest_advertised_version {
        for data_type in DataType::get_all_types() {
            set_gauge(
                &metrics::HIGHEST_ADVERTISED_DATA,
                data_type.as_str(),
                highest_advertised_version,
            );
        }
    }

    // 更新各数据类型的最低 advertised version。
    for data_type in DataType::get_all_types() {
        let lowest_advertised_version = match data_type {
            DataType::LedgerInfos => Some(0), // 所有节点都应包含全部 epoch ending ledger infos。
            DataType::States => advertised_data.lowest_state_version(),
            DataType::TransactionOutputs => advertised_data.lowest_transaction_output_version(),
            DataType::Transactions => advertised_data.lowest_transaction_version(),
        };
        if let Some(lowest_advertised_version) = lowest_advertised_version {
            set_gauge(
                &metrics::LOWEST_ADVERTISED_DATA,
                data_type.as_str(),
                lowest_advertised_version,
            );
        }
    }
}

/// 更新 in-flight poll 数量指标。
fn update_in_flight_metrics(label: &str, num_in_flight_polls: u64) {
    sample!(
        SampleRate::Frequency(IN_FLIGHT_METRICS_SAMPLE_FREQ),
        set_gauge(
            &metrics::IN_FLIGHT_POLLS,
            label,
            num_in_flight_polls,
        );
    );
}
