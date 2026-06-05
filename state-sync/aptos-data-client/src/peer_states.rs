// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    global_summary::{AdvertisedData, GlobalDataSummary, OptimalChunkSizes},
    interface::ResponseError,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
};
use aptos_config::{
    config::AptosDataClientConfig,
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_logger::prelude::*;
use aptos_storage_service_types::{
    requests::StorageServiceRequest, responses::StorageServerSummary,
};
use aptos_time_service::TimeService;
use dashmap::DashMap;
use std::{
    cmp::min,
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

// 常量：peer 评分、日志采样和指标聚合共用的配置值。
const LOGS_FREQUENCY_SECS: u64 = 120; // peer 请求分布日志的采样周期，当前为 2 分钟。
const METRICS_FREQUENCY_SECS: u64 = 15; // peer 请求和忽略状态指标的采样周期，当前为 15 秒。
const NUM_PEER_BUCKETS_FOR_METRICS: u8 = 4; // 将 peer 分桶后上报指标，避免高基数 peer id 造成指标爆炸。

/// 基于偏好和观测行为维护 peer 排名的评分边界。
const MAX_SCORE: f64 = 100.0;
const MIN_SCORE: f64 = 0.0;
const STARTING_SCORE: f64 = 50.0;
/// 成功响应后增加的分数。
const SUCCESSFUL_RESPONSE_DELTA: f64 = 1.0;
/// 非恶意但不能帮助同步推进的错误乘数。
const NOT_USEFUL_MULTIPLIER: f64 = 0.95;
/// 可能恶意或欺骗性响应的错误乘数。
const MALICIOUS_MULTIPLIER: f64 = 0.8;
/// peer 分数低于该阈值时会被请求选择逻辑临时忽略。
const IGNORE_PEER_THRESHOLD: f64 = 25.0;

pub enum ErrorType {
    /// 响应或错误未表现出主动恶意，但也没有帮助本地同步推进。
    ///
    /// 例如 timeout、远端内部错误、payload 类型不匹配或普通无效数据。
    NotUseful,
    /// 响应或错误看起来在主动阻碍同步，或试图用错误证明欺骗本地节点。
    ///
    /// 例如 proof verification error。
    Malicious,
}

impl From<ResponseError> for ErrorType {
    fn from(error: ResponseError) -> Self {
        match error {
            ResponseError::InvalidData | ResponseError::InvalidPayloadDataType => {
                ErrorType::NotUseful
            },
            ResponseError::ProofVerificationError => ErrorType::Malicious,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PeerState {
    /// data client 配置。
    ///
    /// 评分阈值和是否忽略低分 peer 等策略通过 `Arc` 共享读取。
    data_client_config: Arc<AptosDataClientConfig>,

    /// 按 data request label 记录从该 peer 收到的响应数量。
    ///
    /// 使用 `DashMap` 允许指标读取路径和请求路径并发更新。
    received_responses_by_type: Arc<DashMap<String, u64>>,

    /// 按 data request label 记录发往该 peer 的请求数量。
    sent_requests_by_type: Arc<DashMap<String, u64>>,

    /// 最近一次从该 peer 观察到的 advertised data。
    ///
    /// `None` 表示还没有 poll 到该 peer 的 storage summary。除 protocol/version/summary 请求外，
    /// 没有 summary 的 peer 不能服务具体数据请求。
    storage_summary: Option<StorageServerSummary>,

    /// peer 当前分数。
    ///
    /// 当前实现是 state-sync v1 评分系统的简化移植：成功响应加分，错误按类型乘法衰减。
    score: f64,
}

impl PeerState {
    pub fn new(data_client_config: Arc<AptosDataClientConfig>) -> Self {
        Self {
            data_client_config,
            received_responses_by_type: Arc::new(DashMap::new()),
            sent_requests_by_type: Arc::new(DashMap::new()),
            storage_summary: None,
            score: STARTING_SCORE,
        }
    }
}

impl PeerState {
    /// 增加指定 response label 的接收计数。
    fn increment_received_response_counter(&mut self, response_label: String) {
        self.received_responses_by_type
            .entry(response_label)
            .and_modify(|counter| *counter += 1)
            .or_insert(1);
    }

    /// 增加指定 request label 的发送计数。
    fn increment_sent_request_counter(&mut self, request_label: String) {
        self.sent_requests_by_type
            .entry(request_label)
            .and_modify(|counter| *counter += 1)
            .or_insert(1);
    }

    /// 返回 peer 当前评分。
    pub fn get_score(&self) -> f64 {
        self.score
    }

    /// 返回该 peer 最近一次 advertised storage summary 的 clone。
    pub fn get_storage_summary(&self) -> Option<StorageServerSummary> {
        self.storage_summary.clone()
    }

    /// 返回按 label 排序的已发送请求计数快照。
    ///
    /// 返回 `BTreeMap` 是为了日志稳定，不暴露内部 `DashMap` 的并发所有权。
    pub fn get_sent_requests_by_type(&self) -> BTreeMap<String, u64> {
        let mut sorted_requests_by_type = BTreeMap::new();
        for sent_request in self.sent_requests_by_type.iter() {
            sorted_requests_by_type.insert(sent_request.key().clone(), *sent_request.value());
        }
        sorted_requests_by_type
    }

    /// 返回按 label 排序的已接收响应计数快照。
    pub fn get_received_responses_by_type(&self) -> BTreeMap<String, u64> {
        let mut sorted_responses_by_type = BTreeMap::new();
        for received_response in self.received_responses_by_type.iter() {
            sorted_responses_by_type
                .insert(received_response.key().clone(), *received_response.value());
        }
        sorted_responses_by_type
    }

    /// 仅当 peer 未被忽略时返回其 storage summary 引用。
    ///
    /// 低分 peer 的 summary 会被屏蔽，使全局 summary 和请求选择都不再依赖该 peer 的广告。
    pub fn get_storage_summary_if_not_ignored(&self) -> Option<&StorageServerSummary> {
        if self.is_ignored() {
            None
        } else {
            self.storage_summary.as_ref()
        }
    }

    /// 判断 peer 当前是否应被请求选择逻辑忽略。
    fn is_ignored(&self) -> bool {
        // 只有配置允许时才启用低分 peer 忽略策略。
        if !self.data_client_config.ignore_low_score_peers {
            return false;
        }

        // 否则按当前评分与阈值比较。
        self.score <= IGNORE_PEER_THRESHOLD
    }

    /// 根据一次成功操作更新 peer 评分。
    fn update_score_success(&mut self) {
        self.score = f64::min(self.score + SUCCESSFUL_RESPONSE_DELTA, MAX_SCORE);
    }

    /// 根据错误类型更新 peer 评分。
    ///
    /// 使用乘法衰减能让连续错误快速压低评分，同时保留后续成功响应恢复评分的空间。
    fn update_score_error(&mut self, error: ErrorType) {
        let multiplier = match error {
            ErrorType::NotUseful => NOT_USEFUL_MULTIPLIER,
            ErrorType::Malicious => MALICIOUS_MULTIPLIER,
        };
        self.score = f64::max(self.score * multiplier, MIN_SCORE);
    }

    /// 更新该 peer 的 advertised storage summary。
    fn update_storage_summary(&mut self, storage_summary: StorageServerSummary) {
        self.storage_summary = Some(storage_summary);
    }
}

/// 维护所有已知 peer 的 storage summary、请求计数和评分元数据。
///
/// 该结构是 data client 请求选择的核心状态表。`DashMap` 允许 poller、请求发送路径和 response
/// callback 并发访问；每个 peer 的 `PeerState` 在更新时由 `DashMap` entry 锁保护。
#[derive(Clone, Debug)]
pub struct PeerStates {
    data_client_config: Arc<AptosDataClientConfig>,
    peer_to_state: Arc<DashMap<PeerNetworkId, PeerState>>,
}

impl PeerStates {
    pub fn new(data_client_config: Arc<AptosDataClientConfig>) -> Self {
        Self {
            data_client_config,
            peer_to_state: Arc::new(DashMap::new()),
        }
    }

    /// 判断一个已连接 storage service peer 在当前 summary 快照下是否能满足请求。
    ///
    /// summary/protocol 请求总是允许发送，因为新 peer 需要先被探测才能生成 `PeerState`。
    /// 具体数据请求必须要求 peer 已有 summary、未被忽略，并且 summary 覆盖请求范围。
    pub fn can_service_request(
        &self,
        peer: &PeerNetworkId,
        time_service: TimeService,
        request: &StorageServiceRequest,
    ) -> bool {
        // summary 和 protocol version 请求用于发现能力，即使 peer 还没有 `PeerState` 也必须允许。
        if request.data_request.is_storage_summary_request()
            || request.data_request.is_protocol_version_request()
        {
            return true;
        }

        // 对具体数据请求，只有已知 peer 且未被忽略时才检查 summary 覆盖范围。
        if let Some(peer_state) = self.peer_to_state.get(peer) {
            return match peer_state.get_storage_summary_if_not_ignored() {
                Some(storage_summary) => {
                    storage_summary.can_service(&self.data_client_config, time_service, request)
                },
                None => false, // peer 被低分策略临时忽略。
            };
        }

        // 未知 peer 缺少 advertised summary，不能服务具体数据请求。
        false
    }

    /// 增加指定 peer 的接收响应计数。
    pub fn increment_received_response_counter(
        &self,
        peer: PeerNetworkId,
        request: &StorageServiceRequest,
    ) {
        // 计数按 data request label 聚合。
        let response_label = request.data_request.get_label().into();

        // 如果 peer 状态已经被 GC，则忽略这次迟到的指标更新。
        if let Some(mut entry) = self.peer_to_state.get_mut(&peer) {
            entry.increment_received_response_counter(response_label);
        }
    }

    /// 增加指定 peer 的发送请求计数。
    pub fn increment_sent_request_counter(
        &self,
        peer: PeerNetworkId,
        request: &StorageServiceRequest,
    ) {
        // 计数按 data request label 聚合。
        let request_label = request.data_request.get_label().into();

        // 如果 peer 状态已经不存在，则不重新创建状态，仅丢弃指标更新。
        if let Some(mut entry) = self.peer_to_state.get_mut(&peer) {
            entry.increment_sent_request_counter(request_label);
        }
    }

    /// 按采样频率更新 peer 请求分布、忽略状态和日志。
    ///
    /// 该函数可能在高频请求路径被调用，因此每类观测都通过 `sample!` 限频。
    pub fn update_peer_request_logs_and_metrics(&self) {
        // 周期性刷新请求/响应分桶指标。
        sample!(
            SampleRate::Duration(Duration::from_secs(METRICS_FREQUENCY_SECS)),
            update_peer_request_metrics(self.peer_to_state.clone());
        );

        // 周期性输出 peer 请求/响应分布日志。
        sample!(
            SampleRate::Duration(Duration::from_secs(LOGS_FREQUENCY_SECS)),
            update_peer_request_logs(self.peer_to_state.clone());
        );

        // 周期性刷新被忽略 peer 的数量指标。
        sample!(
            SampleRate::Duration(Duration::from_secs(METRICS_FREQUENCY_SECS)),
            update_peer_ignored_metrics(self.peer_to_state.clone());
        );
    }

    /// 根据一次成功操作更新指定 peer 的评分。
    ///
    /// 若 peer 评分从忽略阈值以下恢复到阈值以上，会输出日志，后续请求选择可重新使用该 peer。
    pub fn update_score_success(&self, peer: PeerNetworkId) {
        if let Some(mut entry) = self.peer_to_state.get_mut(&peer) {
            // 记录旧分数，用于判断是否跨越忽略阈值。
            let old_score = entry.score;

            // 成功响应按固定 delta 加分，并受最大分限制。
            entry.update_score_success();

            // 如果评分恢复到阈值以上，记录 peer 重新可用。
            let new_score = entry.score;
            if old_score <= IGNORE_PEER_THRESHOLD && new_score > IGNORE_PEER_THRESHOLD {
                info!(
                    (LogSchema::new(LogEntry::PeerStates)
                        .event(LogEvent::PeerNoLongerIgnored)
                        .message("Peer will no longer be ignored")
                        .peer(&peer))
                );
            }
        }
    }

    /// 根据错误类型更新指定 peer 的评分。
    ///
    /// 若评分跌破忽略阈值，后续请求选择和全局 summary 聚合会暂时跳过该 peer。
    pub fn update_score_error(&self, peer: PeerNetworkId, error: ErrorType) {
        if let Some(mut entry) = self.peer_to_state.get_mut(&peer) {
            // 记录旧分数，用于判断是否首次进入忽略状态。
            let old_score = entry.score;

            // 按错误严重程度乘法衰减评分。
            entry.update_score_error(error);

            // 如果本次错误使 peer 进入忽略状态，记录日志。
            let new_score = entry.score;
            if old_score > IGNORE_PEER_THRESHOLD && new_score <= IGNORE_PEER_THRESHOLD {
                info!(
                    (LogSchema::new(LogEntry::PeerStates)
                        .event(LogEvent::PeerIgnored)
                        .message("Peer will be ignored")
                        .peer(&peer))
                );
            }
        }
    }

    /// 更新指定 peer 的 storage summary。
    ///
    /// 如果 peer 尚无状态表项，则先创建默认 `PeerState`，再写入 summary。该路径由 poller 驱动。
    pub fn update_summary(&self, peer: PeerNetworkId, storage_summary: StorageServerSummary) {
        self.peer_to_state
            .entry(peer)
            .or_insert(PeerState::new(self.data_client_config.clone()))
            .update_storage_summary(storage_summary);
    }

    /// 移除已断开 peer 的状态。
    ///
    /// `connected_peers` 来自网络层当前快照。被移除的 peer 若稍后重新连接，需要重新 poll summary
    /// 并重新建立评分和计数状态。
    pub fn garbage_collect_peer_states(&self, connected_peers: HashSet<PeerNetworkId>) {
        self.peer_to_state
            .retain(|peer_network_id, _| connected_peers.contains(peer_network_id));
    }

    /// 使用所有未被忽略 peer 的已知 storage summary 计算全局 data summary。
    ///
    /// 该聚合不合并区间，也不验证 ledger info，只收集 peer 广告并计算一个较稳健的建议 chunk size。
    /// 上层仍需在发请求时选择能服务具体范围的 peer。
    pub fn calculate_global_data_summary(&self) -> GlobalDataSummary {
        // 收集未被忽略 peer 的 summary；低分 peer 的广告不会进入全局可用范围。
        let storage_summaries: Vec<StorageServerSummary> = self
            .peer_to_state
            .iter()
            .filter_map(|peer_state| {
                peer_state
                    .value()
                    .get_storage_summary_if_not_ignored()
                    .cloned()
            })
            .collect();

        // 没有任何可用 summary 时返回空快照，防止上层基于空网络视图推进。
        if storage_summaries.is_empty() {
            return GlobalDataSummary::empty();
        }

        // 遍历每个 peer 的广告，收集数据范围和 protocol metadata。
        let mut advertised_data = AdvertisedData::empty();
        let mut max_epoch_chunk_sizes = vec![];
        let mut max_state_chunk_sizes = vec![];
        let mut max_transaction_chunk_sizes = vec![];
        let mut max_transaction_output_chunk_sizes = vec![];
        for summary in storage_summaries {
            // 收集该 peer 广告的数据范围；缺失字段表示 peer 不提供该类数据。
            if let Some(epoch_ending_ledger_infos) = summary.data_summary.epoch_ending_ledger_infos
            {
                advertised_data
                    .epoch_ending_ledger_infos
                    .push(epoch_ending_ledger_infos);
            }
            if let Some(states) = summary.data_summary.states {
                advertised_data.states.push(states);
            }
            if let Some(synced_ledger_info) = summary.data_summary.synced_ledger_info.as_ref() {
                advertised_data
                    .synced_ledger_infos
                    .push(synced_ledger_info.clone());
            }
            if let Some(transactions) = summary.data_summary.transactions {
                advertised_data.transactions.push(transactions);
            }
            if let Some(transaction_outputs) = summary.data_summary.transaction_outputs {
                advertised_data
                    .transaction_outputs
                    .push(transaction_outputs);
            }

            // 收集该 peer 建议的最大 chunk sizes，后续用中位数抵抗异常值。
            max_epoch_chunk_sizes.push(summary.protocol_metadata.max_epoch_chunk_size);
            max_state_chunk_sizes.push(summary.protocol_metadata.max_state_chunk_size);
            max_transaction_chunk_sizes.push(summary.protocol_metadata.max_transaction_chunk_size);
            max_transaction_output_chunk_sizes
                .push(summary.protocol_metadata.max_transaction_output_chunk_size);
        }

        // 基于各 peer 广告的上限和本地配置计算建议 chunk sizes。
        let optimal_chunk_sizes = calculate_optimal_chunk_sizes(
            &self.data_client_config,
            max_epoch_chunk_sizes,
            max_state_chunk_sizes,
            max_transaction_chunk_sizes,
            max_transaction_output_chunk_sizes,
        );
        GlobalDataSummary {
            advertised_data,
            optimal_chunk_sizes,
        }
    }

    /// 返回 peer 到 state 的共享映射。
    ///
    /// 主要供测试和观测使用；调用方拿到的是同一个 `DashMap`，因此应避免长时间持有 entry guard。
    pub fn get_peer_to_states(&self) -> Arc<DashMap<PeerNetworkId, PeerState>> {
        self.peer_to_state.clone()
    }
}

/// 计算各数据类型的建议 chunk size。
///
/// 对每类 chunk size 取 peer 广告值的中位数，再受本地配置上限约束。中位数假设大多数诚实 peer
/// 对合理大小基本一致，可以降低单个异常或恶意 peer 把 chunk size 拉得过大/过小的影响。
pub(crate) fn calculate_optimal_chunk_sizes(
    config: &AptosDataClientConfig,
    max_epoch_chunk_sizes: Vec<u64>,
    max_state_chunk_sizes: Vec<u64>,
    max_transaction_chunk_sizes: Vec<u64>,
    max_transaction_output_chunk_size: Vec<u64>,
) -> OptimalChunkSizes {
    let epoch_chunk_size = median_or_max(max_epoch_chunk_sizes, config.max_epoch_chunk_size);
    let state_chunk_size = median_or_max(max_state_chunk_sizes, config.max_state_chunk_size);
    let transaction_chunk_size = median_or_max(
        max_transaction_chunk_sizes,
        config.max_transaction_chunk_size,
    );
    let transaction_output_chunk_size = median_or_max(
        max_transaction_output_chunk_size,
        config.max_transaction_output_chunk_size,
    );

    OptimalChunkSizes {
        epoch_chunk_size,
        state_chunk_size,
        transaction_chunk_size,
        transaction_output_chunk_size,
    }
}

/// 计算给定值集合的中位数，并与本地最大值取较小者。
///
/// 空集合没有中位数时直接使用 `max_value`。输入会在函数内排序，调用方不应依赖传入 `Vec` 的原顺序。
fn median_or_max<T: Ord + Copy>(mut values: Vec<T>, max_value: T) -> T {
    // 原地排序后取中间元素；偶数长度时使用上中位数。
    values.sort_unstable();
    let idx = values.len() / 2;
    let median = values.get(idx).copied();

    // 没有中位数时使用配置上限；有中位数时仍不得超过配置上限。
    min(median.unwrap_or(max_value), max_value)
}

/// 返回给定 peer 的指标 bucket id。
///
/// peer id 基数很高，直接作为指标 label 会造成指标爆炸。这里用 peer id 第一个字节取模，
/// 只保留粗粒度分布信息。
pub fn get_bucket_id_for_peer(peer: PeerNetworkId) -> u8 {
    let peer_id_bytes = peer.peer_id().into_bytes();
    peer_id_bytes[0] % NUM_PEER_BUCKETS_FOR_METRICS
}

/// 更新每个 network 中被忽略 peer 的数量指标。
fn update_peer_ignored_metrics(peer_to_state: Arc<DashMap<PeerNetworkId, PeerState>>) {
    // 先按 network 聚合当前被忽略 peer 数。
    let mut ignored_peer_counts_by_network: BTreeMap<NetworkId, u64> = BTreeMap::new();
    for peer_state_entry in peer_to_state.iter() {
        // 从 `DashMap` entry 中读取 peer id 和状态快照。
        let peer = *peer_state_entry.key();
        let network_id = peer.network_id();
        let peer_state = peer_state_entry.value();

        // 获取或初始化该 network 的计数项。
        let network_count_entry = ignored_peer_counts_by_network
            .entry(network_id)
            .or_default();

        // 只有当前评分低于阈值且配置启用时才计入 ignored。
        if peer_state.is_ignored() {
            *network_count_entry += 1;
        }
    }

    // 将本次快照写入 gauge。
    for (network_id, ignored_peer_count) in ignored_peer_counts_by_network.iter() {
        metrics::set_gauge(
            &metrics::IGNORED_PEERS,
            &network_id.to_string(),
            *ignored_peer_count,
        );
    }
}

/// 按 peer bucket 输出请求/响应计数日志。
///
/// 日志保留 bucket id 而不是完整 peer id 维度的指标，以便人工排查请求分布而不扩大指标基数。
fn update_peer_request_logs(peer_to_state: Arc<DashMap<PeerNetworkId, PeerState>>) {
    // 收集每个 peer 当前的发送和接收计数快照。
    let mut request_and_response_counts = vec![];
    for peer_state_entry in peer_to_state.iter() {
        // 读取 peer、bucket id 和按类型聚合的计数。
        let peer = *peer_state_entry.key();
        let peer_bucket_id = get_bucket_id_for_peer(peer);
        let sent_requests_by_type = peer_state_entry.get_sent_requests_by_type();
        let received_responses_by_type = peer_state_entry.get_received_responses_by_type();

        // 组装单个 peer 的日志片段。
        let peer_and_requests_string = format!(
            "Peer: {:?}, Bucket ID: {:?}, Sent request counts: {:?}, Received response counts: {:?}",
            peer, peer_bucket_id, sent_requests_by_type, received_responses_by_type
        );
        request_and_response_counts.push(peer_and_requests_string);
    }

    // 输出本轮采样的所有 peer 请求/响应计数。
    info!(LogSchema::new(LogEntry::PeerStates)
        .event(LogEvent::PeerRequestResponseCounts)
        .message(&format!(
            "Peer request and response counts: {:?}",
            request_and_response_counts
        )));
}

/// 按 peer bucket 更新请求/响应计数指标。
///
/// 该聚合把多个 peer 的同类请求合并到固定 bucket 中，保留趋势同时避免高基数指标。
fn update_peer_request_metrics(peer_to_state: Arc<DashMap<PeerNetworkId, PeerState>>) {
    // 聚合每个 bucket 内所有 peer 的请求和响应计数。
    let mut sent_requests_by_peer_bucket: BTreeMap<u8, BTreeMap<String, u64>> = BTreeMap::new();
    let mut received_responses_by_peer_bucket: BTreeMap<u8, BTreeMap<String, u64>> =
        BTreeMap::new();
    for peer_state_entry in peer_to_state.iter() {
        // 读取 peer 的 bucket 和当前计数快照。
        let peer = *peer_state_entry.key();
        let peer_bucket_id = get_bucket_id_for_peer(peer);
        let sent_requests_by_type = peer_state_entry.get_sent_requests_by_type();
        let received_responses_by_type = peer_state_entry.get_received_responses_by_type();

        // 将发送请求计数累加到对应 bucket。
        let sent_requests_by_bucket = sent_requests_by_peer_bucket
            .entry(peer_bucket_id)
            .or_default();
        for (request_label, count) in sent_requests_by_type.iter() {
            *sent_requests_by_bucket
                .entry(request_label.clone())
                .or_default() += count;
        }

        // 将接收响应计数累加到对应 bucket。
        let received_responses_by_bucket = received_responses_by_peer_bucket
            .entry(peer_bucket_id)
            .or_default();
        for (response_label, count) in received_responses_by_type.iter() {
            *received_responses_by_bucket
                .entry(response_label.clone())
                .or_default() += count;
        }
    }

    // 更新发送请求分桶指标。
    for (peer_bucket_id, sent_requests_by_type) in sent_requests_by_peer_bucket.iter() {
        for (request_label, count) in sent_requests_by_type.iter() {
            metrics::set_gauge_for_bucket(
                &metrics::SENT_REQUESTS_BY_PEER_BUCKET,
                &peer_bucket_id.to_string(),
                request_label,
                *count,
            );
        }
    }

    // 更新接收响应分桶指标。
    for (peer_bucket_id, received_responses_by_type) in received_responses_by_peer_bucket.iter() {
        for (response_label, count) in received_responses_by_type.iter() {
            metrics::set_gauge_for_bucket(
                &metrics::RECEIVED_RESPONSES_BY_PEER_BUCKET,
                &peer_bucket_id.to_string(),
                response_label,
                *count,
            );
        }
    }
}
