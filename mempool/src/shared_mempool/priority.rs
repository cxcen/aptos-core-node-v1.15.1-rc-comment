// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::types::MempoolSenderBucket;
use crate::{counters, network::BroadcastPeerPriority};
use aptos_config::{
    config::{MempoolConfig, NodeType},
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_infallible::RwLock;
use aptos_logger::prelude::*;
use aptos_peer_monitoring_service_types::PeerMonitoringMetadata;
use aptos_time_service::{TimeService, TimeServiceTrait};
use itertools::Itertools;
use std::{
    cmp::{max, min, Ordering},
    collections::{hash_map::RandomState, HashMap},
    hash::{BuildHasher, Hasher},
    sync::Arc,
    time::Instant,
};

/// 一秒包含的微秒数。
const MICROS_PER_SECOND: u64 = 1000 * 1000; // 100 万

/// 提供 peer 优先级比较逻辑的轻量结构。
#[derive(Clone, Debug)]
struct PrioritizedPeersComparator {
    // 当前 mempool 配置，决定是否启用智能优先级、健康阈值和更新时间间隔。
    mempool_config: MempoolConfig,

    // 用于 hash peer id 的随机状态；同一进程内稳定，进程间随机。
    random_state: RandomState,

    // 用于计算健康检查时间戳的时间服务，测试中可替换为 mock。
    time_service: TimeService,
}

impl PrioritizedPeersComparator {
    fn new(mempool_config: MempoolConfig, time_service: TimeService) -> Self {
        Self {
            mempool_config,
            random_state: RandomState::new(),
            time_service,
        }
    }

    /// 为交易转发提供简单 peer 排序。
    /// 返回值越大表示优先级越高。
    fn compare_simple(
        &self,
        peer_a: &(PeerNetworkId, Option<&PeerMonitoringMetadata>),
        peer_b: &(PeerNetworkId, Option<&PeerMonitoringMetadata>),
    ) -> Ordering {
        // 拆出 peer 标识；简单模式忽略监控元数据。
        let (peer_network_id_a, _) = peer_a;
        let (peer_network_id_b, _) = peer_b;

        // 先按网络层级比较：Validator > VFN > Public。
        let network_ordering = compare_network_id(
            &peer_network_id_a.network_id(),
            &peer_network_id_b.network_id(),
        );
        if !network_ordering.is_eq() {
            return network_ordering; // 只有比较出差异时才提前返回。
        }

        // 同一网络内用 peer id hash 做稳定打散，避免固定偏向某个 peer。
        self.compare_hash(peer_network_id_a, peer_network_id_b)
    }

    /// 为交易转发提供带健康度、网络层级、validator 距离和延迟的智能排序。
    /// 返回值越大表示优先级越高。
    fn compare_intelligent(
        &self,
        peer_a: &(PeerNetworkId, Option<&PeerMonitoringMetadata>),
        peer_b: &(PeerNetworkId, Option<&PeerMonitoringMetadata>),
    ) -> Ordering {
        // 拆出 peer 标识和 peer monitoring 元数据。
        let (peer_network_id_a, monitoring_metadata_a) = peer_a;
        let (peer_network_id_b, monitoring_metadata_b) = peer_b;

        // 先按健康度比较，例如同步落后是否超过阈值。
        let unhealthy_ordering = compare_peer_health(
            &self.mempool_config,
            &self.time_service,
            monitoring_metadata_a,
            monitoring_metadata_b,
        );
        if !unhealthy_ordering.is_eq() {
            return unhealthy_ordering; // 只有比较出差异时才提前返回。
        }

        // 再按网络层级比较：Validator > VFN > Public。
        let network_ordering = compare_network_id(
            &peer_network_id_a.network_id(),
            &peer_network_id_b.network_id(),
        );
        if !network_ordering.is_eq() {
            return network_ordering; // 只有比较出差异时才提前返回。
        }

        // 然后比较 peer 到 validator 的距离，避开错误配置或连接异常的 peer。
        let distance_ordering =
            compare_validator_distance(monitoring_metadata_a, monitoring_metadata_b);
        if !distance_ordering.is_eq() {
            return distance_ordering; // 只有比较出差异时才提前返回。
        }

        // 再比较 ping 延迟，延迟越低越优先。
        let latency_ordering = compare_ping_latency(monitoring_metadata_a, monitoring_metadata_b);
        if !latency_ordering.is_eq() {
            return latency_ordering; // 只有比较出差异时才提前返回。
        }

        // 最后用 peer id hash 稳定打散；在监控数据充分时通常很少走到这里。
        self.compare_hash(peer_network_id_a, peer_network_id_b)
    }

    /// 比较给定 peer id 的 hash。
    fn compare_hash(
        &self,
        peer_network_id_a: &PeerNetworkId,
        peer_network_id_b: &PeerNetworkId,
    ) -> Ordering {
        let hash_a = self.hash_peer_id(peer_network_id_a);
        let hash_b = self.hash_peer_id(peer_network_id_b);
        hash_a.cmp(&hash_b)
    }

    /// 同一个 mempool 实例内稳定，不同实例之间随机。
    fn hash_peer_id(&self, peer_network_id: &PeerNetworkId) -> u64 {
        let mut hasher = self.random_state.build_hasher();
        hasher.write(peer_network_id.peer_id().as_ref());
        hasher.finish()
    }
}

/// 保存 shared mempool peer 优先级和 sender bucket 分配状态。
#[derive(Clone, Debug)]
pub struct PrioritizedPeersState {
    // 当前 mempool 配置。
    mempool_config: MempoolConfig,

    // 当前优先级排序后的 peer 列表；广播任务读取它来决定上游传播顺序。
    prioritized_peers: Arc<RwLock<Vec<PeerNetworkId>>>,

    // 交易按 sender hash 划分 bucket。负载均衡时，每个 peer 只负责其中一部分 bucket。
    // 这里记录 peer 可以接收哪些 bucket，以及该 peer 对 bucket 是 Primary 还是 Failover。
    peer_to_sender_buckets:
        HashMap<PeerNetworkId, HashMap<MempoolSenderBucket, BroadcastPeerPriority>>,

    // peer 排序比较器。
    peer_comparator: PrioritizedPeersComparator,

    // 是否已经观察到所有 peer 的 ping 延迟；未齐全时会更频繁地重新排序。
    observed_all_ping_latencies: bool,

    // 上次更新 peer 优先级的本地时间。
    last_peer_priority_update: Option<Instant>,

    // 获取本地时间戳的时间服务。
    time_service: TimeService,

    // 节点类型：Validator、ValidatorFullNode 或 PublicFullnode。
    node_type: NodeType,
}

impl PrioritizedPeersState {
    pub fn new(
        mempool_config: MempoolConfig,
        node_type: NodeType,
        time_service: TimeService,
    ) -> Self {
        let prioritized_peers = Arc::new(RwLock::new(Vec::new()));
        let peer_comparator =
            PrioritizedPeersComparator::new(mempool_config.clone(), time_service.clone());

        Self {
            mempool_config,
            prioritized_peers,
            peer_comparator,
            observed_all_ping_latencies: false,
            last_peer_priority_update: None,
            time_service,
            peer_to_sender_buckets: HashMap::new(),
            node_type,
        }
    }

    /// 返回给定 peer 的优先级位置；数值越小，优先级越高。
    pub fn get_peer_priority(&self, peer_network_id: &PeerNetworkId) -> usize {
        let prioritized_peers = self.prioritized_peers.read();
        prioritized_peers
            .iter()
            .find_position(|peer| *peer == peer_network_id)
            .map_or(usize::MAX, |(position, _)| position)
    }

    pub fn get_sender_bucket_priority_for_peer(
        &self,
        peer: &PeerNetworkId,
        sender_bucket: MempoolSenderBucket,
    ) -> Option<BroadcastPeerPriority> {
        self.peer_to_sender_buckets
            .get(peer)
            .and_then(|buckets| buckets.get(&sender_bucket).cloned())
    }

    /// 判断 peer 优先级列表是否应该再次更新。
    pub fn ready_for_update(&self, peers_changed: bool) -> bool {
        // 未启用智能优先级时，只在 peer 集合变化时更新。
        if !self.mempool_config.enable_intelligent_peer_prioritization {
            return peers_changed;
        }

        // 启用智能优先级时，peer 集合变化或延迟数据尚未齐全都应更新。
        // peer 刚连接时监控数据通常滞后到达，持续重排可避免长期使用缺失延迟的排序结果。
        if peers_changed || !self.observed_all_ping_latencies {
            return true;
        }

        // 其它情况下只按配置的更新时间间隔重排。
        match self.last_peer_priority_update {
            None => true, // 还没有执行过更新。
            Some(last_update) => {
                let duration_since_update = self.time_service.now().duration_since(last_update);
                let update_interval_secs = self
                    .mempool_config
                    .shared_mempool_priority_update_interval_secs;
                duration_since_update.as_secs() > update_interval_secs
            },
        }
    }

    pub(crate) fn get_sender_buckets_for_peer(
        &self,
        peer: &PeerNetworkId,
    ) -> Option<&HashMap<MempoolSenderBucket, BroadcastPeerPriority>> {
        self.peer_to_sender_buckets.get(peer)
    }

    /// 使用 peer 比较器按优先级排序。
    /// 输出为降序，即比较值越大的 peer 越靠前。
    fn sort_peers_by_priority(
        &self,
        peers_and_metadata: &[(PeerNetworkId, Option<&PeerMonitoringMetadata>)],
    ) -> Vec<PeerNetworkId> {
        peers_and_metadata
            .iter()
            .sorted_by(|peer_a, peer_b| {
                // 只有配置启用时才使用智能优先级，否则退回简单网络层级排序。
                let ordering = if self.mempool_config.enable_intelligent_peer_prioritization {
                    self.peer_comparator.compare_intelligent(peer_a, peer_b)
                } else {
                    self.peer_comparator.compare_simple(peer_a, peer_b)
                };
                ordering.reverse() // 让比较值更高的 peer 排在前面。
            })
            .map(|(peer, _)| *peer)
            .collect()
    }

    fn update_sender_bucket_for_peers(
        &mut self,
        peer_monitoring_data: &HashMap<PeerNetworkId, Option<&PeerMonitoringMetadata>>,
        num_mempool_txns_received_since_peers_updated: u64,
        num_committed_txns_received_since_peers_updated: u64,
    ) {
        // TODO：如果 top peer 集合没有变化，不应重置 Primary sender bucket 分配。
        // TODO：低负载时可考虑不对 Failover bucket 做负载均衡。
        assert!(self.prioritized_peers.read().len() == peer_monitoring_data.len());

        // 计算可分配 Primary sender bucket 的 top peer 集合。
        let mut top_peers = vec![];
        let secs_elapsed_since_last_update =
            self.last_peer_priority_update.map_or(0, |last_update| {
                self.time_service
                    .now()
                    .duration_since(last_update)
                    .as_secs()
            });

        // 节点处于 state sync 模式时，本地收到的 mempool commit 通知可能多于同一时间窗口内链上真实发生的 commit。
        // `secs_elapsed_since_last_update` 是本地时间而非链上时间，因此 `average_committed_traffic_observed`
        // 只是本地估算值，可能偏离链上实际流量；偏离会导致负载均衡程度过高或过低。
        let average_mempool_traffic_observed = num_mempool_txns_received_since_peers_updated as f64
            / max(1, secs_elapsed_since_last_update) as f64;
        let average_committed_traffic_observed = num_committed_txns_received_since_peers_updated
            as f64
            / max(1, secs_elapsed_since_last_update) as f64;

        // 选择满足观测 TPS 的最高负载均衡阈值配置。
        let threshold_config = self
            .mempool_config
            .load_balancing_thresholds
            .clone()
            .into_iter()
            .rev()
            .find(|threshold_config| {
                threshold_config.avg_mempool_traffic_threshold_in_tps
                    <= max(
                        average_mempool_traffic_observed as u64,
                        average_committed_traffic_observed as u64,
                    )
            })
            .unwrap_or_default();

        let num_top_peers = max(
            1,
            min(
                self.mempool_config.num_sender_buckets,
                if self.mempool_config.enable_max_load_balancing_at_any_load {
                    u8::MAX
                } else {
                    threshold_config.max_number_of_upstream_peers
                },
            ),
        );
        info!(
            "Time elapsed since last peer update: {:?}\n
            Number of mempool transactions received since last peer update: {:?},\n
            Average mempool traffic observed: {:?},\n
            Number of committed transactions received since last peer update: {:?},\n
            Average committed traffic observed: {:?},\n
            Load balancing threshold config: {:?},\n
            Number of top peers picked: {:?}",
            secs_elapsed_since_last_update,
            num_mempool_txns_received_since_peers_updated,
            average_mempool_traffic_observed,
            num_committed_txns_received_since_peers_updated,
            average_committed_traffic_observed,
            threshold_config,
            num_top_peers
        );

        if self.node_type.is_validator_fullnode() {
            // VFN 节点优先选择 VFN 网络中 ping 延迟最低的 peer 作为 Primary。
            let peers_in_vfn_network = self
                .prioritized_peers
                .read()
                .iter()
                .cloned()
                .filter(|peer| peer.network_id() == NetworkId::Vfn)
                .collect::<Vec<_>>();

            if !peers_in_vfn_network.is_empty() {
                top_peers = vec![peers_in_vfn_network[0]];
            }
        }

        if top_peers.is_empty() {
            let base_ping_latency = self.prioritized_peers.read().first().and_then(|peer| {
                peer_monitoring_data
                    .get(peer)
                    .and_then(|metadata| get_peer_ping_latency(metadata))
            });

            // 选择延迟不超过基准 peer 延迟加配置 slack 的 top peer。
            for peer in self.prioritized_peers.read().iter() {
                if top_peers.len() >= num_top_peers as usize {
                    break;
                }

                let ping_latency = peer_monitoring_data
                    .get(peer)
                    .and_then(|metadata| get_peer_ping_latency(metadata));

                if base_ping_latency.is_none()
                    || ping_latency.is_none()
                    || ping_latency.unwrap()
                        < base_ping_latency.unwrap()
                            + (threshold_config.latency_slack_between_top_upstream_peers as f64)
                                / 1000.0
                {
                    top_peers.push(*peer);
                }
            }
        }
        info!(
            "Identified top peers: {:?}, node_type: {:?}",
            top_peers, self.node_type
        );

        assert!(top_peers.len() <= num_top_peers as usize);
        // 只要存在 prioritized peer，top peer 集合就不应为空。
        assert!(self.prioritized_peers.read().is_empty() || !top_peers.is_empty());

        self.peer_to_sender_buckets = HashMap::new();
        if !self.prioritized_peers.read().is_empty() {
            // 以轮询方式给 top peer 分配 Primary sender bucket。
            let mut peer_index = 0;
            for bucket_index in 0..self.mempool_config.num_sender_buckets {
                self.peer_to_sender_buckets
                    .entry(*top_peers.get(peer_index).unwrap())
                    .or_default()
                    .insert(bucket_index, BroadcastPeerPriority::Primary);
                peer_index = (peer_index + 1) % top_peers.len();
            }

            // 继续以轮询方式给其它 peer 分配 Failover sender bucket。
            peer_index = 0;
            let num_prioritized_peers = self.prioritized_peers.read().len();
            for _ in 0..self.mempool_config.default_failovers {
                for bucket_index in 0..self.mempool_config.num_sender_buckets {
                    // 找到第一个尚未持有该 bucket 的 peer，并把该 bucket 作为 Failover 分配给它。
                    for _ in 0..num_prioritized_peers {
                        let peer = self.prioritized_peers.read()[peer_index];
                        let sender_bucket_list =
                            self.peer_to_sender_buckets.entry(peer).or_default();
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            sender_bucket_list.entry(bucket_index)
                        {
                            e.insert(BroadcastPeerPriority::Failover);
                            break;
                        }
                        peer_index = (peer_index + 1) % num_prioritized_peers;
                    }
                }
            }
        }
    }

    /// 更新 peer 优先级列表，并重新计算 sender bucket 到 peer 的 Primary/Failover 分配。
    pub fn update_prioritized_peers(
        &mut self,
        peers_and_metadata: Vec<(PeerNetworkId, Option<&PeerMonitoringMetadata>)>,
        num_mempool_txns_received_since_peers_updated: u64,
        num_committed_txns_received_since_peers_updated: u64,
    ) {
        let peer_monitoring_data: HashMap<PeerNetworkId, Option<&PeerMonitoringMetadata>> =
            peers_and_metadata.clone().into_iter().collect();

        // 计算新的 peer 优先级顺序。
        let new_prioritized_peers = self.sort_peers_by_priority(&peers_and_metadata);

        // 更新 peer 优先级变化指标。
        self.update_prioritized_peer_metrics(&new_prioritized_peers);

        // 发布新的 peer 优先级列表，供广播任务读取。
        *self.prioritized_peers.write() = new_prioritized_peers;

        // 检查当前是否已观察到所有 peer 的 ping 延迟。
        if !self.observed_all_ping_latencies {
            self.observed_all_ping_latencies = peers_and_metadata
                .iter()
                .all(|(_, metadata)| get_peer_ping_latency(metadata).is_some());
        }

        // 按新的优先级和负载估算重新分配 sender bucket。
        self.update_sender_bucket_for_peers(
            &peer_monitoring_data,
            num_mempool_txns_received_since_peers_updated,
            num_committed_txns_received_since_peers_updated,
        );

        // 记录本轮更新的本地时间。
        self.last_peer_priority_update = Some(self.time_service.now());
        info!(
            "Updated prioritized peers. Peer count: {:?}, Latencies: {:?}, Prioritized peers: {:?}, Sender bucket assignment: {:?}",
            peers_and_metadata.len(),
            peers_and_metadata
                .iter()
                .map(|(peer, metadata)| (
                    peer,
                    metadata.map(|metadata| metadata.average_ping_latency_secs)
                ))
                .collect::<Vec<_>>(),
            self.prioritized_peers.read(),
            self.peer_to_sender_buckets,
        );
    }

    /// 根据新的 peer 排序更新优先级变化指标。
    fn update_prioritized_peer_metrics(&mut self, new_prioritized_peers: &Vec<PeerNetworkId>) {
        // 计算优先级位置发生变化的 peer 数量。
        let current_prioritized_peers = self.prioritized_peers.read();
        let num_peers_changed = new_prioritized_peers
            .iter()
            .zip(current_prioritized_peers.iter())
            .filter(|(new_peer, old_peer)| new_peer != old_peer)
            .count();

        // 记录 peer 优先级变化数量。
        info!(
            "Number of peers that changed mempool priorities: {}. New priority list: {:?}",
            num_peers_changed, new_prioritized_peers
        );

        // 更新 peer 优先级变化指标。
        counters::shared_mempool_priority_change_count(num_peers_changed as i64);
    }
}

/// 从监控元数据中读取 peer 到 validator 的距离。
fn get_distance_from_validators(
    monitoring_metadata: &Option<&PeerMonitoringMetadata>,
) -> Option<u64> {
    monitoring_metadata.and_then(|metadata| {
        metadata
            .latest_network_info_response
            .as_ref()
            .map(|network_info_response| network_info_response.distance_from_validators)
    })
}

/// 从监控元数据中读取 peer 的平均 ping 延迟。
fn get_peer_ping_latency(monitoring_metadata: &Option<&PeerMonitoringMetadata>) -> Option<f64> {
    monitoring_metadata.and_then(|metadata| metadata.average_ping_latency_secs)
}

/// 比较两个 peer 的网络层级。
/// 网络层级越高越优先。
fn compare_network_id(network_id_a: &NetworkId, network_id_b: &NetworkId) -> Ordering {
    // 反转默认排序，确保 Validator > VFN > Public。
    network_id_a.cmp(network_id_b).reverse()
}

/// 比较两份监控元数据中的 ping 延迟。
/// 延迟越低越优先。
fn compare_ping_latency(
    monitoring_metadata_a: &Option<&PeerMonitoringMetadata>,
    monitoring_metadata_b: &Option<&PeerMonitoringMetadata>,
) -> Ordering {
    // 从监控元数据中提取 ping 延迟。
    let ping_latency_a = get_peer_ping_latency(monitoring_metadata_a);
    let ping_latency_b = get_peer_ping_latency(monitoring_metadata_b);

    // 比较 ping 延迟。
    match (ping_latency_a, ping_latency_b) {
        (Some(ping_latency_a), Some(ping_latency_b)) => {
            // 优先选择 ping 延迟更低的 peer。
            ping_latency_a.total_cmp(&ping_latency_b).reverse()
        },
        (Some(_), None) => {
            Ordering::Greater // 有 ping 延迟数据的 peer 优先。
        },
        (None, Some(_)) => {
            Ordering::Less // 有 ping 延迟数据的 peer 优先。
        },
        (None, None) => {
            Ordering::Equal // 两个 peer 都没有 ping 延迟数据。
        },
    }
}

/// 判断给定 peer 监控元数据是否健康。
/// 如果最新 ledger timestamp 与本地时间的差距在最大允许同步落后范围内，则认为健康；缺失元数据视为不健康。
fn check_peer_metadata_health(
    mempool_config: &MempoolConfig,
    time_service: &TimeService,
    monitoring_metadata: &Option<&PeerMonitoringMetadata>,
) -> bool {
    monitoring_metadata
        .and_then(|metadata| {
            metadata
                .latest_node_info_response
                .as_ref()
                .map(|node_information_response| {
                    // 读取 peer 的 ledger timestamp 和当前本地 timestamp。
                    let peer_ledger_timestamp_usecs =
                        node_information_response.ledger_timestamp_usecs;
                    let current_timestamp_usecs = get_timestamp_now_usecs(time_service);

                    // 计算 peer 被视为不健康前允许的最大同步落后时间，单位为微秒。
                    let max_sync_lag_secs =
                        mempool_config.max_sync_lag_before_unhealthy_secs as u64;
                    let max_sync_lag_usecs = max_sync_lag_secs * MICROS_PER_SECOND;

                    // 判断 peer 是否仍在健康同步范围内。
                    current_timestamp_usecs.saturating_sub(peer_ledger_timestamp_usecs)
                        < max_sync_lag_usecs
                })
        })
        .unwrap_or(false) // 缺少元数据时视为不健康。
}

/// 比较两份 peer 监控元数据的健康度。
/// 健康 peer 优先于不健康或缺少元数据的 peer。
fn compare_peer_health(
    mempool_config: &MempoolConfig,
    time_service: &TimeService,
    monitoring_metadata_a: &Option<&PeerMonitoringMetadata>,
    monitoring_metadata_b: &Option<&PeerMonitoringMetadata>,
) -> Ordering {
    // 分别检查两份监控元数据的健康度。
    let is_healthy_a =
        check_peer_metadata_health(mempool_config, time_service, monitoring_metadata_a);
    let is_healthy_b =
        check_peer_metadata_health(mempool_config, time_service, monitoring_metadata_b);

    // 比较健康状态。
    match (is_healthy_a, is_healthy_b) {
        (true, false) => Ordering::Greater, // A 健康，B 不健康。
        (false, true) => Ordering::Less,    // A 不健康，B 健康。
        _ => Ordering::Equal,               // 两者同为健康或同为不健康。
    }
}

/// 比较两份监控元数据中的 validator distance。
/// 距离越低越优先。
fn compare_validator_distance(
    monitoring_metadata_a: &Option<&PeerMonitoringMetadata>,
    monitoring_metadata_b: &Option<&PeerMonitoringMetadata>,
) -> Ordering {
    // 从监控元数据中读取 validator distance。
    let validator_distance_a = get_distance_from_validators(monitoring_metadata_a);
    let validator_distance_b = get_distance_from_validators(monitoring_metadata_b);

    // 比较 validator distance。
    match (validator_distance_a, validator_distance_b) {
        (Some(validator_distance_a), Some(validator_distance_b)) => {
            // 优先选择 validator distance 更低的 peer。
            validator_distance_a.cmp(&validator_distance_b).reverse()
        },
        (Some(_), None) => {
            Ordering::Greater // 有 validator distance 数据的 peer 优先。
        },
        (None, Some(_)) => {
            Ordering::Less // 有 validator distance 数据的 peer 优先。
        },
        (None, None) => {
            Ordering::Equal // 两个 peer 都没有 validator distance 数据。
        },
    }
}

/// 返回 Unix epoch 以来的当前微秒时间戳。
fn get_timestamp_now_usecs(time_service: &TimeService) -> u64 {
    time_service.now_unix_time().as_micros() as u64
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_config::{
        config::{MempoolConfig, NodeType},
        network_id::{NetworkId, PeerNetworkId},
    };
    use aptos_peer_monitoring_service_types::{
        response::{NetworkInformationResponse, NodeInformationResponse},
        PeerMonitoringMetadata,
    };
    use aptos_types::PeerId;
    use core::cmp::Ordering;
    use std::collections::BTreeMap;

    #[test]
    fn test_compare_network_id() {
        // 创建不同网络类型。
        let validator_network = NetworkId::Validator;
        let vfn_network = NetworkId::Vfn;
        let public_network = NetworkId::Public;

        // 比较 Validator 和 VFN 网络。
        assert_eq!(
            Ordering::Greater,
            compare_network_id(&validator_network, &vfn_network)
        );

        // 比较 Validator 和 Public 网络。
        assert_eq!(
            Ordering::Greater,
            compare_network_id(&validator_network, &public_network)
        );

        // 比较 VFN 和 Public 网络。
        assert_eq!(
            Ordering::Greater,
            compare_network_id(&vfn_network, &public_network)
        );
    }

    #[test]
    fn test_check_peer_metadata_health() {
        // 创建最大同步落后为 10 秒的 mempool 配置。
        let mempool_config = MempoolConfig {
            max_sync_lag_before_unhealthy_secs: 10,
            ..MempoolConfig::default()
        };

        // 创建测试用 mock 时间服务。
        let time_service = TimeService::mock();

        // 创建没有同步落后的监控元数据，表示健康。
        let monitoring_metadata = create_metadata_with_sync_lag(&time_service, 0);

        // 验证 peer 处于健康状态。
        let is_peer_healthy =
            check_peer_metadata_health(&mempool_config, &time_service, &Some(&monitoring_metadata));
        assert!(is_peer_healthy);

        // 推进一段时间，但不足以让 peer 变为不健康。
        time_service.clone().into_mock().advance_secs(5);

        // 验证 peer 仍然健康。
        let is_peer_healthy =
            check_peer_metadata_health(&mempool_config, &time_service, &Some(&monitoring_metadata));
        assert!(is_peer_healthy);

        // 再推进一段时间，但仍不足以让 peer 变为不健康。
        time_service.clone().into_mock().advance_secs(4);

        // 验证 peer 仍然健康。
        let is_peer_healthy =
            check_peer_metadata_health(&mempool_config, &time_service, &Some(&monitoring_metadata));
        assert!(is_peer_healthy);

        // 再推进时间，使 peer 进入不健康状态。
        time_service.clone().into_mock().advance_secs(1);

        // 验证 peer 当前不健康。
        let is_peer_healthy =
            check_peer_metadata_health(&mempool_config, &time_service, &Some(&monitoring_metadata));
        assert!(!is_peer_healthy);
    }

    #[test]
    fn test_compare_peer_health_ordering() {
        // 创建最大同步落后为 10 秒的 mempool 配置。
        let mempool_config = MempoolConfig {
            max_sync_lag_before_unhealthy_secs: 10,
            ..MempoolConfig::default()
        };

        // 创建测试用 mock 时间服务并推进时间。
        let time_service = TimeService::mock();
        time_service.clone().into_mock().advance_secs(100);

        // 创建健康 peer 1 的监控元数据。
        let healthy_metadata_1 = create_metadata_with_sync_lag(&time_service, 9);

        // 创建健康 peer 2 的监控元数据。
        let healthy_metadata_2 = create_metadata_with_sync_lag(&time_service, 5);

        // 创建不健康 peer 1 的监控元数据。
        let unhealthy_metadata_1 = create_metadata_with_sync_lag(&time_service, 11);

        // 创建不健康 peer 2 的监控元数据。
        let unhealthy_metadata_2 = create_metadata_with_sync_lag(&time_service, 20);

        // 验证健康元数据与其它元数据的排序关系。
        for (metadata_1, metadata_2, expected_ordering) in [
            (
                Some(&healthy_metadata_1),
                Some(&healthy_metadata_2),
                Ordering::Equal, // 两者都健康。
            ),
            (
                Some(&healthy_metadata_1),
                Some(&unhealthy_metadata_1),
                Ordering::Greater, // 健康 peer 优先。
            ),
            (Some(&healthy_metadata_1), None, Ordering::Greater), // 健康 peer 优先。
        ] {
            verify_metadata_health_ordering(
                &mempool_config,
                &time_service,
                &metadata_1,
                &metadata_2,
                expected_ordering,
            )
        }

        // 验证不健康元数据与其它元数据的排序关系。
        for (metadata_1, metadata_2, expected_ordering) in [
            (
                Some(&unhealthy_metadata_1),
                Some(&unhealthy_metadata_2),
                Ordering::Equal, // 两者都不健康。
            ),
            (
                Some(&unhealthy_metadata_1),
                Some(&healthy_metadata_1),
                Ordering::Less, // 健康 peer 优先。
            ),
            (Some(&unhealthy_metadata_1), None, Ordering::Equal), // 不健康与缺失元数据等价。
        ] {
            verify_metadata_health_ordering(
                &mempool_config,
                &time_service,
                &metadata_1,
                &metadata_2,
                expected_ordering,
            )
        }

        // 验证缺失元数据与其它元数据的排序关系。
        for (metadata_1, metadata_2, expected_ordering) in [
            (None, None, Ordering::Equal),                        // 两者都缺失。
            (None, Some(&healthy_metadata_1), Ordering::Less),    // 健康 peer 优先。
            (None, Some(&unhealthy_metadata_1), Ordering::Equal), // 缺失与不健康等价。
        ] {
            verify_metadata_health_ordering(
                &mempool_config,
                &time_service,
                &metadata_1,
                &metadata_2,
                expected_ordering,
            )
        }
    }

    #[test]
    fn test_compare_validator_distance() {
        // 创建 validator distance 相同的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_distance(Some(1));
        let monitoring_metadata_2 = create_metadata_with_distance(Some(1));

        // 验证两份元数据排序相等。
        assert_eq!(
            Ordering::Equal,
            compare_validator_distance(
                &Some(&monitoring_metadata_1),
                &Some(&monitoring_metadata_2)
            )
        );

        // 创建 validator distance 不同的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_distance(Some(0));
        let monitoring_metadata_2 = create_metadata_with_distance(Some(4));

        // 验证两份元数据排序不同。
        assert_eq!(
            Ordering::Greater,
            compare_validator_distance(
                &Some(&monitoring_metadata_1),
                &Some(&monitoring_metadata_2)
            )
        );
        assert_eq!(
            Ordering::Less,
            compare_validator_distance(
                &Some(&monitoring_metadata_2),
                &Some(&monitoring_metadata_1)
            )
        );

        // 创建带 distance 和不带 distance 的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_distance(Some(0));
        let monitoring_metadata_2 = create_metadata_with_distance(None);

        // 验证带 distance 的元数据排序更高。
        assert_eq!(
            Ordering::Greater,
            compare_validator_distance(
                &Some(&monitoring_metadata_1),
                &Some(&monitoring_metadata_2)
            )
        );
        assert_eq!(
            Ordering::Less,
            compare_validator_distance(
                &Some(&monitoring_metadata_2),
                &Some(&monitoring_metadata_1)
            )
        );

        // 比较完全缺失的监控元数据。
        assert_eq!(
            Ordering::Greater,
            compare_validator_distance(&Some(&monitoring_metadata_1), &None)
        );
        assert_eq!(
            Ordering::Less,
            compare_validator_distance(&None, &Some(&monitoring_metadata_1))
        );
    }

    #[test]
    fn test_compare_ping_latency() {
        // 创建 ping 延迟相同的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_latency(Some(1.0));
        let monitoring_metadata_2 = create_metadata_with_latency(Some(1.0));

        // 验证两份元数据排序相等。
        assert_eq!(
            Ordering::Equal,
            compare_ping_latency(&Some(&monitoring_metadata_1), &Some(&monitoring_metadata_2))
        );

        // 创建 ping 延迟不同的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_latency(Some(0.5));
        let monitoring_metadata_2 = create_metadata_with_latency(Some(2.0));

        // 验证两份元数据排序不同。
        assert_eq!(
            Ordering::Greater,
            compare_ping_latency(&Some(&monitoring_metadata_1), &Some(&monitoring_metadata_2))
        );
        assert_eq!(
            Ordering::Less,
            compare_ping_latency(&Some(&monitoring_metadata_2), &Some(&monitoring_metadata_1))
        );

        // 创建带 ping 延迟和不带 ping 延迟的监控元数据。
        let monitoring_metadata_1 = create_metadata_with_latency(Some(0.5));
        let monitoring_metadata_2 = create_metadata_with_latency(None);

        // 验证带 ping 延迟的元数据排序更高。
        assert_eq!(
            Ordering::Greater,
            compare_ping_latency(&Some(&monitoring_metadata_1), &Some(&monitoring_metadata_2))
        );
        assert_eq!(
            Ordering::Less,
            compare_ping_latency(&Some(&monitoring_metadata_2), &Some(&monitoring_metadata_1))
        );

        // 比较完全缺失的监控元数据。
        assert_eq!(
            Ordering::Greater,
            compare_ping_latency(&Some(&monitoring_metadata_1), &None)
        );
        assert_eq!(
            Ordering::Less,
            compare_ping_latency(&None, &Some(&monitoring_metadata_1))
        );
    }

    #[test]
    fn test_get_peer_priority() {
        // 创建 peer 优先级状态。
        let prioritized_peers_state = PrioritizedPeersState::new(
            MempoolConfig::default(),
            NodeType::PublicFullnode,
            TimeService::mock(),
        );

        // 创建 peer 列表。
        let validator_peer = create_validator_peer();
        let vfn_peer = create_vfn_peer();
        let public_peer = create_public_peer();

        // 设置优先级排序后的 peer。
        let prioritized_peers = vec![validator_peer, vfn_peer, public_peer];
        prioritized_peers_state
            .prioritized_peers
            .write()
            .clone_from(&prioritized_peers);

        // 验证 peer 优先级位置正确。
        for (index, peer) in prioritized_peers.iter().enumerate() {
            let expected_priority = index;
            let actual_priority = prioritized_peers_state.get_peer_priority(peer);
            assert_eq!(actual_priority, expected_priority);
        }
    }

    fn prioritized_peer_state_well_formed(
        prioritized_peers_state: &PrioritizedPeersState,
        num_sender_buckets: u8,
    ) {
        // 每个 bucket 都应存在一个 Primary peer。
        for bucket in 0..num_sender_buckets {
            assert!(prioritized_peers_state.peer_to_sender_buckets.iter().any(
                |(_, sender_buckets)| {
                    sender_buckets.contains_key(&bucket)
                        && sender_buckets.get(&bucket).unwrap() == &BroadcastPeerPriority::Primary
                }
            ));
        }

        // 每个 bucket 都应存在一个 Failover peer。
        for bucket in 0..num_sender_buckets {
            assert!(prioritized_peers_state.peer_to_sender_buckets.iter().any(
                |(_, sender_buckets)| {
                    sender_buckets.contains_key(&bucket)
                        && sender_buckets.get(&bucket).unwrap() == &BroadcastPeerPriority::Failover
                }
            ));
        }
    }

    fn all_sender_buckets_assigned_to_vfn_network(
        prioritized_peers_state: &PrioritizedPeersState,
        num_sender_buckets: u8,
    ) {
        for bucket in 0..num_sender_buckets {
            assert!(prioritized_peers_state.peer_to_sender_buckets.iter().any(
                |(peer, sender_buckets)| {
                    peer.network_id() == NetworkId::Vfn
                        && sender_buckets.contains_key(&bucket)
                        && sender_buckets.get(&bucket).unwrap() == &BroadcastPeerPriority::Primary
                }
            ));
        }
    }

    #[test]
    fn test_all_sender_buckets_assigned_for_vfns() {
        let mempool_config = MempoolConfig::default();
        let mut prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config.clone(),
            NodeType::ValidatorFullnode,
            TimeService::mock(),
        );

        let peer_metadata_1 = create_metadata_with_distance_and_latency(1, 0.5);
        let peer_1 = (create_public_peer(), Some(&peer_metadata_1));

        let peer_metadata_2 = create_metadata_with_distance_and_latency(1, 0.31);
        let peer_2 = (create_vfn_peer(), Some(&peer_metadata_2));

        // let peer_metadata_3 = create_metadata_with_distance_and_latency(1, 0.5);
        let peer_3 = (create_public_peer(), None);

        let peer_metadata_4 = create_metadata_with_distance_and_latency(1, 0.22);
        let peer_4 = (create_public_peer(), Some(&peer_metadata_4));

        let all_peers = vec![peer_1, peer_2, peer_3, peer_4];
        prioritized_peers_state.update_prioritized_peers(all_peers, 5000, 7000);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );
        all_sender_buckets_assigned_to_vfn_network(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );

        let all_peers = vec![peer_1, peer_2, peer_4];
        prioritized_peers_state.update_prioritized_peers(all_peers, 3000, 7000);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );
        all_sender_buckets_assigned_to_vfn_network(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );

        let all_peers = vec![peer_3, peer_1];
        prioritized_peers_state.update_prioritized_peers(all_peers, 0, 0);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );
    }

    #[test]
    fn test_all_sender_buckets_assigned_for_pfns() {
        let mempool_config = MempoolConfig::default();
        let mut prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config.clone(),
            NodeType::PublicFullnode,
            TimeService::mock(),
        );

        let peer_metadata_1 = create_metadata_with_distance_and_latency(1, 0.5);
        let peer_1 = (create_public_peer(), Some(&peer_metadata_1));

        let peer_metadata_2 = create_metadata_with_distance_and_latency(1, 0.31);
        let peer_2 = (create_vfn_peer(), Some(&peer_metadata_2));

        // let peer_metadata_3 = create_metadata_with_distance_and_latency(1, 0.5);
        let peer_3 = (create_public_peer(), None);

        let peer_metadata_4 = create_metadata_with_distance_and_latency(1, 0.22);
        let peer_4 = (create_public_peer(), Some(&peer_metadata_4));

        let all_peers = vec![peer_1, peer_2, peer_3, peer_4];
        prioritized_peers_state.update_prioritized_peers(all_peers, 5000, 2000);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );

        let all_peers = vec![peer_1, peer_2, peer_4];
        prioritized_peers_state.update_prioritized_peers(all_peers, 3000, 2000);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );

        let all_peers = vec![peer_3, peer_1];
        prioritized_peers_state.update_prioritized_peers(all_peers, 0, 0);
        assert!(!prioritized_peers_state.peer_to_sender_buckets.is_empty());
        prioritized_peer_state_well_formed(
            &prioritized_peers_state,
            mempool_config.num_sender_buckets,
        );
    }

    #[test]
    fn test_ready_for_update_intelligent() {
        // 创建启用智能 peer 优先级的 mempool 配置。
        let shared_mempool_priority_update_interval_secs = 10;
        let enable_intelligent_peer_prioritization = true;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            shared_mempool_priority_update_interval_secs,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let time_service = TimeService::mock();
        let mut prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config.clone(),
            NodeType::PublicFullnode,
            time_service.clone(),
        );

        // 验证尚无上次更新时间时应该更新优先级列表。
        let peers_changed = false;
        assert!(prioritized_peers_state.ready_for_update(peers_changed));

        // 设置上次 peer 优先级更新时间。
        prioritized_peers_state.last_peer_priority_update = Some(Instant::now());

        // 验证尚未观察到所有 ping 延迟时仍应更新优先级列表。
        assert!(prioritized_peers_state.ready_for_update(peers_changed));

        // 设置已观察到全部 ping 延迟的标记。
        prioritized_peers_state.observed_all_ping_latencies = true;

        // 验证时间间隔不足时不应更新优先级列表。
        assert!(!prioritized_peers_state.ready_for_update(peers_changed));

        // 模拟 peer 集合变化，并验证应更新优先级列表。
        assert!(prioritized_peers_state.ready_for_update(true));

        // 推进一段时间，但不足以触发优先级列表更新。
        let time_service = time_service.into_mock();
        time_service.advance_secs(shared_mempool_priority_update_interval_secs / 2);

        // 验证时间间隔不足时不应更新优先级列表。
        assert!(!prioritized_peers_state.ready_for_update(peers_changed));

        // 推进足够时间以触发优先级列表更新。
        time_service.advance_secs(shared_mempool_priority_update_interval_secs + 1);

        // 验证时间间隔足够时应更新优先级列表。
        assert!(prioritized_peers_state.ready_for_update(peers_changed));
    }

    #[test]
    fn test_ready_for_update_simple() {
        // 创建关闭智能 peer 优先级的 mempool 配置。
        let enable_intelligent_peer_prioritization = false;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let time_service = TimeService::mock();
        let prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config.clone(),
            NodeType::PublicFullnode,
            time_service.clone(),
        );

        // 验证 peer 集合变化时会更新优先级列表。
        for _ in 0..10 {
            let peers_changed = true;
            assert!(prioritized_peers_state.ready_for_update(peers_changed));
        }

        // 验证 peer 集合不变时不会更新优先级列表。
        for _ in 0..10 {
            let peers_changed = false;
            assert!(!prioritized_peers_state.ready_for_update(peers_changed));
        }

        // 再次验证 peer 集合变化时会更新优先级列表。
        for _ in 0..10 {
            let peers_changed = true;
            assert!(prioritized_peers_state.ready_for_update(peers_changed));
        }
    }

    #[test]
    fn test_sort_peers_by_priority_intelligent() {
        // 创建启用智能 peer 优先级的 mempool 配置。
        let enable_intelligent_peer_prioritization = true;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config,
            NodeType::PublicFullnode,
            TimeService::mock(),
        );

        // 创建不带监控元数据的 peer 列表。
        let validator_peer = (create_validator_peer(), None);
        let vfn_peer = (create_vfn_peer(), None);
        let public_peer = (create_public_peer(), None);

        // 验证 peer 首先按网络层级排序。
        let all_peers = vec![vfn_peer, public_peer, validator_peer];
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        let expected_peers = vec![validator_peer.0, vfn_peer.0, public_peer.0];
        assert_eq!(prioritized_peers, expected_peers);

        // 创建网络层级相同但 validator distance 不同的 peer 列表。
        let peer_metadata_1 = create_metadata_with_distance(Some(1));
        let public_peer_1 = (create_public_peer(), Some(&peer_metadata_1));

        let peer_metadata_2 = create_metadata_with_distance(None);
        let public_peer_2 = (
            create_public_peer(),
            Some(&peer_metadata_2), // 没有 validator distance。
        );

        let peer_metadata_3 = create_metadata_with_distance(Some(0));
        let public_peer_3 = (create_public_peer(), Some(&peer_metadata_3));

        let peer_metadata_4 = create_metadata_with_distance(Some(2));
        let public_peer_4 = (create_public_peer(), Some(&peer_metadata_4));

        // 验证网络层级相同时会按 validator distance 排序。
        let all_peers = vec![public_peer_1, public_peer_2, public_peer_3, public_peer_4];
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        let expected_peers = vec![
            public_peer_3.0,
            public_peer_1.0,
            public_peer_4.0,
            public_peer_2.0,
        ];
        assert_eq!(prioritized_peers, expected_peers);

        // 创建网络层级和 validator distance 相同但 ping 延迟不同的 peer 列表。
        let peer_metadata_1 = create_metadata_with_distance_and_latency(1, 0.5);
        let public_peer_1 = (create_public_peer(), Some(&peer_metadata_1));

        let peer_metadata_2 = create_metadata_with_distance_and_latency(1, 2.0);
        let public_peer_2 = (create_public_peer(), Some(&peer_metadata_2));

        let peer_metadata_3 = create_metadata_with_distance_and_latency(1, 0.4);
        let public_peer_3 = (create_public_peer(), Some(&peer_metadata_3));

        let peer_metadata_4 = create_metadata_with_distance(Some(1));
        let public_peer_4 = (
            create_public_peer(),
            Some(&peer_metadata_4), // 没有 ping 延迟。
        );

        // 验证网络层级和 validator distance 相同时会按 ping 延迟排序。
        let all_peers = vec![public_peer_1, public_peer_2, public_peer_3, public_peer_4];
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        let expected_peers = vec![
            public_peer_3.0,
            public_peer_1.0,
            public_peer_2.0,
            public_peer_4.0,
        ];
        assert_eq!(prioritized_peers, expected_peers);
    }

    #[test]
    fn test_sort_peers_by_priority_simple() {
        // 创建关闭智能 peer 优先级的 mempool 配置。
        let enable_intelligent_peer_prioritization = false;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config,
            NodeType::PublicFullnode,
            TimeService::mock(),
        );

        // 创建不带监控元数据的 peer 列表。
        let validator_peer = (create_validator_peer(), None);
        let vfn_peer = (create_vfn_peer(), None);
        let public_peer = (create_public_peer(), None);

        // 验证 peer 首先按网络层级排序。
        let all_peers = vec![vfn_peer, public_peer, validator_peer];
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        let expected_peers = vec![validator_peer.0, vfn_peer.0, public_peer.0];
        assert_eq!(prioritized_peers, expected_peers);

        // 创建网络层级相同的 peer 列表。
        let mut all_peers = vec![];
        for _ in 0..100 {
            all_peers.push((create_vfn_peer(), None));
        }

        // 多次按优先级排序，验证输出顺序保持一致。
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        for _ in 0..10 {
            let new_prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
            assert_eq!(prioritized_peers, new_prioritized_peers);
        }
    }

    #[test]
    fn test_update_prioritized_peers_intelligent() {
        // 创建启用智能 peer 优先级的 mempool 配置。
        let enable_intelligent_peer_prioritization = true;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let time_service = TimeService::mock();
        let mut prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config,
            NodeType::PublicFullnode,
            time_service.clone(),
        );

        // 验证初始状态没有上次 peer 优先级更新时间。
        assert!(prioritized_peers_state.last_peer_priority_update.is_none());

        // 创建同时包含有 ping 延迟和无 ping 延迟元数据的 peer 列表。
        let peer_metadata_1 = create_metadata_with_distance_and_latency(1, 0.5);
        let public_peer_1 = (create_public_peer(), Some(&peer_metadata_1));

        let peer_metadata_2 = create_metadata_with_distance_and_latency(1, 2.0);
        let public_peer_2 = (create_public_peer(), Some(&peer_metadata_2));

        let peer_metadata_3 = create_metadata_with_distance_and_latency(1, 0.4);
        let public_peer_3 = (create_public_peer(), Some(&peer_metadata_3));

        let peer_metadata_4 = create_metadata_with_distance(Some(1));
        let public_peer_4 = (
            create_public_peer(),
            Some(&peer_metadata_4), // 没有 ping 延迟。
        );

        // 更新 peer 优先级列表。
        let all_peers = vec![public_peer_1, public_peer_2, public_peer_3, public_peer_4];
        prioritized_peers_state.update_prioritized_peers(all_peers, 5000, 7000);

        // 验证 peer 优先级列表更新正确。
        let expected_peers = vec![
            public_peer_3.0,
            public_peer_1.0,
            public_peer_2.0,
            public_peer_4.0,
        ];
        let prioritized_peers = prioritized_peers_state.prioritized_peers.read().clone();
        assert_eq!(prioritized_peers, expected_peers);

        // 验证上次 peer 优先级更新时间设置正确。
        assert_eq!(
            prioritized_peers_state.last_peer_priority_update,
            Some(time_service.now())
        );

        // 验证尚未设置已观察到全部 ping 延迟的标记。
        assert!(!prioritized_peers_state.observed_all_ping_latencies);

        // 推进一段时间。
        let time_service = time_service.into_mock();
        time_service.advance_secs(100);

        // 仅使用带 ping 延迟的 peer 更新优先级列表。
        let all_peers = vec![public_peer_1, public_peer_2, public_peer_3];
        prioritized_peers_state.update_prioritized_peers(all_peers, 5000, 1000);

        // 验证 peer 优先级列表更新正确。
        let expected_peers = vec![public_peer_3.0, public_peer_1.0, public_peer_2.0];
        let prioritized_peers = prioritized_peers_state.prioritized_peers.read().clone();
        assert_eq!(prioritized_peers, expected_peers);

        // 验证上次 peer 优先级更新时间设置正确。
        assert_eq!(
            prioritized_peers_state.last_peer_priority_update,
            Some(time_service.now())
        );

        // 验证已设置观察到全部 ping 延迟的标记。
        assert!(prioritized_peers_state.observed_all_ping_latencies);
    }

    #[test]
    fn test_update_prioritized_peers_simple() {
        // 创建关闭智能 peer 优先级的 mempool 配置。
        let enable_intelligent_peer_prioritization = false;
        let mempool_config = MempoolConfig {
            enable_intelligent_peer_prioritization,
            ..MempoolConfig::default()
        };

        // 创建 peer 优先级状态。
        let time_service = TimeService::mock();
        let mut prioritized_peers_state = PrioritizedPeersState::new(
            mempool_config,
            NodeType::PublicFullnode,
            time_service.clone(),
        );

        // 创建网络层级不同的 peer 列表。
        let validator_peer = (create_validator_peer(), None);
        let vfn_peer = (create_vfn_peer(), None);
        let public_peer = (create_public_peer(), None);

        // 更新 peer 优先级列表。
        let all_peers = vec![validator_peer, vfn_peer, public_peer];
        prioritized_peers_state.update_prioritized_peers(all_peers, 5000, 2000);

        // 验证 peer 优先级列表更新正确。
        let expected_peers = vec![validator_peer.0, vfn_peer.0, public_peer.0];
        let prioritized_peers = prioritized_peers_state.prioritized_peers.read().clone();
        assert_eq!(prioritized_peers, expected_peers);

        // 创建网络层级相同但监控元数据不同的 peer 列表。
        let mut all_metadata = Vec::new();
        for i in 0..100 {
            let metadata = create_metadata_with_distance_and_latency(i, i as f64);
            all_metadata.push(metadata);
        }
        let all_peers: Vec<_> = all_metadata
            .iter()
            .map(|metadata| (create_public_peer(), Some(metadata)))
            .collect();

        // 多次更新 peer 优先级列表，验证输出顺序保持一致。
        let prioritized_peers = prioritized_peers_state.sort_peers_by_priority(&all_peers);
        for _ in 0..10 {
            prioritized_peers_state.update_prioritized_peers(all_peers.clone(), 5000, 2000);
            let new_prioritized_peers = prioritized_peers_state.prioritized_peers.read().clone();
            assert_eq!(prioritized_peers, new_prioritized_peers);
        }

        // 验证简单模式不会按 validator distance 排序。
        let distance_sorted_peers = all_peers
            .iter()
            .sorted_by(|peer_a, peer_b| compare_validator_distance(&peer_a.1, &peer_b.1).reverse())
            .map(|(peer, _)| *peer)
            .collect::<Vec<_>>();
        assert_ne!(distance_sorted_peers, prioritized_peers);

        // 验证简单模式不会按 ping 延迟排序。
        let latency_sorted_peers = all_peers
            .iter()
            .sorted_by(|peer_a, peer_b| compare_ping_latency(&peer_a.1, &peer_b.1).reverse())
            .map(|(peer, _)| *peer)
            .collect::<Vec<_>>();
        assert_ne!(latency_sorted_peers, prioritized_peers);
    }

    /// 创建带指定 validator distance 的 peer 监控元数据。
    fn create_metadata_with_distance(
        distance_from_validators: Option<u64>,
    ) -> PeerMonitoringMetadata {
        // 创建带指定 distance 的网络信息响应。
        let network_info_response =
            distance_from_validators.map(|distance_from_validators| NetworkInformationResponse {
                connected_peers: BTreeMap::new(),
                distance_from_validators,
            });

        // 创建 peer 监控元数据。
        PeerMonitoringMetadata::new(None, None, network_info_response, None, None)
    }

    /// 创建带指定 validator distance 和 ping 延迟的 peer 监控元数据。
    fn create_metadata_with_distance_and_latency(
        distance_from_validators: u64,
        average_ping_latency_secs: f64,
    ) -> PeerMonitoringMetadata {
        let mut monitoring_metadata = create_metadata_with_distance(Some(distance_from_validators));
        monitoring_metadata.average_ping_latency_secs = Some(average_ping_latency_secs);
        monitoring_metadata
    }

    /// 创建带指定 ping 延迟的 peer 监控元数据。
    fn create_metadata_with_latency(
        average_ping_latency_secs: Option<f64>,
    ) -> PeerMonitoringMetadata {
        // 创建 peer 监控元数据。
        PeerMonitoringMetadata::new(average_ping_latency_secs, None, None, None, None)
    }

    /// 创建带指定同步落后时间的 peer 监控元数据，单位为秒。
    fn create_metadata_with_sync_lag(
        time_service: &TimeService,
        sync_lag_secs: usize,
    ) -> PeerMonitoringMetadata {
        let ledger_timestamp_usecs = get_timestamp_in_past_usecs(time_service, sync_lag_secs);

        let healthy_node_info_response = NodeInformationResponse {
            ledger_timestamp_usecs,
            ..Default::default()
        };
        PeerMonitoringMetadata {
            latest_node_info_response: Some(healthy_node_info_response),
            ..Default::default()
        }
    }

    /// 创建带随机 peer ID 的 validator peer。
    fn create_validator_peer() -> PeerNetworkId {
        PeerNetworkId::new(NetworkId::Validator, PeerId::random())
    }

    /// 创建带随机 peer ID 的 VFN peer。
    fn create_vfn_peer() -> PeerNetworkId {
        PeerNetworkId::new(NetworkId::Vfn, PeerId::random())
    }

    /// 创建带随机 peer ID 的 public peer。
    fn create_public_peer() -> PeerNetworkId {
        PeerNetworkId::new(NetworkId::Public, PeerId::random())
    }

    /// 返回过去某个时间点的微秒时间戳。
    fn get_timestamp_in_past_usecs(time_service: &TimeService, secs_in_past: usize) -> u64 {
        let now_usecs = get_timestamp_now_usecs(time_service);
        now_usecs - ((secs_in_past as u64) * MICROS_PER_SECOND)
    }

    /// 验证 peer 监控元数据的排序结果符合预期。
    fn verify_metadata_health_ordering(
        mempool_config: &MempoolConfig,
        time_service: &TimeService,
        metadata_1: &Option<&PeerMonitoringMetadata>,
        metadata_2: &Option<&PeerMonitoringMetadata>,
        expected_ordering: Ordering,
    ) {
        let ordering = compare_peer_health(mempool_config, time_service, metadata_1, metadata_2);
        assert_eq!(ordering, expected_ordering);
    }
}
