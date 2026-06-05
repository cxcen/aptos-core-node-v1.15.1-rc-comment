// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    logging::{LogEntry, LogEvent, LogSchema},
};
use aptos_config::{config::AptosDataClientConfig, network_id::PeerNetworkId};
use aptos_logger::{sample, sample::SampleRate, warn};
use aptos_network::application::{metadata::PeerMetadata, storage::PeersAndMetadata};
use maplit::hashset;
use ordered_float::OrderedFloat;
use rand::seq::{IteratorRandom, SliceRandom};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

// 常量：错误日志采样间隔，避免 peer metadata 缺失时刷屏。
const ERROR_LOG_FREQ_SECS: u64 = 3;

/// 按 validator 距离和延迟加权选择 peer。
///
/// optimistic fetch 需要更接近最新链头的数据，因此优先按 `distance_from_validators`
/// 从近到远分组；同一距离组内再按延迟权重随机选择。缺少距离或延迟 metadata 的 peer
/// 不参与本轮加权选择，调用方可再用随机回退补齐。
pub fn choose_random_peers_by_distance_and_latency(
    peers: HashSet<PeerNetworkId>,
    peers_and_metadata: Arc<PeersAndMetadata>,
    num_peers_to_choose: usize,
) -> HashSet<PeerNetworkId> {
    // 按 validator 距离聚合 peer 和延迟权重：distance -> [(peer, latency weight)]。
    let mut peers_and_latencies_by_distance = BTreeMap::new();
    for peer in peers {
        if let Some((distance, latency)) =
            get_distance_and_latency_for_peer(&peers_and_metadata, peer)
        {
            let latency_weight = convert_latency_to_weight(latency);
            peers_and_latencies_by_distance
                .entry(distance)
                .or_insert_with(Vec::new)
                .push((peer, latency_weight));
        }
    }

    // `BTreeMap` 按 key 排序，因此会从距离 validator 最近的分组开始选择。
    let mut selected_peers = HashSet::new();
    for (_, peers_and_latencies) in peers_and_latencies_by_distance {
        // 当前距离分组内按延迟权重选择仍需补足的数量。
        let num_peers_remaining = num_peers_to_choose.saturating_sub(selected_peers.len()) as u64;
        let peers = choose_random_peers_by_weight(num_peers_remaining, peers_and_latencies);

        // 合并到最终集合，`HashSet` 去重。
        selected_peers.extend(peers);

        // 已满足数量要求时提前返回，避免引入更远的 peer。
        if selected_peers.len() >= num_peers_to_choose {
            return selected_peers;
        }
    }

    // 返回加权选择结果；可能少于请求数量，由调用方决定是否随机补齐。
    selected_peers
}

/// 从候选 peer 中按延迟权重选择指定数量。
///
/// 延迟越低，转换出的权重越高，被选中的概率越大。如果 `ignore_high_latency_peers` 为 true，
/// 且候选数量足够大，会先截取低延迟子集再加权选择，以降低 tail latency。缺少 latency metadata 的
/// peer 不参与加权选择。
pub fn choose_peers_by_latency(
    data_client_config: Arc<AptosDataClientConfig>,
    num_peers_to_choose: u64,
    potential_peers: HashSet<PeerNetworkId>,
    peers_and_metadata: Arc<PeersAndMetadata>,
    ignore_high_latency_peers: bool,
) -> HashSet<PeerNetworkId> {
    // 没有目标数量或没有候选时直接返回空集合。
    if num_peers_to_choose == 0 || potential_peers.is_empty() {
        return hashset![];
    }

    // 收集候选 peer 的延迟权重。
    let mut potential_peers_and_latency_weights = vec![];
    for peer in potential_peers {
        if let Some(latency) = get_latency_for_peer(&peers_and_metadata, peer) {
            let latency_weight = convert_latency_to_weight(latency);
            potential_peers_and_latency_weights.push((peer, OrderedFloat(latency_weight)));
        }
    }

    // 根据配置判断是否先过滤高延迟 peer。只有候选数量和每次请求的 peer 比例足够大时才过滤，
    // 否则过滤会让选择结果过窄。
    let mut num_peers_to_consider = potential_peers_and_latency_weights.len() as u64;
    if ignore_high_latency_peers {
        let latency_filtering_config = &data_client_config.latency_filtering_config;
        let peer_ratio_per_request = num_peers_to_consider / num_peers_to_choose;
        if num_peers_to_consider >= latency_filtering_config.min_peers_for_latency_filtering
            && peer_ratio_per_request
                >= latency_filtering_config.min_peer_ratio_for_latency_filtering
        {
            // 只考虑延迟最低的一部分 peer。
            num_peers_to_consider /= latency_filtering_config.latency_filtering_reduction_factor
        }
    }

    // 按权重排序并截取参与选择的 peer。当前排序沿用既有行为，不改变运行时语义。
    potential_peers_and_latency_weights.sort_by_key(|(_, latency_weight)| *latency_weight);
    let potential_peers_and_latency_weights = potential_peers_and_latency_weights
        .into_iter()
        .take(num_peers_to_consider as usize)
        .map(|(peer, latency_weight)| (peer, latency_weight.into_inner()))
        .collect::<Vec<_>>();

    // 在截取后的集合中按权重随机选择。
    choose_random_peers_by_weight(num_peers_to_choose, potential_peers_and_latency_weights)
}

/// 从指定 peer 集合中随机选择一个 peer。
pub fn choose_random_peer(peers: HashSet<PeerNetworkId>) -> Option<PeerNetworkId> {
    peers.into_iter().choose(&mut rand::thread_rng())
}

/// 从指定 peer 集合中随机选择若干 peer。
///
/// 如果请求数量大于集合大小，返回全部 peer；如果请求数量为 0，返回空集合。
pub fn choose_random_peers(
    num_peers_to_choose: usize,
    peers: HashSet<PeerNetworkId>,
) -> HashSet<PeerNetworkId> {
    let random_peers = peers
        .into_iter()
        .choose_multiple(&mut rand::thread_rng(), num_peers_to_choose);
    random_peers.into_iter().collect()
}

/// 按给定权重从 peer 列表中随机选择若干 peer。
///
/// 权重由调用方准备，通常来自延迟倒数。若权重无效或随机选择失败，会采样记录警告并返回空集合，
/// 让调用方走随机补齐或错误处理路径。
pub fn choose_random_peers_by_weight(
    num_peers_to_choose: u64,
    peers_and_weights: Vec<(PeerNetworkId, f64)>,
) -> HashSet<PeerNetworkId> {
    // 使用 rand 的加权采样从候选中选择 peer。
    let random_peers_by_weight = peers_and_weights
        .choose_multiple_weighted(
            &mut rand::thread_rng(),
            num_peers_to_choose as usize,
            |peer| peer.1,
        )
        .map(|peers| peers.into_iter().map(|peer| peer.0).collect())
        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()));

    // 选择失败时返回空集合，并采样记录错误。
    random_peers_by_weight.unwrap_or_else(|error| {
        // 采样记录错误，避免异常 metadata 导致日志刷屏。
        log_warning_with_sample(
            LogSchema::new(LogEntry::PeerStates)
                .event(LogEvent::PeerSelectionError)
                .message(&format!(
                    "Unable to select peer by latencies! Error: {:?}",
                    error
                )),
        );

        // 没有 peer 被选中。
        hashset![]
    })
}

/// 将延迟测量值转换为选择权重。
///
/// 延迟越低，权重越高；非正延迟表示 metadata 异常，返回 0 以避免该 peer 被加权偏好。
fn convert_latency_to_weight(latency: f64) -> f64 {
    // 非正延迟没有物理意义，视为不可用权重。
    if latency <= 0.0 {
        return 0.0;
    }

    // 用延迟倒数作为权重，常数只用于调节数值尺度。
    1000.0 / latency
}

/// 如果已选 peer 数量不足，从可服务集合中随机补齐。
///
/// 该函数不会移除已有选择，只从 `serviceable_peers - selected_peers` 中补充，避免重复 peer。
pub fn extend_with_random_peers(
    mut selected_peers: HashSet<PeerNetworkId>,
    serviceable_peers: HashSet<PeerNetworkId>,
    num_required_peers: usize,
) -> HashSet<PeerNetworkId> {
    if selected_peers.len() < num_required_peers {
        // 计算还需要补充的数量，并排除已经选中的 peer。
        let num_remaining_peers = num_required_peers.saturating_sub(selected_peers.len());
        let remaining_serviceable_peers = serviceable_peers
            .difference(&selected_peers)
            .cloned()
            .collect();
        let remaining_peers = choose_random_peers(num_remaining_peers, remaining_serviceable_peers);

        // 将随机补齐结果加入最终集合。
        selected_peers.extend(remaining_peers);
    }

    // 返回原选择与补齐结果的并集。
    selected_peers
}

/// 从 peer monitoring metadata 中读取指定 peer 的平均 ping 延迟。
///
/// 缺少 metadata 或 latency 时采样记录警告，并返回 `None` 让加权选择跳过该 peer。
fn get_latency_for_peer(
    peers_and_metadata: &Arc<PeersAndMetadata>,
    peer: PeerNetworkId,
) -> Option<f64> {
    if let Some(peer_metadata) = get_metadata_for_peer(peers_and_metadata, peer) {
        let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
        if let Some(latency) = peer_monitoring_metadata.average_ping_latency_secs {
            return Some(latency); // 已找到 latency。
        }
    }

    // 没有可用 latency，采样记录后返回 `None`。
    log_warning_with_sample(
        LogSchema::new(LogEntry::PeerStates)
            .event(LogEvent::PeerSelectionError)
            .message(&format!("Unable to get latency for peer! Peer: {:?}", peer)),
    );
    None
}

/// 读取指定 peer 的 validator 距离和平均 ping 延迟。
///
/// 两个值都存在时才返回；任一缺失都会让 peer 跳过距离/延迟加权选择。
fn get_distance_and_latency_for_peer(
    peers_and_metadata: &Arc<PeersAndMetadata>,
    peer: PeerNetworkId,
) -> Option<(u64, f64)> {
    if let Some(peer_metadata) = get_metadata_for_peer(peers_and_metadata, peer) {
        // 从 peer monitoring metadata 中读取 network info 和 ping latency。
        let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
        let distance = peer_monitoring_metadata
            .latest_network_info_response
            .as_ref()
            .map(|response| response.distance_from_validators);
        let latency = peer_monitoring_metadata.average_ping_latency_secs;

        // 两个观测值都存在时才参与选择。
        if let (Some(distance), Some(latency)) = (distance, latency) {
            return Some((distance, latency));
        }
    }

    // 距离或延迟缺失，采样记录后返回 `None`。
    log_warning_with_sample(
        LogSchema::new(LogEntry::PeerStates)
            .event(LogEvent::PeerSelectionError)
            .message(&format!(
                "Unable to get distance and latency for peer! Peer: {:?}",
                peer
            )),
    );
    None
}

/// 返回指定 peer 的 metadata。
///
/// metadata 由网络层维护；如果 peer 刚断开或尚未写入 metadata，读取会失败。这里采样记录错误并返回
/// `None`，调用方应跳过该 peer，而不是把缺失 metadata 当作可恢复数据。
pub fn get_metadata_for_peer(
    peers_and_metadata: &Arc<PeersAndMetadata>,
    peer: PeerNetworkId,
) -> Option<PeerMetadata> {
    match peers_and_metadata.get_metadata_for_peer(peer) {
        Ok(peer_metadata) => Some(peer_metadata),
        Err(error) => {
            log_warning_with_sample(
                LogSchema::new(LogEntry::PeerStates)
                    .event(LogEvent::PeerSelectionError)
                    .message(&format!(
                        "Unable to get peer metadata! Peer: {:?}, Error: {:?}",
                        peer, error
                    )),
            );
            None // 未找到 metadata。
        },
    }
}

/// 按固定频率采样输出 warning 日志。
fn log_warning_with_sample(log: LogSchema) {
    sample!(
        SampleRate::Duration(Duration::from_secs(ERROR_LOG_FREQ_SECS)),
        warn!(log);
    );
}

#[cfg(test)]
mod tests {
    use crate::utils::{choose_random_peer, choose_random_peers, choose_random_peers_by_weight};
    use aptos_config::network_id::{NetworkId, PeerNetworkId};
    use aptos_types::PeerId;
    use maplit::hashset;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn test_choose_random_peer() {
        // 空集合中无法选出 peer，应返回 `None`。
        let chosen_peer = choose_random_peer(hashset![]);
        assert!(chosen_peer.is_none());

        // 单元素集合应返回唯一 peer。
        let peer = create_random_peer_network_id();
        let chosen_peer = choose_random_peer(hashset![peer]);
        assert_eq!(chosen_peer, Some(peer));

        // 两元素集合应返回其中一个 peer。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let chosen_peer = choose_random_peer(hashset![peer_1, peer_2]);
        assert!(chosen_peer == Some(peer_1) || chosen_peer == Some(peer_2));

        // 多元素集合应返回某个 peer。
        let peers = (0..10)
            .map(|_| create_random_peer_network_id())
            .collect::<HashSet<_>>();
        let chosen_peer = choose_random_peer(peers);
        assert!(chosen_peer.is_some());
    }

    #[test]
    fn test_choose_random_peers() {
        // 从空集合选择 1 个 peer 时应返回空集合。
        let chosen_peers = choose_random_peers(1, hashset![]);
        assert!(chosen_peers.is_empty());

        // 从单元素集合选择 1 个 peer 时应返回该 peer。
        let peer = create_random_peer_network_id();
        let chosen_peers = choose_random_peers(1, hashset![peer]);
        assert_eq!(chosen_peers, hashset![peer]);

        // 请求数量等于集合大小时应返回全部 peer。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let chosen_peers = choose_random_peers(2, hashset![peer_1, peer_2]);
        assert_eq!(chosen_peers, hashset![peer_1, peer_2]);

        // 请求数量大于集合大小时仍只返回全部可用 peer。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let chosen_peers = choose_random_peers(5, hashset![peer_1, peer_2]);
        assert_eq!(chosen_peers, hashset![peer_1, peer_2]);

        // 请求数量小于集合大小时只返回指定数量。
        let peers = (0..10)
            .map(|_| create_random_peer_network_id())
            .collect::<HashSet<_>>();
        let chosen_peers = choose_random_peers(5, peers);
        assert_eq!(chosen_peers.len(), 5);

        // 请求数量为 0 时应返回空集合。
        let peers = (0..10)
            .map(|_| create_random_peer_network_id())
            .collect::<HashSet<_>>();
        let chosen_peers = choose_random_peers(0, peers);
        assert!(chosen_peers.is_empty());
    }

    #[test]
    fn test_choose_random_peers_by_weight() {
        // 加权选择空集合时应返回空集合。
        let chosen_peers = choose_random_peers_by_weight(1, vec![]);
        assert!(chosen_peers.is_empty());

        // 加权选择单元素集合时应返回该 peer。
        let peer = create_random_peer_network_id();
        let chosen_peers = choose_random_peers_by_weight(1, vec![(peer, 1.0)]);
        assert_eq!(chosen_peers, hashset![peer]);

        // 加权请求数量等于集合大小时应返回全部 peer。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let chosen_peers = choose_random_peers_by_weight(2, vec![(peer_1, 1.0), (peer_2, 1.0)]);
        assert_eq!(chosen_peers, hashset![peer_1, peer_2]);

        // 加权请求数量大于集合大小时仍只返回全部可用 peer。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let chosen_peers = choose_random_peers_by_weight(5, vec![(peer_1, 1.0), (peer_2, 1.0)]);
        assert_eq!(chosen_peers, hashset![peer_1, peer_2]);

        // 加权请求数量小于集合大小时只返回指定数量。
        let peers_and_weights = (0..10)
            .map(|_| (create_random_peer_network_id(), 1.0))
            .collect::<Vec<_>>();
        let chosen_peers = choose_random_peers_by_weight(5, peers_and_weights);
        assert_eq!(chosen_peers.len(), 5);

        // 加权请求数量为 0 时应返回空集合。
        let peers_and_weights = (0..10)
            .map(|_| (create_random_peer_network_id(), 1.0))
            .collect::<Vec<_>>();
        let chosen_peers = choose_random_peers_by_weight(0, peers_and_weights);
        assert!(chosen_peers.is_empty());

        // 构造权重递减的 peer 集合，用统计结果验证权重影响。
        let peer_1 = create_random_peer_network_id();
        let peer_2 = create_random_peer_network_id();
        let peer_3 = create_random_peer_network_id();
        let peers_and_weights = vec![(peer_1, 1000.0), (peer_2, 100.0), (peer_3, 1.0)];

        // 多次选择单个 peer，并累计每个 peer 的命中次数。
        let mut chosen_peers_and_counts = HashMap::new();
        for _ in 0..1_000_000 {
            // 每轮只应返回 1 个 peer。
            let chosen_peers = choose_random_peers_by_weight(1, peers_and_weights.clone());
            assert_eq!(chosen_peers.len(), 1);

            // 更新该 peer 的命中次数。
            let chosen_peer = chosen_peers.into_iter().next().unwrap();
            *chosen_peers_and_counts.entry(chosen_peer).or_insert(0) += 1;
        }

        // 权重越小，被选中的次数应越低。
        let peer_count_1 = chosen_peers_and_counts.get(&peer_1).unwrap_or(&0);
        let peer_count_2 = chosen_peers_and_counts.get(&peer_2).unwrap_or(&0);
        let peer_count_3 = chosen_peers_and_counts.get(&peer_3).unwrap_or(&0);
        assert!(peer_count_1 > peer_count_2);
        assert!(peer_count_2 > peer_count_3);
    }

    /// 创建并返回随机的 peer network id。
    fn create_random_peer_network_id() -> PeerNetworkId {
        // 随机选择一个 network id。
        let network_id = match rand::random::<u8>() % 3 {
            0 => NetworkId::Validator,
            1 => NetworkId::Vfn,
            _ => NetworkId::Public,
        };

        // 生成随机 peer id。
        let peer_id = PeerId::random();

        PeerNetworkId::new(network_id, peer_id)
    }
}
