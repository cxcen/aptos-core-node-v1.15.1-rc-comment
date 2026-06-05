// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 对端选择逻辑把候选对端按角色、健康度、连接状态、延迟和随机化策略排序。
//! 这里的结果会直接影响 validator/fullnode 网络的拓扑：优先对端用于保证关键连接，
//! 普通发现对端用于补足连接数。选择函数只计算集合，不执行拨号；实际连接和
//! 背压由 ConnectivityManager 与 PeerManager 的请求通道承担。

use crate::{
    connectivity_manager::{DiscoveredPeer, DiscoveredPeerSet},
    logging::NetworkSchema,
};
use aptos_config::network_id::NetworkContext;
use aptos_infallible::RwLock;
use aptos_logger::error;
use aptos_types::PeerId;
use maplit::hashset;
use ordered_float::OrderedFloat;
use rand_latest::prelude::*;
use std::{cmp::Ordering, collections::HashSet, sync::Arc};

/// 从 eligible peers 中随机选择要拨号的 peers。
///
/// 选择前会考虑最近拨号时间，避免过于频繁地反复拨打同一批 peers。
pub fn choose_peers_to_dial_randomly(
    mut eligible_peers: Vec<(PeerId, DiscoveredPeer)>,
    num_peers_to_dial: usize,
) -> Vec<(PeerId, DiscoveredPeer)> {
    // 先打乱 peers，避免总是优先拨打同一批。
    eligible_peers.shuffle(&mut ::rand_latest::thread_rng());
    // 再按优先级排序；该排序会考虑最近拨号时间。
    eligible_peers
        .sort_by(|(_, peer), (_, other)| peer.partial_cmp(other).unwrap_or(Ordering::Equal));
    // 截取本轮要拨号的 peers。
    eligible_peers.into_iter().take(num_peers_to_dial).collect()
}

/// 从给定 peers 中按 latency 权重随机选择 peers。
pub fn choose_random_peers_by_ping_latency(
    network_context: NetworkContext,
    eligible_peers: Vec<(PeerId, DiscoveredPeer)>,
    num_peers_to_choose: usize,
    discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
) -> Vec<(PeerId, DiscoveredPeer)> {
    // 收集全部 eligible peer IDs。
    let eligible_peer_ids = eligible_peers
        .iter()
        .map(|(peer_id, _)| *peer_id)
        .collect::<HashSet<_>>();
    // 优先考虑最近没有拨打过的 peer IDs。
    let non_recently_dialed_peer_ids = eligible_peers
        .iter()
        .filter(|(_, peer)| !peer.has_dialed_recently())
        .map(|(peer_id, _)| *peer_id)
        .collect::<HashSet<_>>();
    // 在未最近拨打的 peers 中按 latency 权重选择。
    let mut selected_peer_ids = choose_peers_by_ping_latency(
        &network_context,
        &non_recently_dialed_peer_ids,
        num_peers_to_choose,
        discovered_peers.clone(),
    );
    // 若数量不足，再从剩余 eligible peers 中继续按 latency 权重选择。
    let num_selected_peer_ids = selected_peer_ids.len();
    if num_selected_peer_ids < num_peers_to_choose {
        // 排除已经选中的 peers。
        let unselected_peer_ids = get_unselected_peer_ids(&eligible_peer_ids, &selected_peer_ids);
        // 选择还需要补足的 peers。
        let num_remaining_peers = num_peers_to_choose.saturating_sub(num_selected_peer_ids);
        let remaining_selected_peer_ids = choose_peers_by_ping_latency(
            &network_context,
            &unselected_peer_ids,
            num_remaining_peers,
            discovered_peers,
        );
        // 合并补足的 peers。
        selected_peer_ids.extend(remaining_selected_peer_ids);
    }
    // 如果缺少 ping latency 导致仍然不足，则随机补齐。
    let selected_peer_ids =
        extend_with_random_peers(selected_peer_ids, &eligible_peer_ids, num_peers_to_choose);
    // 过滤已有 owned eligible_peers，避免重新获取 shared DiscoveredPeerSet 锁并再次 clone。
    filter_eligible_peers_by_ids(eligible_peers, &selected_peer_ids)
}

/// 判断是否应该按 ping latency 选择 peers。
///
/// 该策略只适用于 public network；validator 和 VFN 网络通常建立 all-to-all 连接。
pub fn should_select_peers_by_latency(
    network_context: &NetworkContext,
    enable_latency_aware_dialing: bool,
) -> bool {
    network_context.network_id().is_public_network() && enable_latency_aware_dialing
}

/// 从候选 peers 中选择指定数量 peers，选择概率由 ping latency 权重决定。
///
/// latency 越低，权重越高，越容易被选中。
fn choose_peers_by_ping_latency(
    network_context: &NetworkContext,
    peer_ids: &HashSet<PeerId>,
    num_peers_to_choose: usize,
    discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
) -> HashSet<PeerId> {
    // 没有可选 peers 时直接返回空集合。
    if num_peers_to_choose == 0 || peer_ids.is_empty() {
        return hashset![];
    }
    // 收集所有有 ping latency 的 peers 及其权重。
    let mut peer_ids_and_latency_weights = vec![];
    for peer_id in peer_ids {
        if let Some(ping_latency_secs) = discovered_peers.read().get_ping_latency_secs(peer_id) {
            let latency_weight = convert_latency_to_weight(ping_latency_secs);
            peer_ids_and_latency_weights.push((peer_id, OrderedFloat(latency_weight)));
        }
    }
    // 根据权重随机选择 peers。
    let weighted_selected_peers = peer_ids_and_latency_weights
        .choose_multiple_weighted(
            &mut ::rand_latest::thread_rng(),
            num_peers_to_choose,
            |peer| peer.1,
        )
        .map(|peers| peers.into_iter().map(|peer| *peer.0).collect::<Vec<_>>());
    // 返回按权重选出的 peers；选择失败时记录错误并返回空集合。
    weighted_selected_peers
        .unwrap_or_else(|error| {
            // 未能选出任何 peer。
            error!(
                NetworkSchema::new(network_context),
                "Failed to choose peers by latency for network context: {:?}. Error: {:?}",
                network_context,
                error
            );
            vec![]
        })
        .into_iter()
        .collect::<HashSet<_>>()
}

/// 将 latency measurement 转换为选择权重。
///
/// 权重按 latency 倒数计算，并通过缩放因子让低延迟 peers 获得更高权重。
fn convert_latency_to_weight(latency_secs: f64) -> f64 {
    // latency <= 0 表示观测异常，权重视为 0。
    if latency_secs <= 0.0 {
        return 0.0;
    }
    // 取 latency 倒数作为基础权重。
    let mut weight = 1.0 / latency_secs;
    // 每增加 25ms latency 将权重减半，以突出低 latency peers。
    let num_reductions = (latency_secs / 0.025) as usize;
    for _ in 0..num_reductions {
        weight /= 2.0;
    }

    weight
}

/// 如果已选 peers 少于需求数量，则从 serviceable peers 中随机补齐。
fn extend_with_random_peers(
    mut selected_peer_ids: HashSet<PeerId>,
    peer_ids: &HashSet<PeerId>,
    num_required_peers: usize,
) -> HashSet<PeerId> {
    // 只有当前选择数量不足时才随机补齐。
    let num_selected_peers = selected_peer_ids.len();
    if num_selected_peers < num_required_peers {
        // 排除已经选中的 peers。
        let unselected_peer_ids = get_unselected_peer_ids(peer_ids, &selected_peer_ids);
        // 随机选择剩余需要的 peers。
        let num_remaining_peers = num_required_peers.saturating_sub(num_selected_peers);
        let remaining_peer_ids = unselected_peer_ids
            .into_iter()
            .choose_multiple(&mut ::rand_latest::thread_rng(), num_remaining_peers);
        // 将补齐 peers 加入 selected set。
        selected_peer_ids.extend(remaining_peer_ids);
    }

    selected_peer_ids
}

/// 只返回 ID 属于 selected set 的 eligible peers。
///
/// 调用方已经拥有 `eligible_peers` 数据，因此这里避免重新获取 shared `DiscoveredPeerSet`
/// 的锁并逐个 clone。
fn filter_eligible_peers_by_ids(
    eligible_peers: Vec<(PeerId, DiscoveredPeer)>,
    selected_peer_ids: &HashSet<PeerId>,
) -> Vec<(PeerId, DiscoveredPeer)> {
    eligible_peers
        .into_iter()
        .filter(|(peer_id, _)| selected_peer_ids.contains(peer_id))
        .collect()
}

/// 返回 eligible peer IDs 中尚未被选中的 peer IDs。
fn get_unselected_peer_ids(
    eligible_peer_ids: &HashSet<PeerId>,
    selected_peer_ids: &HashSet<PeerId>,
) -> HashSet<PeerId> {
    eligible_peer_ids
        .difference(selected_peer_ids)
        .cloned()
        .collect()
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_config::{
        config::{PeerRole, RoleType},
        network_id::NetworkId,
    };
    use aptos_types::account_address::AccountAddress;
    use rand::Rng;
    use std::collections::{BinaryHeap, HashMap};

    #[test]
    fn test_choose_random_peers() {
        // 创建空 eligible peers 集合。
        let eligible_peers = vec![];
        // 随机选择若干 peers，并验证没有 peer 被选中。
        let selected_peers = choose_peers_to_dial_randomly(eligible_peers, 5);
        assert!(selected_peers.is_empty());
        // 创建较大的 eligible peers 集合。
        let eligible_peers = create_eligible_peers(100);
        // 随机选择若干 peers，并验证选中数量。
        let num_peers_to_dial = 5;
        let selected_peers = choose_peers_to_dial_randomly(eligible_peers, num_peers_to_dial);
        assert_eq!(selected_peers.len(), num_peers_to_dial);
        // 创建较小的 eligible peers 集合。
        let num_eligible_peers = 5;
        let eligible_peers = create_eligible_peers(num_eligible_peers);
        // 请求选择超过候选数量的 peers，并验证最多只返回全部候选。
        let selected_peers = choose_peers_to_dial_randomly(eligible_peers, 20);
        assert_eq!(selected_peers.len(), num_eligible_peers);
    }

    #[test]
    fn test_choose_random_peers_shuffle() {
        // 创建 10 个 eligible peers。
        let num_eligible_peers = 10;
        let eligible_peers = create_eligible_peers(num_eligible_peers);
        // 随机选择全部 peers，并验证数量。
        let selected_peers_1 =
            choose_peers_to_dial_randomly(eligible_peers.clone(), num_eligible_peers);
        assert_eq!(selected_peers_1.len(), num_eligible_peers);
        // 再次随机选择全部 peers，并验证数量。
        let selected_peers_2 = choose_peers_to_dial_randomly(eligible_peers, num_eligible_peers);
        assert_eq!(selected_peers_2.len(), num_eligible_peers);
        // 验证两次选中的 peer 集合一致。
        for peer in selected_peers_1.clone() {
            assert!(selected_peers_2.contains(&peer));
        }
        // 验证顺序不同，说明 peers 被随机 shuffle。
        assert_ne!(selected_peers_1, selected_peers_2);
    }

    #[test]
    fn test_choose_random_peers_recently_dialed() {
        // 创建 eligible peers 集合。
        let mut eligible_peers = vec![];
        // 添加最近未拨打过的 peers。
        let num_non_dialed_peers = 20;
        let non_dialed_peers = insert_non_dialed_peers(num_non_dialed_peers, &mut eligible_peers);
        // 添加最近已经拨打过的 peers。
        let num_dialed_peers = 60;
        let dialed_peers = insert_dialed_peers(num_dialed_peers, &mut eligible_peers);
        // 在不超过未拨打 peers 数量时选择，验证只选最近未拨打 peers。
        for num_peers_to_dial in 1..=num_non_dialed_peers {
            // 随机选择 peers 并验证选中数量。
            let selected_peers =
                choose_peers_to_dial_randomly(eligible_peers.clone(), num_peers_to_dial);
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 验证选中 peers 都不是最近拨打过的 peers。
            for (peer_id, _) in selected_peers {
                assert!(non_dialed_peers.contains(&peer_id));
                assert!(!dialed_peers.contains(&peer_id));
            }
        }
        // 超过未拨打 peers 数量后，验证两类 peers 都可能被选中。
        let mut non_dialed_peer_selected = false;
        let mut dialed_peer_selected = false;
        let total_num_peers = num_non_dialed_peers + num_dialed_peers;
        for num_peers_to_dial in num_non_dialed_peers + 1..=total_num_peers {
            // 随机选择 peers 并验证选中数量。
            let selected_peers =
                choose_peers_to_dial_randomly(eligible_peers.clone(), num_peers_to_dial);
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 更新选中类型标志。
            for (peer_id, _) in selected_peers {
                if non_dialed_peers.contains(&peer_id) {
                    non_dialed_peer_selected = true;
                }
                if dialed_peers.contains(&peer_id) {
                    dialed_peer_selected = true;
                }
            }
            // 验证至少选中过两类 peers。
            assert!(non_dialed_peer_selected);
            assert!(dialed_peer_selected);
        }
    }

    #[test]
    fn test_choose_peers_by_latency_dialed() {
        // 创建 eligible peers 集合。
        let mut eligible_peers = vec![];
        // 添加最近未拨打过的 peers。
        let num_non_dialed_peers = 30;
        let non_dialed_peers = insert_non_dialed_peers(num_non_dialed_peers, &mut eligible_peers);
        // 添加最近已经拨打过的 peers。
        let num_dialed_peers = 30;
        let dialed_peers = insert_dialed_peers(num_dialed_peers, &mut eligible_peers);
        // 创建带 ping latency 的 discovered peer set。
        let discovered_peers = create_discovered_peers(eligible_peers.clone(), true);
        // 在不超过未拨打 peers 数量时按 latency 选择并验证结果。
        for num_peers_to_dial in 1..=num_non_dialed_peers {
            // 按 latency 选择 peers 并验证数量。
            let selected_peers = choose_random_peers_by_ping_latency(
                NetworkContext::mock(),
                eligible_peers.clone(),
                num_peers_to_dial,
                discovered_peers.clone(),
            );
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 验证选中 peers 都不是最近拨打过的 peers。
            for (peer_id, _) in selected_peers {
                assert!(non_dialed_peers.contains(&peer_id));
                assert!(!dialed_peers.contains(&peer_id));
            }
        }
        // 超过未拨打 peers 数量后，验证会补选最近拨打过的 peers。
        let total_num_peers = num_non_dialed_peers + num_dialed_peers;
        for num_peers_to_dial in num_non_dialed_peers + 1..=total_num_peers {
            // 按 latency 选择 peers 并验证数量。
            let selected_peers = choose_random_peers_by_ping_latency(
                NetworkContext::mock(),
                eligible_peers.clone(),
                num_peers_to_dial,
                discovered_peers.clone(),
            );
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 收集选中 peer IDs。
            let selected_peer_ids = selected_peers
                .iter()
                .map(|(peer_id, _)| *peer_id)
                .collect::<HashSet<_>>();
            // 验证所有未拨打 peers 都被选中。
            for non_dialed_peer in non_dialed_peers.clone() {
                assert!(selected_peer_ids.contains(&non_dialed_peer));
            }
            // 验证补选出的 peers 来自最近拨打 peers 集合。
            let dialed_selected_peers = non_dialed_peers
                .difference(&selected_peer_ids)
                .cloned()
                .collect::<HashSet<_>>();
            assert!(dialed_peers.is_superset(&dialed_selected_peers));
        }
    }

    #[test]
    fn test_choose_peers_by_latency_missing_pings() {
        // 创建空 eligible peers 集合。
        let mut eligible_peers = vec![];
        // 按 latency 选择若干 peers，并验证空集合不会选出 peer。
        let network_context = NetworkContext::mock();
        let discovered_peers = Arc::new(RwLock::new(DiscoveredPeerSet::default()));
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            5,
            discovered_peers.clone(),
        );
        assert!(selected_peers.is_empty());
        // 添加最近未拨打过的 peers。
        let num_non_dialed_peers = 30;
        let _ = insert_non_dialed_peers(num_non_dialed_peers, &mut eligible_peers);
        // 创建不带 ping latency 的 discovered peer set。
        let discovered_peers = create_discovered_peers(eligible_peers.clone(), false);
        // 按 latency 选择若干 peers，缺少 latency 时会随机补齐。
        let num_peers_to_choose = 5;
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_peers_to_choose,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_peers_to_choose);
        // 选择全部 peers，并验证数量。
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_non_dialed_peers,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_non_dialed_peers);
        // 请求超过可用 peers 数量，并验证最多返回可用数量。
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_non_dialed_peers + 1,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_non_dialed_peers);
        // 添加最近已经拨打过且没有 ping latency 的 peers。
        let num_dialed_peers = 30;
        let _ = insert_dialed_peers(num_dialed_peers, &mut eligible_peers);
        // 重新创建不带 ping latency 的 discovered peer set。
        let discovered_peers = create_discovered_peers(eligible_peers.clone(), false);
        // 请求超过未拨打 peers 数量，验证会随机补齐最近已拨打 peers。
        let num_peers_to_choose = num_non_dialed_peers + 10;
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_peers_to_choose,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_peers_to_choose);
        // 选择全部 peers，并验证数量。
        let num_peers_to_choose = num_non_dialed_peers + num_dialed_peers;
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_peers_to_choose,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_peers_to_choose);
        // 请求超过全部可用 peers 数量，并验证最多返回全部可用 peers。
        let num_total_peers = num_non_dialed_peers + num_dialed_peers;
        let selected_peers = choose_random_peers_by_ping_latency(
            network_context,
            eligible_peers.clone(),
            num_total_peers + 10,
            discovered_peers.clone(),
        );
        assert_eq!(selected_peers.len(), num_total_peers);
    }

    #[test]
    fn test_choose_peers_by_latency_prioritized_dialed() {
        // 创建 eligible peers 集合。
        let mut eligible_peers = vec![];
        // 添加最近已经拨打过的 peers。
        let num_dialed_peers = 100;
        let dialed_peers = insert_dialed_peers(num_dialed_peers, &mut eligible_peers);
        // 创建带 ping latency 的 discovered peer set。
        let discovered_peers = create_discovered_peers(eligible_peers.clone(), true);
        // 添加最近未拨打但缺少 ping latency 的 peers。
        let num_non_dialed_peers = 100;
        let non_dialed_peers = insert_non_dialed_peers(num_non_dialed_peers, &mut eligible_peers);
        // 多次按 latency 选择 peers 并验证分布。
        let mut peer_selection_counts = HashMap::new();
        for _ in 0..5000 {
            // 单次按 latency 选择一个 peer 并验证数量。
            let num_peers_to_dial = 1;
            let selected_peers = choose_random_peers_by_ping_latency(
                NetworkContext::mock(),
                eligible_peers.clone(),
                num_peers_to_dial,
                discovered_peers.clone(),
            );
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 验证选中 peer 最近已经拨打过，并更新选择次数。
            for (peer_id, _) in selected_peers {
                assert!(!non_dialed_peers.contains(&peer_id));
                assert!(dialed_peers.contains(&peer_id));
                let count = peer_selection_counts.entry(peer_id).or_insert(0);
                *count += 1;
            }
        }
        // 验证选中次数最高的 10% peers 是 latency 最低的 peers。
        verify_highest_peer_selection_latencies(discovered_peers.clone(), &peer_selection_counts);
    }

    #[test]
    fn test_choose_peers_by_latency_prioritized_non_dialed() {
        // 创建 eligible peers 集合。
        let mut eligible_peers = vec![];
        // 添加最近未拨打过的 peers。
        let num_non_dialed_peers = 100;
        let non_dialed_peers = insert_non_dialed_peers(num_non_dialed_peers, &mut eligible_peers);
        // 添加最近已经拨打过的 peers。
        let num_dialed_peers = 100;
        let dialed_peers = insert_dialed_peers(num_dialed_peers, &mut eligible_peers);
        // 创建带 ping latency 的 discovered peer set。
        let discovered_peers = create_discovered_peers(eligible_peers.clone(), true);
        // 多次按 latency 选择 peers 并验证分布。
        let mut peer_selection_counts = HashMap::new();
        for _ in 0..5000 {
            // 单次按 latency 选择一个 peer 并验证数量。
            let num_peers_to_dial = 1;
            let selected_peers = choose_random_peers_by_ping_latency(
                NetworkContext::mock(),
                eligible_peers.clone(),
                num_peers_to_dial,
                discovered_peers.clone(),
            );
            assert_eq!(selected_peers.len(), num_peers_to_dial);
            // 验证选中 peer 最近未拨打过，并更新选择次数。
            for (peer_id, _) in selected_peers {
                assert!(non_dialed_peers.contains(&peer_id));
                assert!(!dialed_peers.contains(&peer_id));
                let count = peer_selection_counts.entry(peer_id).or_insert(0);
                *count += 1;
            }
        }
        // 验证选中次数最高的 10% peers 是 latency 最低的 peers。
        verify_highest_peer_selection_latencies(discovered_peers.clone(), &peer_selection_counts);
    }

    #[test]
    fn test_latency_to_weights() {
        // 验证 latency 为 0 时权重为 0。
        assert_eq!(convert_latency_to_weight(0.0), 0.0);
        // 验证 latency 权重按指数缩放。
        assert_eq!(convert_latency_to_weight(0.001), 1000.0);
        assert_eq!(convert_latency_to_weight(0.005), 200.0);
        assert_eq!(convert_latency_to_weight(0.01), 100.0);
        assert_eq!(convert_latency_to_weight(0.02), 50.0);
        assert_eq!(convert_latency_to_weight(0.025), 20.0);
        assert_eq!(convert_latency_to_weight(0.05), 5.0);
        assert_eq!(convert_latency_to_weight(0.1), 0.625);
        assert_eq!(convert_latency_to_weight(0.2), 0.01953125);
    }

    #[test]
    fn test_should_select_peers_by_latency() {
        // 创建 validator network context。
        let validator_network_context =
            NetworkContext::new(RoleType::Validator, NetworkId::Validator, PeerId::random());
        // validator network 不按 latency 选择 peers。
        let enable_latency_aware_dialing = true;
        assert!(!should_select_peers_by_latency(
            &validator_network_context,
            enable_latency_aware_dialing
        ));
        // 创建 VFN network context。
        let vfn_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Vfn, PeerId::random());
        // VFN network 不按 latency 选择 peers。
        let enable_latency_aware_dialing = true;
        assert!(!should_select_peers_by_latency(
            &vfn_network_context,
            enable_latency_aware_dialing
        ));
        // 创建 public network context。
        let public_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Public, PeerId::random());
        // public network 在启用配置时按 latency 选择 peers。
        let enable_latency_aware_dialing = true;
        assert!(should_select_peers_by_latency(
            &public_network_context,
            enable_latency_aware_dialing
        ));
        // 禁用 peer ping latency 后，public network 也不按 latency 选择。
        let enable_latency_aware_dialing = false;
        assert!(!should_select_peers_by_latency(
            &public_network_context,
            enable_latency_aware_dialing
        ));
    }

    /// 从给定 eligible peers 创建 discovered peers。
    ///
    /// 如果 `set_ping_latencies` 为 true，则为每个 peer 设置随机 ping latency。
    fn create_discovered_peers(
        eligible_peers: Vec<(PeerId, DiscoveredPeer)>,
        set_ping_latencies: bool,
    ) -> Arc<RwLock<DiscoveredPeerSet>> {
        // 创建新的 discovered peer set。
        let mut peer_set = HashMap::new();
        for (peer_id, mut peer) in eligible_peers {
            // 如有需要，设置 1 到 1000ms 之间的随机 ping latency。
            if set_ping_latencies {
                let ping_latency_ms = rand::thread_rng().gen_range(1, 1000);
                let ping_latency_secs = ping_latency_ms as f64 / 1000.0;
                peer.set_ping_latency_secs(ping_latency_secs);
            }
            // 插入 peer。
            peer_set.insert(peer_id, peer.clone());
        }
        // 创建并返回 discovered peers。
        Arc::new(RwLock::new(DiscoveredPeerSet::new_from_peer_set(peer_set)))
    }

    /// 创建指定数量的 eligible peers。
    fn create_eligible_peers(num_eligible_peers: usize) -> Vec<(PeerId, DiscoveredPeer)> {
        let mut eligible_peers = vec![];
        for _ in 0..num_eligible_peers {
            eligible_peers.push((
                AccountAddress::random(),
                DiscoveredPeer::new(PeerRole::PreferredUpstream),
            ));
        }
        eligible_peers
    }

    /// 创建并插入一组最近拨打过的 peers，返回这些 peers 的 ID 集合。
    fn insert_dialed_peers(
        num_dialed_peers: usize,
        eligible_peers: &mut Vec<(PeerId, DiscoveredPeer)>,
    ) -> HashSet<PeerId> {
        let mut dialed_peers = hashset![];
        for _ in 0..num_dialed_peers {
            // 创建一个最近拨打过的 peer。
            let peer_id = AccountAddress::random();
            let mut peer = DiscoveredPeer::new(PeerRole::PreferredUpstream);
            dialed_peers.insert(peer_id);
            // 将 last dial time 设置为最近。
            peer.update_last_dial_time();
            // 添加到 eligible peers。
            eligible_peers.push((peer_id, peer));
        }
        dialed_peers
    }

    /// 创建并插入一组最近未拨打过的 peers，返回这些 peers 的 ID 集合。
    fn insert_non_dialed_peers(
        num_non_dialed_peers: usize,
        eligible_peers: &mut Vec<(PeerId, DiscoveredPeer)>,
    ) -> HashSet<PeerId> {
        let mut non_dialed_peers = hashset![];
        for _ in 0..num_non_dialed_peers {
            // 创建一个最近未拨打过的 peer。
            let peer_id = AccountAddress::random();
            non_dialed_peers.insert(peer_id);
            // 添加到 eligible peers。
            eligible_peers.push((peer_id, DiscoveredPeer::new(PeerRole::ValidatorFullNode)));
        }
        non_dialed_peers
    }

    /// 验证选中次数最高的 10% peers 是 latency 最低的 peers。
    fn verify_highest_peer_selection_latencies(
        discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
        peers_and_selection_counts: &HashMap<PeerId, u64>,
    ) {
        // 按选择次数构建 max-heap。
        let mut max_heap_selection_counts = BinaryHeap::new();
        for (peer, selection_count) in peers_and_selection_counts.clone() {
            max_heap_selection_counts.push((selection_count, peer));
        }
        // 验证取出的前 10% peers 的 latency 单调不降。
        let peers_to_verify = peers_and_selection_counts.len() / 10;
        let mut highest_seen_latency = 0.0;
        for _ in 0..peers_to_verify {
            // 取出当前选择次数最高的 peer。
            let (_, peer) = max_heap_selection_counts.pop().unwrap();
            // 读取该 peer 的 ping latency。
            let discovered_peers = discovered_peers.read();
            let discovered_peer = discovered_peers.peer_set.get(&peer).unwrap();
            let ping_latency = discovered_peer.ping_latency_secs.unwrap();
            // 验证 ping latency 递增。
            if ping_latency <= highest_seen_latency {
                // latency 没有递增时，只有非常接近（10% 以内）才可接受。
                if (highest_seen_latency - ping_latency) > 0.1 {
                    panic!("The ping latencies are not increasing! Are peers weighted by latency?");
                }
            }
            // 更新已经看到的最高 latency。
            highest_seen_latency = ping_latency;
        }
    }
}
