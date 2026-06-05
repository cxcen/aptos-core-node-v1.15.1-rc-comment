// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils;
use aptos_config::{
    config::BaseConfig,
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_network::application::storage::PeersAndMetadata;
use itertools::Itertools;
use std::sync::Arc;

/// peer 请求优先级分类。
///
/// # 维护约束
///
/// 如果新增优先级枚举值，必须同步更新 `get_all_ordered_priorities()`，否则请求选择逻辑不会按预期扫描
/// 新优先级桶。
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PeerPriority {
    /// 请求数据时优先使用的 peer。
    HighPriority,
    /// 只有高优先级 peer 不可用时才使用的 peer。
    MediumPriority,
    /// 仅在没有其它 peer 可用时使用，通常可靠性较低。
    LowPriority,
}

impl PeerPriority {
    /// 返回从高到低排序的所有 peer priority。
    pub fn get_all_ordered_priorities() -> Vec<PeerPriority> {
        vec![
            PeerPriority::HighPriority,
            PeerPriority::MediumPriority,
            PeerPriority::LowPriority,
        ]
    }

    /// 返回 peer priority 的指标和日志 label。
    pub fn get_label(&self) -> String {
        let label = match self {
            Self::HighPriority => "high_priority",
            Self::MediumPriority => "medium_priority",
            Self::LowPriority => "low_priority",
        };
        label.into()
    }

    /// 判断当前 priority 是否为最高优先级。
    pub fn is_high_priority(&self) -> bool {
        matches!(self, Self::HighPriority)
    }
}

/// 根据本节点配置和 peer metadata 计算指定 peer 的请求优先级。
///
/// 优先级是本地策略，不是远端声明。validator、VFN、PFN 角色会使用不同规则；缺少 connection
/// metadata 时保守降为低优先级，避免把不可判断连接方向的 peer 当成稳定上游。
pub fn get_peer_priority(
    base_config: Arc<BaseConfig>,
    peers_and_metadata: Arc<PeersAndMetadata>,
    peer: &PeerNetworkId,
) -> PeerPriority {
    // 本节点是 validator：validator network peer 最高优先级，VFN 次之，public peer 最低。
    let peer_network_id = peer.network_id();
    if base_config.role.is_validator() {
        // validator 同伴通常最接近共识数据源，应最高优先级。
        if peer_network_id.is_validator_network() {
            return PeerPriority::HighPriority;
        }

        // VFN 比 public fullnode 更可信、更接近 validator。
        return if peer_network_id.is_vfn_network() {
            PeerPriority::MediumPriority
        } else {
            PeerPriority::LowPriority
        };
    }

    // 本节点是 VFN：优先 validator/VFN 网络，其次可信或主动连接的 public peer。
    if peers_and_metadata
        .get_registered_networks()
        .contains(&NetworkId::Vfn)
    {
        // VFN network 上的 peer 对 VFN 来说是最高优先级。
        if peer_network_id.is_vfn_network() {
            return PeerPriority::HighPriority;
        }

        // trusted peer 即使是 inbound，也比未知 public peer 更可靠。
        if is_trusted_peer(peers_and_metadata.clone(), peer) {
            return PeerPriority::MediumPriority;
        }

        // outbound 连接通常是本节点主动选择的上游，优先级高于 inbound public peer。
        return if let Some(metadata) = utils::get_metadata_for_peer(&peers_and_metadata, *peer) {
            if metadata.get_connection_metadata().is_outbound_connection() {
                PeerPriority::MediumPriority
            } else {
                PeerPriority::LowPriority
            }
        } else {
            PeerPriority::LowPriority // 缺少 connection metadata 时保守降级。
        };
    }

    // 其它情况视为 PFN。PFN 应优先使用 trusted peers，如 validators、VFNs 和 seed peers。
    if is_trusted_peer(peers_and_metadata.clone(), peer) {
        return PeerPriority::HighPriority;
    }

    // PFN 的 outbound 连接一般是主动挑选的上游，可作为高优先级；inbound public peer 只低优先级使用。
    if let Some(metadata) = utils::get_metadata_for_peer(&peers_and_metadata, *peer) {
        if metadata.get_connection_metadata().is_outbound_connection() {
            PeerPriority::HighPriority
        } else {
            PeerPriority::LowPriority
        }
    } else {
        PeerPriority::LowPriority // 缺少 connection metadata 时保守降级。
    }
}

/// 判断给定 peer 是否在网络层 trusted peer set 中。
fn is_trusted_peer(peers_and_metadata: Arc<PeersAndMetadata>, peer: &PeerNetworkId) -> bool {
    peers_and_metadata
        .get_trusted_peer_state(peer)
        .is_ok_and(|peer_state| peer_state.is_some())
}

/// 判断指定 peer 是否应作为高优先级 peer 使用。
pub fn is_high_priority_peer(
    base_config: Arc<BaseConfig>,
    peers_and_metadata: Arc<PeersAndMetadata>,
    peer: &PeerNetworkId,
) -> bool {
    let peer_priority = get_peer_priority(base_config, peers_and_metadata, peer);
    peer_priority.is_high_priority()
}

#[cfg(test)]
mod tests {
    use crate::priority::{get_peer_priority, is_high_priority_peer, PeerPriority};
    use aptos_config::{
        config::{BaseConfig, Peer, PeerRole, RoleType},
        network_id::{NetworkId, PeerNetworkId},
    };
    use aptos_netcore::transport::ConnectionOrigin;
    use aptos_network::{application::storage::PeersAndMetadata, transport::ConnectionMetadata};
    use aptos_types::PeerId;
    use maplit::hashmap;
    use std::{assert_eq, sync::Arc};

    #[test]
    fn test_is_high_priority_peer_validator() {
        // 构造 validator 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::Validator,
            ..Default::default()
        });

        // 注册 validator、VFN 和 public 三类网络 metadata。
        let peers_and_metadata =
            PeersAndMetadata::new(&[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public]);

        // validator 本节点不会把 VFN peer 视为高优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Vfn, PeerId::random());
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // validator 本节点不会把 PFN peer 视为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));

        // validator peer 应被 validator 本节点视为高优先级。
        let validator_peer = PeerNetworkId::new(NetworkId::Validator, PeerId::random());
        assert!(is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &validator_peer
        ));
    }

    #[test]
    fn test_is_priority_peer_vfn() {
        // 构造 VFN 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::FullNode,
            ..Default::default()
        });

        // 注册 VFN 和 public 网络 metadata。
        let peers_and_metadata = PeersAndMetadata::new(&[NetworkId::Vfn, NetworkId::Public]);

        // VFN 网络中的 validator peer 应被视为高优先级。
        let validator_peer = PeerNetworkId::new(NetworkId::Vfn, PeerId::random());
        assert!(is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &validator_peer
        ));

        // outbound public/VFN peer 对 VFN 本节点不是高优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, vfn_peer, ConnectionOrigin::Outbound);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // trusted inbound public/VFN peer 对 VFN 本节点仍不是高优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, vfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, vfn_peer);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // outbound PFN peer 对 VFN 本节点不是高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Outbound);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // trusted inbound PFN peer 对 VFN 本节点不是高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, pfn_peer);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // 普通 inbound PFN peer 对 VFN 本节点不是高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &vfn_peer
        ));

        // 缺少 connection metadata 的 PFN peer 不应被提升为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));
    }

    #[test]
    fn test_is_priority_peer_pfn() {
        // 构造 PFN 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::FullNode,
            ..Default::default()
        });

        // 只注册 public 网络 metadata。
        let peers_and_metadata = PeersAndMetadata::new(&[NetworkId::Public]);

        // PFN 主动连接的 outbound peer 应被视为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Outbound);
        assert!(is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));

        // trusted inbound PFN peer 应被视为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, pfn_peer);
        assert!(is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));

        // 普通 inbound PFN peer 不应被视为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));

        // 缺少 connection metadata 的 PFN peer 不应被视为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert!(!is_high_priority_peer(
            base_config.clone(),
            peers_and_metadata.clone(),
            &pfn_peer
        ));
    }

    #[test]
    fn test_validator_priorities() {
        // 构造 validator 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::Validator,
            ..Default::default()
        });

        // 注册所有网络，验证 validator 角色下的完整优先级排序。
        let peers_and_metadata =
            PeersAndMetadata::new(&[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public]);

        // validator peer 应为高优先级。
        let validator_peer = PeerNetworkId::new(NetworkId::Validator, PeerId::random());
        assert_eq!(
            get_peer_priority(
                base_config.clone(),
                peers_and_metadata.clone(),
                &validator_peer
            ),
            PeerPriority::HighPriority
        );

        // VFN peer 应为中优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Vfn, PeerId::random());
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &vfn_peer),
            PeerPriority::MediumPriority
        );

        // PFN peer 应为低优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::LowPriority
        );
    }

    #[test]
    fn test_vfn_priorities() {
        // 构造 VFN 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::FullNode,
            ..Default::default()
        });

        // 注册 VFN 和 public 网络，验证 VFN 角色下的优先级排序。
        let peers_and_metadata = PeersAndMetadata::new(&[NetworkId::Vfn, NetworkId::Public]);

        // VFN 网络 peer 应为高优先级。
        let validator_peer = PeerNetworkId::new(NetworkId::Vfn, PeerId::random());
        assert_eq!(
            get_peer_priority(
                base_config.clone(),
                peers_and_metadata.clone(),
                &validator_peer
            ),
            PeerPriority::HighPriority
        );

        // outbound public peer 对 VFN 应为中优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, vfn_peer, ConnectionOrigin::Outbound);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &vfn_peer),
            PeerPriority::MediumPriority
        );

        // trusted inbound public peer 对 VFN 应为中优先级。
        let vfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, vfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, vfn_peer);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &vfn_peer),
            PeerPriority::MediumPriority
        );

        // outbound PFN peer 对 VFN 应为中优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Outbound);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::MediumPriority
        );

        // trusted inbound PFN peer 对 VFN 应为中优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, pfn_peer);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::MediumPriority
        );

        // 普通 inbound PFN peer 对 VFN 应为低优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::LowPriority
        );

        // 缺少 connection metadata 的 PFN peer 对 VFN 应为低优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::LowPriority
        );
    }

    #[test]
    fn test_pfn_priorities() {
        // 构造 PFN 节点配置。
        let base_config = Arc::new(BaseConfig {
            role: RoleType::FullNode,
            ..Default::default()
        });

        // 只注册 public 网络，验证 PFN 角色下的优先级排序。
        let peers_and_metadata = PeersAndMetadata::new(&[NetworkId::Public]);

        // outbound PFN peer 应为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Outbound);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::HighPriority
        );

        // trusted inbound PFN peer 应为高优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        add_to_trusted_peers(&peers_and_metadata, pfn_peer);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::HighPriority
        );

        // 普通 inbound PFN peer 应为低优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        create_connection_metadata(&peers_and_metadata, pfn_peer, ConnectionOrigin::Inbound);
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::LowPriority
        );

        // 缺少 connection metadata 的 PFN peer 应为低优先级。
        let pfn_peer = PeerNetworkId::new(NetworkId::Public, PeerId::random());
        assert_eq!(
            get_peer_priority(base_config.clone(), peers_and_metadata.clone(), &pfn_peer),
            PeerPriority::LowPriority
        );
    }

    /// 将给定 peer 加入 trusted peers 集合。
    fn add_to_trusted_peers(peers_and_metadata: &Arc<PeersAndMetadata>, peer: PeerNetworkId) {
        peers_and_metadata
            .set_trusted_peers(
                &peer.network_id(),
                hashmap! {peer.peer_id() => Peer::default()},
            )
            .unwrap();
    }

    /// 根据连接来源为指定 peer 创建 connection metadata。
    fn create_connection_metadata(
        peers_and_metadata: &Arc<PeersAndMetadata>,
        peer: PeerNetworkId,
        origin: ConnectionOrigin,
    ) {
        // outbound 连接视为 upstream，inbound 连接保持 unknown。
        let peer_role = if origin == ConnectionOrigin::Outbound {
            PeerRole::Upstream
        } else {
            PeerRole::Unknown
        };

        // 将 connection metadata 写入网络层共享表。
        peers_and_metadata
            .insert_connection_metadata(
                peer,
                ConnectionMetadata::mock_with_role_and_origin(peer.peer_id(), peer_role, origin),
            )
            .unwrap();
    }
}
