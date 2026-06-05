// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::server::utils::CONTENT_TYPE_TEXT;
use aptos_config::{
    config::NodeConfig,
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_data_client::{
    client::AptosDataClient, interface::AptosDataClientInterface, peer_states,
};
use aptos_network::application::storage::PeersAndMetadata;
use hyper::{Body, StatusCode};
use std::{collections::BTreeMap, ops::Deref, sync::Arc};

// 该 peer information endpoint 禁用时显示的消息
pub const PEER_INFO_DISABLED_MESSAGE: &str =
    "This endpoint is disabled! Enable it in the node config at inspection_service.expose_peer_information: true";

// 该 node 仍在初始化时显示的消息
pub const PEER_INFO_INITIALIZING_MESSAGE: &str =
    "Node is still initializing — peer information is not yet available";

/// 处理新的 peer information request。
///
/// 早期启动期间（节点其余部分初始化完成前），`aptos_data_client`
/// 和 `peers_and_metadata` 为 `None`。此时 endpoint 返回 503，
/// 让调用方知道应重试，而不是将其视为硬错误。
pub fn handle_peer_information_request(
    node_config: &NodeConfig,
    aptos_data_client: Option<AptosDataClient>,
    peers_and_metadata: Option<Arc<PeersAndMetadata>>,
) -> (StatusCode, Body, String) {
    let (status_code, body) = match (aptos_data_client, peers_and_metadata) {
        _ if !node_config.inspection_service.expose_peer_information => (
            StatusCode::FORBIDDEN,
            Body::from(PEER_INFO_DISABLED_MESSAGE),
        ),
        (Some(data_client), Some(pam)) => {
            let peer_information = get_peer_information(data_client, pam);
            (StatusCode::OK, Body::from(peer_information))
        },
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Body::from(PEER_INFO_INITIALIZING_MESSAGE),
        ),
    };

    (status_code, body, CONTENT_TYPE_TEXT.into())
}

/// 返回包含 peer 和 network information 的简单 text 格式字符串
fn get_peer_information(
    aptos_data_client: AptosDataClient,
    peers_and_metadata: Arc<PeersAndMetadata>,
) -> String {
    // 获取所有已注册 network
    let registered_networks: Vec<NetworkId> =
        peers_and_metadata.get_registered_networks().collect();

    // 获取所有 peer（按 peer ID 排序）
    let mut all_peers = peers_and_metadata.get_all_peers();
    all_peers.sort();

    // 展示所有 peer 和 network 的摘要
    let mut peer_information_output = Vec::<String>::new();
    display_peer_information_summary(
        &mut peer_information_output,
        &all_peers,
        &registered_networks,
    );
    peer_information_output.push("\n".into());

    // 展示每个 peer 的 connection metadata
    display_peer_connection_metadata(
        &mut peer_information_output,
        &all_peers,
        peers_and_metadata.deref(),
    );
    peer_information_output.push("\n".into());

    // 展示完整 trusted peer 集合
    display_trusted_peers(
        &mut peer_information_output,
        registered_networks,
        peers_and_metadata.deref(),
    );
    peer_information_output.push("\n".into());

    // 展示每个 peer 的基础 peer metadata
    display_peer_monitoring_metadata(
        &mut peer_information_output,
        &all_peers,
        peers_and_metadata.deref(),
    );
    peer_information_output.push("\n".into());

    // 展示每个 peer 的 state sync metadata
    display_state_sync_metadata(&mut peer_information_output, &all_peers, aptos_data_client);
    peer_information_output.push("\n".into());

    // 展示每个 peer 的详细 peer metadata
    display_detailed_monitoring_metadata(
        &mut peer_information_output,
        &all_peers,
        peers_and_metadata.deref(),
    );
    peer_information_output.push("\n".into());

    // 展示每个 peer 的 internal client state
    display_internal_client_state(
        &mut peer_information_output,
        &all_peers,
        peers_and_metadata.deref(),
    );

    peer_information_output.join("\n") // 使用换行符分隔每个 entry 来构造输出
}

/// 展示每个 peer 的详细 peer monitoring metadata
fn display_detailed_monitoring_metadata(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    peers_and_metadata: &PeersAndMetadata,
) {
    peer_information_output.push("Detailed monitoring metadata for each peer:".into());

    // 获取并展示每个 peer 的详细 metadata
    for peer in all_peers {
        if let Ok(peer_metadata) = peers_and_metadata.get_metadata_for_peer(*peer) {
            let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
            peer_information_output.push(format!(
                "\t- Peer: {}, detailed metadata: {:?}", // 对详细 metadata 使用 Debug formatting
                peer, peer_monitoring_metadata
            ));
        }
    }
}

/// 展示每个 peer 的 internal client state
fn display_internal_client_state(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    peers_and_metadata: &PeersAndMetadata,
) {
    peer_information_output.push("Internal client state for each peer:".into());

    // 获取并展示每个 peer 的 internal client state
    for peer in all_peers {
        if let Ok(peer_metadata) = peers_and_metadata.get_metadata_for_peer(*peer) {
            let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
            peer_information_output.push(format!(
                "\t- Peer: {}, internal client state: {:?}",
                peer, peer_monitoring_metadata.internal_client_state
            ));
        }
    }
}

/// 展示每个 peer 的 connection metadata
fn display_peer_connection_metadata(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    peers_and_metadata: &PeersAndMetadata,
) {
    peer_information_output.push("Connection metadata for each peer:".into());

    // 获取并展示每个 peer 的 connection metadata
    for peer in all_peers {
        if let Ok(peer_metadata) = peers_and_metadata.get_metadata_for_peer(*peer) {
            let connection_metadata = peer_metadata.get_connection_metadata();
            peer_information_output.push(format!(
                "\t- Peer: {}, connection state: {:?}, connection metadata: {}",
                peer,
                peer_metadata.get_connection_state(),
                serde_json::to_string(&connection_metadata).unwrap_or_default()
            ));
        }
    }
}

/// 展示所有 peer 和已注册 network 的摘要
fn display_peer_information_summary(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    registered_networks: &Vec<NetworkId>,
) {
    peer_information_output.push("Peer information summary:".into());
    peer_information_output.push(format!("\t- Number of peers: {}", all_peers.len()));
    peer_information_output.push(format!(
        "\t- Registered networks: {:?}",
        registered_networks
    ));
    peer_information_output.push(format!("\t- Peers and network IDs: {:?}", all_peers));
}

/// 展示每个 peer 的 peer monitoring metadata
fn display_peer_monitoring_metadata(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    peers_and_metadata: &PeersAndMetadata,
) {
    peer_information_output.push("Basic monitoring metadata for each peer:".into());

    // 获取并展示每个 peer 的基础 metadata
    for peer in all_peers {
        if let Ok(peer_metadata) = peers_and_metadata.get_metadata_for_peer(*peer) {
            let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
            peer_information_output.push(format!(
                "\t- Peer: {}, basic metadata: {}", // 对基础 metadata 使用 Display 格式化
                peer, peer_monitoring_metadata
            ));
        }
    }
}

/// 展示每个 peer 的 state sync metadata
fn display_state_sync_metadata(
    peer_information_output: &mut Vec<String>,
    all_peers: &Vec<PeerNetworkId>,
    aptos_data_client: AptosDataClient,
) {
    peer_information_output.push("State sync metadata for each peer:".into());

    // 获取并展示 priority peer 和 regular peer
    if let Ok((priority_peers, regular_peers)) = aptos_data_client.get_priority_and_regular_peers()
    {
        // 展示前先排序 peer list
        let mut priority_peers: Vec<_> = priority_peers.into_iter().collect();
        priority_peers.sort();
        let mut regular_peers: Vec<_> = regular_peers.into_iter().collect();
        regular_peers.sort();

        // 展示 priority peer 和 regular peer
        peer_information_output.push(format!(
            "\t- Priority peers: {:?}, regular peers: {:?}",
            priority_peers, regular_peers
        ));
    }

    // 获取并展示 global advertised data summary
    let global_data_summary = aptos_data_client.get_global_data_summary();
    peer_information_output.push(format!(
        "\t- Global advertised data summary: {:?}",
        global_data_summary
    ));

    // 获取并展示每个 peer 的 state sync metadata
    let peer_to_state = aptos_data_client.get_peer_states().get_peer_to_states();
    for peer in all_peers {
        if let Some(peer_state_entry) = peer_to_state.get(peer) {
            // 获取 peer state
            let peer = *peer_state_entry.key();
            let peer_bucket_id = peer_states::get_bucket_id_for_peer(peer);
            let peer_score = peer_state_entry.get_score();
            let peer_storage_summary = peer_state_entry.get_storage_summary();

            // 展示 peer state
            peer_information_output.push(format!(
                "\t- Peer: {}, score: {}, bucket ID: {}",
                peer, peer_score, peer_bucket_id
            ));
            peer_information_output.push(format!(
                "\t\t- Advertised storage summary: {:?}",
                peer_storage_summary
            ));

            // 获取 peer 的 request/response count
            let sent_requests_by_type = peer_state_entry.get_sent_requests_by_type();
            let received_responses_by_type = peer_state_entry.get_received_responses_by_type();

            // 展示 peer 的 request/response count
            peer_information_output.push(format!(
                "\t\t- Sent requests by type: {:?}",
                sent_requests_by_type
            ));
            peer_information_output.push(format!(
                "\t\t- Received responses by type: {:?}",
                received_responses_by_type
            ));
        }
    }
}

/// 展示完整 trusted peer 集合
fn display_trusted_peers(
    peer_information_output: &mut Vec<String>,
    registered_networks: Vec<NetworkId>,
    peers_and_metadata: &PeersAndMetadata,
) {
    peer_information_output.push("Trusted peers (validator set & seeds):".into());

    // 获取并展示每个 network 的 trusted peer
    for network in registered_networks {
        peer_information_output.push(format!("\t- Network: {}", network));
        if let Ok(trusted_peers) = peers_and_metadata.get_trusted_peers(&network) {
            // 展示前先排序 peer
            let mut sorted_trusted_peers = BTreeMap::new();
            for (peer_id, peer_info) in trusted_peers {
                sorted_trusted_peers.insert(peer_id, peer_info);
            }

            // 展示 trusted peer
            for (peer_id, peer_info) in sorted_trusted_peers {
                peer_information_output.push(format!(
                    "\t\t- Peer: {:?}, peer information: {:?}",
                    peer_id, peer_info
                ));
            }
        }
    }
}
