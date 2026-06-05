// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::args::CheckEndpointArgs;
use anyhow::{bail, Context, Result};
use aptos_config::{
    config::{Error, RoleType, HANDSHAKE_VERSION},
    network_id::{NetworkContext, NetworkId},
};
use aptos_crypto::x25519::{self, PRIVATE_KEY_SIZE};
use aptos_network::{
    noise::{HandshakeAuthMode, NoiseUpgrader},
    protocols::wire::handshake::v1::ProtocolIdSet,
    transport::{
        resolve_and_connect, upgrade_outbound, TCPBufferCfg, TcpSocket, UpgradeContext,
        SUPPORTED_MESSAGING_PROTOCOL,
    },
};
use aptos_types::{account_address, chain_id::ChainId, network_address::NetworkAddress, PeerId};
use futures::{AsyncReadExt, AsyncWriteExt};
use std::{collections::BTreeMap, sync::Arc};
use tokio::time::Duration;

// 此函数必须以 owned value 形式接收 private key，而不是把它放在 args struct 中，
// 因为 private key 需要被拥有且不能 clone。
pub async fn check_endpoint(
    args: &CheckEndpointArgs,
    private_key: Option<x25519::PrivateKey>,
) -> Result<String> {
    let private_key = private_key.unwrap_or_else(|| {
        let dummy = [0; PRIVATE_KEY_SIZE];
        x25519::PrivateKey::from(dummy)
    });
    let (peer_id, public_key) = private_key_to_public_info(&private_key);
    let timeout = Duration::from_secs(args.handshake_args.timeout_seconds);
    aptos_logger::debug!(
        "Connecting with peer ID {} and pubkey {} to {} with timeout: {:?}",
        peer_id,
        public_key,
        args.node_address_args.address,
        timeout
    );
    check_endpoint_wrapper(
        build_upgrade_context(
            args.node_address_args.chain_id,
            args.handshake_args.network_id,
            peer_id,
            private_key,
        ),
        &args.node_address_args.address,
        timeout,
        args.handshake_args.no_handshake,
    )
    .await
}

async fn check_endpoint_wrapper(
    upgrade_context: Arc<UpgradeContext>,
    address: &NetworkAddress,
    timeout: Duration,
    no_handshake: bool,
) -> Result<String> {
    let remote_pubkey = address.find_noise_proto().with_context(|| {
        format!(
            "Failed to find noise protocol in {}, /noise-ik/<pubkey> missing",
            address
        )
    })?;

    tokio::time::timeout(timeout, async {
        if no_handshake {
            check_endpoint_no_handshake(address.clone()).await
        } else {
            check_endpoint_with_handshake(upgrade_context.clone(), address.clone(), remote_pubkey)
                .await
        }
    })
    .await
    .with_context(|| format!("Timed out while checking endpoint {}", address))?
}

/// 通过 Noise 连接，然后丢弃连接。
async fn check_endpoint_with_handshake(
    upgrade_context: Arc<UpgradeContext>,
    address: NetworkAddress,
    remote_pubkey: x25519::PublicKey,
) -> Result<String> {
    // 连接到该 address；必要时这里会处理 DNS resolution。
    let fut_socket = async {
        resolve_and_connect(address.clone(), TCPBufferCfg::new())
            .await
            .map(TcpSocket::new)
    };

    // 该 peer id 不重要，因为这里不验证它。
    let remote_peer_id = account_address::from_identity_public_key(remote_pubkey);
    let conn = upgrade_outbound(
        upgrade_context,
        fut_socket,
        address.clone(),
        remote_peer_id,
        remote_pubkey,
    )
    .await
    .map_err(|error| {
        Error::Unexpected(format!(
            "Failed to connect to {}. Error: {}",
            address, error
        ))
    })?;
    let msg = format!("Successfully connected to {}", conn.metadata.addr);

    // 断开连接。
    drop(conn);
    Ok(msg)
}

const INVALID_NOISE_HEADER: &[u8; 152] = &[7; 152];

async fn check_endpoint_no_handshake(address: NetworkAddress) -> Result<String> {
    let mut socket = resolve_and_connect(address.clone(), TCPBufferCfg::new())
        .await
        .map(TcpSocket::new)
        .map_err(|error| {
            Error::Unexpected(format!(
                "Failed to connect to {}. Error: {}",
                address, error
            ))
        })?;

    socket
        .write_all(INVALID_NOISE_HEADER)
        .await
        .map_err(|error| {
            Error::Unexpected(format!("Failed to write to {}. Error: {}", address, error))
        })?;

    let buf = &mut [0; 1];
    match socket.read(buf).await {
        Ok(size) => {
            // 应该能向 socket 写入 dummy data。
            if size == 0 {
                // 连接已打开，且没有返回任何内容。
                // 这是无需完整 handshake 时最接近可用状态的判断。
                Ok(format!(
                    "Accepted write and responded with nothing at {}",
                    address
                ))
            } else {
                bail!("Endpoint {} responded with data when it shouldn't", address);
            }
        },
        Err(error) => {
            bail!("Failed to read from {} due to error: {:#}", address, error);
        },
    }
}

/// 构建不带 listener 的 noise connector
fn build_upgrade_context(
    chain_id: ChainId,
    network_id: NetworkId,
    peer_id: PeerId,
    private_key: x25519::PrivateKey,
) -> Arc<UpgradeContext> {
    // 该 RoleType 不重要，但 `NetworkId` 和 `PeerId` 会用于 handshake。
    let network_context = NetworkContext::new(RoleType::FullNode, network_id, peer_id);

    // 构建 supported protocol 集合。
    let mut supported_protocols = BTreeMap::new();
    supported_protocols.insert(SUPPORTED_MESSAGING_PROTOCOL, ProtocolIdSet::all_known());

    // 构建 noise 和 network handshake，但不运行带 listener 的完整 Noise server。
    Arc::new(UpgradeContext::new(
        NoiseUpgrader::new(
            network_context,
            private_key,
            // 如果存在 incoming message，auth mode 才会有影响。
            HandshakeAuthMode::server_only(&[network_id]),
        ),
        HANDSHAKE_VERSION,
        supported_protocols,
        chain_id,
        network_id,
    ))
}

/// 推导当前使用的 peer id。这样调用方只需提供 private key。
fn private_key_to_public_info(private_key: &x25519::PrivateKey) -> (PeerId, x25519::PublicKey) {
    let public_key = private_key.public_key();
    let peer_id = account_address::from_identity_public_key(public_key);
    (peer_id, public_key)
}
