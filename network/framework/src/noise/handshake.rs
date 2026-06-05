// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Noise IK 握手实现处理时间戳防重放、身份绑定和 `NoiseStream` 构造。拨号方用已知的
//! responder 公钥发起握手，监听方在解析远端静态公钥后检查可信对端集合、对端角色
//! 和 anti-replay timestamp。
//! 成功路径返回加密流、远端 `PeerId` 与信任级别；失败路径只返回错误，不把 socket 交给
//! 上层，避免未认证连接进入 PeerManager。

use crate::{
    application::storage::PeersAndMetadata,
    logging::NetworkSchema,
    noise::{error::NoiseHandshakeError, stream::NoiseStream},
};
use aptos_config::{
    config::{Peer, PeerRole},
    network_id::{NetworkContext, NetworkId},
};
use aptos_crypto::{noise, x25519};
use aptos_infallible::{duration_since_epoch, RwLock};
use aptos_logger::{error, trace};
use aptos_short_hex_str::{AsShortHexStr, ShortHexStr};
use aptos_types::PeerId;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::{collections::HashMap, convert::TryFrom as _, fmt::Debug, sync::Arc};

/// mutual-auth 网络中的客户端握手消息会携带 timestamp。
///
/// 这用于缓解 replay attack：攻击者即使不知道客户端 static key，也可能重放旧握手消息，
/// 诱导 responder 执行若干次 Diffie-Hellman 计算。responder 因此把 timestamp 当作
/// 有状态计数器，要求同一客户端公钥的 timestamp 严格递增；见过或倒退的 timestamp 会
/// 让握手提前失败，避免进入更重的计算。
#[derive(Default)]
pub struct AntiReplayTimestamps(HashMap<x25519::PublicKey, u64>);

impl AntiReplayTimestamps {
    /// timestamp 作为加密 payload 发送。
    ///
    /// Rust 中毫秒值可表示为 16 字节，但这里保存的是 UNIX_EPOCH 以来的 duration，
    /// 实际只使用 8 字节。
    pub const TIMESTAMP_SIZE: usize = 8;

    /// 获取当前 timestamp。
    pub fn now() -> [u8; Self::TIMESTAMP_SIZE] {
        let now: u64 = duration_since_epoch().as_millis() as u64; // 后续会截成 TIMESTAMP_SIZE 字节。
        now.to_le_bytes()
    }

    /// 当该 peer 的 timestamp 已见过或不再严格递增时返回 true。
    pub fn is_replay(&self, pubkey: x25519::PublicKey, timestamp: u64) -> bool {
        if let Some(last_timestamp) = self.0.get(&pubkey) {
            &timestamp <= last_timestamp
        } else {
            false
        }
    }

    /// 存储该 peer 最新通过检查的 timestamp。
    pub fn store_timestamp(&mut self, pubkey: x25519::PublicKey, timestamp: u64) {
        self.0
            .entry(pubkey)
            .and_modify(|last_timestamp| *last_timestamp = timestamp)
            .or_insert(timestamp);
    }
}

/// Noise 握手认证模式。
pub enum HandshakeAuthMode {
    /// mutual 模式要求双方都通过 `trusted_peers` 认证，并启用 replay attack 缓解。
    ///
    /// 例如 Aptos validator 网络只允许 validator peers 互连，会用该模式确认入站连接的
    /// network public key 确实来自当前 validator set。
    Mutual {
        // 只在 mutual-auth 场景启用 anti-replay：这里 trusted peer 数量有界且变化较少，
        // timestamp map 不会无限增长；若扩大到开放网络，需要先补充 GC 策略。
        anti_replay_timestamps: RwLock<AntiReplayTimestamps>,
        peers_and_metadata: Arc<PeersAndMetadata>,
    },
    /// maybe-mutual 模式中，dialer 认证 server；server 接收入站连接，并在连接属于
    /// trusted peer set 时标记为 trusted，否则按派生 PeerId 和网络角色推断。
    MaybeMutual(Arc<PeersAndMetadata>),
}

impl HandshakeAuthMode {
    pub fn mutual(peers_and_metadata: Arc<PeersAndMetadata>) -> Self {
        HandshakeAuthMode::Mutual {
            anti_replay_timestamps: RwLock::new(AntiReplayTimestamps::default()),
            peers_and_metadata,
        }
    }

    pub fn maybe_mutual(peers_and_metadata: Arc<PeersAndMetadata>) -> Self {
        HandshakeAuthMode::MaybeMutual(peers_and_metadata)
    }

    pub fn server_only(network_ids: &[NetworkId]) -> Self {
        let peers_and_metadata = PeersAndMetadata::new(network_ids);
        HandshakeAuthMode::maybe_mutual(peers_and_metadata)
    }

    #[cfg(test)]
    pub fn server_only_with_metadata(peers_and_metadata: Arc<PeersAndMetadata>) -> Self {
        HandshakeAuthMode::maybe_mutual(peers_and_metadata)
    }

    fn anti_replay_timestamps(&self) -> Option<&RwLock<AntiReplayTimestamps>> {
        match &self {
            HandshakeAuthMode::Mutual {
                anti_replay_timestamps,
                ..
            } => Some(anti_replay_timestamps),
            HandshakeAuthMode::MaybeMutual(_) => None,
        }
    }
}
// Noise Upgrader
// --------------
//
// Noise 本身不知道上下层协议语义，因此这里额外包装：
// - 对需要加密的消息做分片，避开 Noise 65535 字节消息上限；
// - 显式携带 Noise 消息长度，使底层 Noise 实现能正确收发握手帧。
//

/// 对底层 socket 执行 Noise 协议升级所需的配置。
pub struct NoiseUpgrader {
    /// 本节点的网络上下文。
    pub network_context: NetworkContext,
    /// 执行 Noise 握手的配置，包含本节点 static private key。
    noise_config: noise::NoiseConfig,
    /// 握手认证模式：mutual authentication 或 server-only/maybe-mutual。
    auth_mode: HandshakeAuthMode,
}

impl NoiseUpgrader {
    /// client message = prologue + 带 timestamp payload 的 Noise 初始消息。
    const CLIENT_MESSAGE_SIZE: usize =
        Self::PROLOGUE_SIZE + noise::handshake_init_msg_len(AntiReplayTimestamps::TIMESTAMP_SIZE);
    /// prologue = client peer id + 远端期望的 public key。
    const PROLOGUE_SIZE: usize = PeerId::LENGTH + x25519::PUBLIC_KEY_SIZE;
    /// server response 不携带 payload。
    const SERVER_MESSAGE_SIZE: usize = noise::handshake_resp_msg_len(0);

    /// 使用给定 keypair 和认证模式创建新的 Noise upgrader。
    pub fn new(
        network_context: NetworkContext,
        key: x25519::PrivateKey,
        auth_mode: HandshakeAuthMode,
    ) -> Self {
        Self {
            network_context,
            noise_config: noise::NoiseConfig::new(key),
            auth_mode,
        }
    }

    /// 执行 outbound 协议升级。
    ///
    /// 该函数运行 Noise IK 的 client 侧：建立安全 Noise stream，并向 server 发送本节点
    /// static public key。mutual-auth 场景还会在握手 payload 中携带 anti-replay counter，
    /// 当前 counter 是毫秒粒度的 UNIX epoch timestamp。
    pub async fn upgrade_outbound<TSocket, F>(
        &self,
        mut socket: TSocket,
        remote_peer_id: PeerId,
        remote_public_key: x25519::PublicKey,
        time_provider: F,
    ) -> Result<(NoiseStream<TSocket>, PeerRole), NoiseHandshakeError>
    where
        TSocket: AsyncRead + AsyncWrite + Debug + Unpin,
        F: Fn() -> [u8; AntiReplayTimestamps::TIMESTAMP_SIZE],
    {
        // 保存 prologue 和第一条 Noise 握手消息的 buffer。
        let mut client_message = [0; Self::CLIENT_MESSAGE_SIZE];
        // 构造 prologue：self_peer_id | expected_public_key。
        client_message[..PeerId::LENGTH].copy_from_slice(self.network_context.peer_id().as_ref());
        client_message[PeerId::LENGTH..Self::PROLOGUE_SIZE]
            .copy_from_slice(remote_public_key.as_slice());

        let (prologue_msg, client_noise_msg) = client_message.split_at_mut(Self::PROLOGUE_SIZE);
        // 构造 8 字节 payload：当前毫秒 timestamp。
        let payload = time_provider();
        // 构造第一条握手消息：-> e, es, s, ss。
        let mut rng = rand::rngs::OsRng;
        let initiator_state = self
            .noise_config
            .initiate_connection(
                &mut rng,
                prologue_msg,
                remote_public_key,
                Some(&payload),
                client_noise_msg,
            )
            .map_err(NoiseHandshakeError::BuildClientHandshakeMessageFailed)?;
        // 发送第一条握手消息。
        trace!(
            "{} noise client: handshake write: remote_public_key: {}",
            self.network_context,
            remote_public_key,
        );
        socket
            .write_all(&client_message)
            .await
            .map_err(NoiseHandshakeError::ClientWriteFailed)?;
        socket
            .flush()
            .await
            .map_err(NoiseHandshakeError::ClientFlushFailed)?;
        // 接收 server response：<- e, ee, se。
        trace!(
            "{} noise client: handshake read: remote_public_key: {}",
            self.network_context,
            remote_public_key,
        );
        let mut server_response = [0u8; Self::SERVER_MESSAGE_SIZE];
        socket
            .read_exact(&mut server_response)
            .await
            .map_err(NoiseHandshakeError::ClientReadFailed)?;
        // 解析 server response 并完成握手。
        trace!(
            "{} noise client: handshake finalize: remote_public_key: {}",
            self.network_context,
            remote_public_key,
        );
        let (_, session) = self
            .noise_config
            .finalize_connection(initiator_state, &server_response)
            .map_err(NoiseHandshakeError::ClientFinalizeFailed)?;
        // 构造加密 Noise stream。
        let noise_stream = NoiseStream::new(socket, session);
        let peer_role = self.extract_peer_role_from_trusted_peers(remote_peer_id);

        Ok((noise_stream, peer_role))
    }

    /// 基于 trusted peer set 返回远端 peer role。
    ///
    /// 如果找不到 trusted peer set，或 trusted peer set 不包含远端 peer，则记录错误并返回
    /// `PeerRole::Unknown`。
    fn extract_peer_role_from_trusted_peers(&self, remote_peer_id: PeerId) -> PeerRole {
        // 获取 peers/metadata 容器。
        let peers_and_metadata = match &self.auth_mode {
            HandshakeAuthMode::Mutual {
                peers_and_metadata, ..
            } => peers_and_metadata.clone(),
            HandshakeAuthMode::MaybeMutual(peers_and_metadata) => peers_and_metadata.clone(),
        };
        // 从 trusted peer set 推断 peer role。
        match peers_and_metadata.get_trusted_peers(&self.network_context.network_id()) {
            Ok(trusted_peers) => {
                match trusted_peers.get(&remote_peer_id) {
                    Some(trusted_peer) => {
                        return trusted_peer.role; // 已找到该 peer。
                    },
                    None => {
                        error!(NetworkSchema::new(&self.network_context).message(format!(
                            "{} Outbound connection made with unknown peer (not in the trusted peers set)! Missing peer: {:?}",
                            self.network_context, remote_peer_id

                        )));
                    },
                }
            },
            Err(error) => {
                error!(NetworkSchema::new(&self.network_context).message(format!(
                    "Failed to get trusted peers for network context: {:?}, error: {:?}",
                    self.network_context, error
                )));
            },
        };
        // 无法确认 peer role 时返回 unknown。
        PeerRole::Unknown
    }

    /// 执行 inbound 协议升级。
    ///
    /// 该函数运行 Noise IK 的 server 侧：建立安全 Noise stream 并交换 static public keys。
    /// mutual-auth 场景只允许成功认证到 `trusted_peers` 中公钥的连接，并要求客户端在
    /// payload 中携带 anti-replay counter。
    pub async fn upgrade_inbound<TSocket>(
        &self,
        mut socket: TSocket,
    ) -> Result<(NoiseStream<TSocket>, PeerId, PeerRole), NoiseHandshakeError>
    where
        TSocket: AsyncRead + AsyncWrite + Debug + Unpin,
    {
        // 保存客户端第一条消息的 buffer。
        let mut client_message = [0; Self::CLIENT_MESSAGE_SIZE];
        // 接收 prologue + 第一条 Noise 握手消息。
        trace!("{} noise server: handshake read", self.network_context);
        socket
            .read_exact(&mut client_message)
            .await
            .map_err(NoiseHandshakeError::ServerReadFailed)?;
        // 提取 prologue：remote_peer_id | self_public_key。
        let (remote_peer_id, self_expected_public_key) =
            client_message[..Self::PROLOGUE_SIZE].split_at(PeerId::LENGTH);
        // 解析客户端 peer id。mutual-auth 场景理论上也可立刻检查 trusted set；这里稍后
        // 统一做多项检查，目前没有已知攻击面。
        let remote_peer_id = PeerId::try_from(remote_peer_id)
            .map_err(|_| NoiseHandshakeError::InvalidClientPeerId(hex::encode(remote_peer_id)))?;
        let remote_peer_short = remote_peer_id.short_str();
        // 拒绝意外自拨号，可能来自 discovery 配置错误或恶意 discovery peer 广播回环地址。
        if remote_peer_id == self.network_context.peer_id() {
            return Err(NoiseHandshakeError::SelfDialDetected);
        }
        // 验证客户端期望连接的确实是本节点 public key。
        let actual_public_key = self.noise_config.public_key();
        if self_expected_public_key != actual_public_key.as_slice() {
            return Err(NoiseHandshakeError::ClientExpectingDifferentPubkey(
                remote_peer_short,
                hex::encode(self_expected_public_key),
                hex::encode(actual_public_key.as_slice()),
            ));
        }
        // 解析客户端 Noise 初始消息。
        let (prologue, client_init_message) = client_message.split_at(Self::PROLOGUE_SIZE);
        let (remote_public_key, handshake_state, payload) = self
            .noise_config
            .parse_client_init_message(prologue, client_init_message)
            .map_err(|err| NoiseHandshakeError::ServerParseClient(remote_peer_short, err))?;
        // mutual-auth 模式下验证远端 public key 是否属于 trusted peer set。
        let network_id = self.network_context.network_id();
        let peer_role = match &self.auth_mode {
            HandshakeAuthMode::Mutual {
                peers_and_metadata, ..
            } => {
                let trusted_peers = peers_and_metadata.get_trusted_peers(&network_id)?;
                let trusted_peer = trusted_peers.get(&remote_peer_id).cloned();
                match trusted_peer {
                    Some(peer) => {
                        Self::authenticate_inbound(remote_peer_short, &peer, &remote_public_key)
                    },
                    None => Err(NoiseHandshakeError::UnauthenticatedClient(
                        remote_peer_short,
                        remote_peer_id,
                    )),
                }
            },
            HandshakeAuthMode::MaybeMutual(peers_and_metadata) => {
                let trusted_peers = peers_and_metadata.get_trusted_peers(&network_id)?;
                let trusted_peer = trusted_peers.get(&remote_peer_id).cloned();
                match trusted_peer {
                    Some(peer) => {
                        Self::authenticate_inbound(remote_peer_short, &peer, &remote_public_key)
                    },
                    None => {
                        // peer 不在 trusted set 中时，先确认 PeerId 是否由 public key 正确派生。
                        let derived_remote_peer_id =
                            aptos_types::account_address::from_identity_public_key(
                                remote_public_key,
                            );
                        if derived_remote_peer_id != remote_peer_id {
                            // PeerId 不是由该 public key 正确构造，拒绝连接。
                            Err(NoiseHandshakeError::ClientPeerIdMismatch(
                                remote_peer_short,
                                remote_peer_id,
                                derived_remote_peer_id,
                            ))
                        } else {
                            // PeerId 与 public key 匹配，但不在 trusted set 中，尝试根据网络上下文推断角色。
                            if self.network_context.role().is_validator() {
                                if network_id.is_vfn_network() {
                                    // validator 的 VFN 网络入站连接必须来自 VFN。
                                    Ok(PeerRole::ValidatorFullNode)
                                } else {
                                    // 其他 validator 入站通常应走 validator 网络认证通道；无法确认时标为 unknown。
                                    Ok(PeerRole::Unknown)
                                }
                            } else {
                                // VFN/PFN 场景下无法从 public network 的未认证入站连接确认角色。
                                Ok(PeerRole::Unknown)
                            }
                        }
                    },
                }
            },
        }?;
        // mutual-auth 网络要求 client payload 携带 u64 timestamp。
        if let Some(anti_replay_timestamps) = self.auth_mode.anti_replay_timestamps() {
            // 检查 payload 是否恰好是客户端 timestamp。
            if payload.len() != AntiReplayTimestamps::TIMESTAMP_SIZE {
                return Err(NoiseHandshakeError::MissingAntiReplayTimestamp(
                    remote_peer_short,
                ));
            }

            let mut client_timestamp = [0u8; AntiReplayTimestamps::TIMESTAMP_SIZE];
            client_timestamp.copy_from_slice(&payload);
            let client_timestamp = u64::from_le_bytes(client_timestamp);
            // 检查 timestamp 是否构成 replay。
            let mut anti_replay_timestamps = anti_replay_timestamps.write();
            if anti_replay_timestamps.is_replay(remote_public_key, client_timestamp) {
                return Err(NoiseHandshakeError::ServerReplayDetected(
                    remote_peer_short,
                    client_timestamp,
                ));
            }
            // 通过 replay 检查后存储该 timestamp。
            anti_replay_timestamps.store_timestamp(remote_public_key, client_timestamp);
        }
        // 构造 server response。
        let mut rng = rand::rngs::OsRng;
        let mut server_response = [0u8; Self::SERVER_MESSAGE_SIZE];
        let session = self
            .noise_config
            .respond_to_client(&mut rng, handshake_state, None, &mut server_response)
            .map_err(|err| {
                NoiseHandshakeError::BuildServerHandshakeMessageFailed(remote_peer_short, err)
            })?;
        // 发送 server response。
        trace!(
            "{} noise server: handshake write: remote_peer_id: {}",
            self.network_context,
            remote_peer_short,
        );
        socket
            .write_all(&server_response)
            .await
            .map_err(|err| NoiseHandshakeError::ServerWriteFailed(remote_peer_short, err))?;
        // 完成握手并构造加密 stream。
        trace!(
            "{} noise server: handshake finalize: remote_peer_id: {}",
            self.network_context,
            remote_peer_short,
        );

        let noise_stream = NoiseStream::new(socket, session);
        Ok((noise_stream, remote_peer_id, peer_role))
    }

    fn authenticate_inbound(
        remote_peer_short: ShortHexStr,
        peer: &Peer,
        remote_public_key: &x25519::PublicKey,
    ) -> Result<PeerRole, NoiseHandshakeError> {
        if !peer.keys.contains(remote_public_key) {
            return Err(NoiseHandshakeError::UnauthenticatedClientPubkey(
                remote_peer_short,
                hex::encode(remote_public_key.as_slice()),
            ));
        }
        Ok(peer.role)
    }
}

//
// Tests
// -----
//

#[cfg(test)]
mod test {
    use super::*;
    use crate::{testutils, testutils::fake_socket::ReadWriteTestSocket};
    use aptos_config::config::{Peer, PeerRole, RoleType};
    use aptos_crypto::{
        test_utils::TEST_SEED,
        traits::Uniform as _,
        x25519::{PrivateKey, PublicKey},
    };
    use aptos_memsocket::MemorySocket;
    use aptos_types::account_address::AccountAddress;
    use futures::{executor::block_on, future::join};
    use rand::{prelude::StdRng, SeedableRng as _};

    const TEST_SEED_2: [u8; 32] = [42; 32];

    /// 构造两个用于测试的 peers。
    fn build_peers(
        is_mutual_auth: bool,
        peers_and_metadata: Option<Arc<PeersAndMetadata>>,
    ) -> (
        (NoiseUpgrader, x25519::PublicKey),
        (NoiseUpgrader, x25519::PublicKey),
    ) {
        // 创建 client 和 server keypair。
        let mut rng = ::rand::rngs::StdRng::from_seed(TEST_SEED);
        let (client_private_key, client_public_key) = create_key_pair(&mut rng);
        let (server_private_key, server_public_key) = create_key_pair(&mut rng);

        let (client_auth, server_auth, client_network_context, server_network_context) =
            if is_mutual_auth {
                // 创建 client 和 server network context。
                let insert_trusted_peers = peers_and_metadata.is_none();
                let (client_network_context, server_network_context, peers_and_metadata) =
                    testutils::create_client_server_network_context(None, None, peers_and_metadata);
                // 仅在没有复用外部 peers_and_metadata 时写入 client/server trusted peers。
                if insert_trusted_peers {
                    let peer_role = PeerRole::Validator;
                    let client = (
                        client_network_context.peer_id(),
                        Peer::new(vec![], [client_public_key].into_iter().collect(), peer_role),
                    );
                    let server = (
                        server_network_context.peer_id(),
                        Peer::new(vec![], [server_public_key].into_iter().collect(), peer_role),
                    );
                    insert_new_trusted_peers(
                        &peers_and_metadata,
                        client_network_context.network_id(),
                        vec![client, server],
                    );
                }

                (
                    HandshakeAuthMode::mutual(peers_and_metadata.clone()),
                    HandshakeAuthMode::mutual(peers_and_metadata),
                    client_network_context,
                    server_network_context,
                )
            } else {
                // server-only 场景也需要 client/server network context，但不启用 mutual auth。
                let (client_network_context, server_network_context, peers_and_metadata) =
                    testutils::create_client_server_network_context(
                        Some(client_public_key),
                        Some(server_public_key),
                        peers_and_metadata,
                    );

                (
                    HandshakeAuthMode::server_only_with_metadata(peers_and_metadata.clone()),
                    HandshakeAuthMode::server_only_with_metadata(peers_and_metadata),
                    client_network_context,
                    server_network_context,
                )
            };

        let client = NoiseUpgrader::new(client_network_context, client_private_key, client_auth);
        let server = NoiseUpgrader::new(server_network_context, server_private_key, server_auth);

        ((client, client_public_key), (server, server_public_key))
    }

    /// 使用给定 RNG 创建 keypair。
    fn create_key_pair(mut rng: &mut StdRng) -> (PrivateKey, PublicKey) {
        let client_private_key = x25519::PrivateKey::generate(&mut rng);
        let client_public_key = client_private_key.public_key();
        (client_private_key, client_public_key)
    }

    /// 在两个测试 peer 之间执行一次 Noise 握手。
    fn perform_handshake(
        client: &NoiseUpgrader,
        server: &NoiseUpgrader,
        server_public_key: x25519::PublicKey,
    ) -> (
        Result<(NoiseStream<MemorySocket>, PeerRole), NoiseHandshakeError>,
        Result<(NoiseStream<MemorySocket>, PeerId, PeerRole), NoiseHandshakeError>,
    ) {
        // 创建测试用 in-memory socket 对。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 并发执行 client/server 两侧握手。
        block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server.network_context.peer_id(),
                server_public_key,
                AntiReplayTimestamps::now,
            ),
            server.upgrade_inbound(listener_socket),
        ))
    }

    /// 返回固定 timestamp 的 provider，用于构造 replay 或过期 timestamp。
    fn bad_timestamp(value: u64) -> impl Fn() -> [u8; AntiReplayTimestamps::TIMESTAMP_SIZE] {
        move || value.to_le_bytes()
    }

    #[test]
    fn test_timestamp_replay() {
        // 1. 生成测试 peers。
        let ((client, _), (server, server_public_key)) = build_peers(true, None);
        let server_peer_id = server.network_context.peer_id();
        // 2. 使用某个 timestamp 执行握手，预期成功。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                bad_timestamp(1),
            ),
            server.upgrade_inbound(listener_socket),
        ));

        client_session.unwrap();
        server_session.unwrap();
        // 3. 使用更旧 timestamp 再次握手，预期失败。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                bad_timestamp(0),
            ),
            server.upgrade_inbound(listener_socket),
        ));

        client_session.unwrap_err();
        server_session.unwrap_err();
        // 4. 使用相同 timestamp 再次握手，预期失败。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                bad_timestamp(1),
            ),
            server.upgrade_inbound(listener_socket),
        ));

        client_session.unwrap_err();
        server_session.unwrap_err();
        // 5. 使用未来 timestamp 再次握手，预期成功。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                bad_timestamp(2),
            ),
            server.upgrade_inbound(listener_socket),
        ));

        client_session.unwrap();
        server_session.unwrap();
    }

    fn test_handshake_success(is_mutual_auth: bool) {
        // 使用两个测试 peers 执行握手。
        let ((client, client_public_key), (server, server_public_key)) =
            build_peers(is_mutual_auth, None);

        let (client_res, server_res) = perform_handshake(&client, &server, server_public_key);
        let (client_stream, _) = client_res.unwrap();
        let (server_stream, _, _) = server_res.unwrap();

        assert_eq!(client_stream.get_remote_static(), server_public_key);
        assert_eq!(server_stream.get_remote_static(), client_public_key);
    }

    #[test]
    fn test_handshake_success_server_only_auth() {
        test_handshake_success(false /* is_mutual_auth */);
    }

    #[test]
    fn test_handshake_success_mutual_auth() {
        test_handshake_success(true /* is_mutual_auth */);
    }

    fn test_handshake_self_fails(is_mutual_auth: bool) {
        let (_, (server, server_public_key)) = build_peers(is_mutual_auth, None);
        let (client_res, server_res) = perform_handshake(&server, &server, server_public_key);

        client_res.unwrap_err();
        server_res.unwrap_err();
    }

    #[test]
    fn test_handshake_self_fails_server_only_auth() {
        test_handshake_self_fails(false /* is_mutual_auth */);
    }

    #[test]
    fn test_handshake_self_fails_mutual_auth() {
        test_handshake_self_fails(true /* is_mutual_auth */);
    }

    #[test]
    fn test_handshake_unauthed_keypair_fails_mutual_auth() {
        let mut rng = ::rand::rngs::StdRng::from_seed(TEST_SEED_2);
        let client_private_key = x25519::PrivateKey::generate(&mut rng);

        let ((mut client, _), (server, server_public_key)) = build_peers(true, None);
        // 替换为未登记 keypair，使连接无法通过 mutual auth。
        client.noise_config = noise::NoiseConfig::new(client_private_key);
        let (client_res, server_res) = perform_handshake(&client, &server, server_public_key);

        client_res.unwrap_err();
        server_res.unwrap_err();
    }

    #[test]
    fn test_handshake_unauthed_peerid_fails_mutual_auth() {
        let mut rng = ::rand::rngs::StdRng::from_seed(TEST_SEED_2);
        let client_private_key = x25519::PrivateKey::generate(&mut rng);
        // 使用未识别 peer id 构造 client，使连接无法通过 mutual auth。
        let client_peer_id = PeerId::random();
        let client = NoiseUpgrader::new(
            NetworkContext::mock_with_peer_id(client_peer_id),
            client_private_key,
            HandshakeAuthMode::mutual(PeersAndMetadata::new(&[])),
        );

        let (_, (server, server_public_key)) = build_peers(true, None);
        let (client_res, server_res) = perform_handshake(&client, &server, server_public_key);

        client_res.unwrap_err();
        server_res.unwrap_err();
    }

    #[test]
    fn test_handshake_client_peerid_mismatch_fails_server_only_auth() {
        ::aptos_logger::Logger::init_for_testing();

        let ((mut client, _), (server, server_public_key)) = build_peers(false, None);
        client.network_context = NetworkContext::mock_with_peer_id(PeerId::random());
        let (client_res, server_res) = perform_handshake(&client, &server, server_public_key);

        client_res.unwrap_err();
        server_res.unwrap_err();
    }

    #[test]
    fn test_handshake_fragmented_reads() {
        // 创建测试用 in-memory socket。
        let (mut dialer_socket, mut listener_socket) = ReadWriteTestSocket::new_pair();
        // 让两端读取路径分片，验证握手能处理 fragmented reads。
        dialer_socket.set_fragmented_read();
        listener_socket.set_fragmented_read();
        // 获取测试 peers。
        let ((client, _client_public_key), (server, server_public_key)) = build_peers(false, None);
        let server_peer_id = server.network_context.peer_id();
        // 执行握手。
        let (client_session, server_session) = block_on(join(
            client.upgrade_outbound(
                dialer_socket,
                server_peer_id,
                server_public_key,
                AntiReplayTimestamps::now,
            ),
            server.upgrade_inbound(listener_socket),
        ));

        client_session.unwrap();
        server_session.unwrap();
    }

    #[test]
    fn test_handshake_peer_roles_pfn_dials_vfn() {
        // 初始化测试 logger。
        ::aptos_logger::Logger::init_for_testing();
        // 创建 peers/metadata 容器。
        let network_ids = vec![NetworkId::Vfn, NetworkId::Public];
        let peers_and_metadata = PeersAndMetadata::new(&network_ids);
        // 创建 mutual auth 关闭的 client/server。
        let ((mut client, _), (mut server, server_public_key)) =
            build_peers(false, Some(peers_and_metadata.clone()));
        // 更新 client network context。
        let client_peer_id = client.network_context.peer_id();
        let client_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Public, client_peer_id);
        client.network_context = client_network_context;
        // 更新 server network context。
        let server_peer_id = server.network_context.peer_id();
        let server_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Public, server_peer_id);
        server.network_context = server_network_context;
        // 将 VFN 写入 trusted peer set。
        let server_peer = (
            server_peer_id,
            Peer::new(
                vec![],
                [server_public_key].into_iter().collect(),
                PeerRole::ValidatorFullNode,
            ),
        );
        insert_new_trusted_peers(&peers_and_metadata, NetworkId::Public, vec![server_peer]);
        // 创建测试用 in-memory socket。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 创建 client 连接任务。
        let client_connection_task = async move {
            let (_, peer_role) = client
                .upgrade_outbound(
                    dialer_socket,
                    server_peer_id,
                    server_public_key,
                    AntiReplayTimestamps::now,
                )
                .await
                .unwrap();
            assert_eq!(peer_role, PeerRole::ValidatorFullNode);
        };
        // 创建 server 连接任务。
        let server_connection_task = async move {
            let (_, peer_id, peer_role) = server.upgrade_inbound(listener_socket).await.unwrap();
            assert_eq!(peer_id, client_peer_id);
            assert_eq!(peer_role, PeerRole::Unknown);
        };
        // 执行握手。
        block_on(join(client_connection_task, server_connection_task));
    }

    #[test]
    fn test_handshake_peer_roles_validator_dials_validator() {
        // 初始化测试 logger。
        ::aptos_logger::Logger::init_for_testing();
        // 创建 mutual auth 启用的 client/server。
        let ((client, _), (server, server_public_key)) = build_peers(true, None);
        let server_peer_id = server.network_context.peer_id();
        // 创建测试用 in-memory socket。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 创建 client 连接任务。
        let client_peer_id = client.network_context.peer_id();
        let client_connection_task = async move {
            let (_, peer_role) = client
                .upgrade_outbound(
                    dialer_socket,
                    server_peer_id,
                    server_public_key,
                    AntiReplayTimestamps::now,
                )
                .await
                .unwrap();
            assert_eq!(peer_role, PeerRole::Validator);
        };
        // 创建 server 连接任务。
        let server_connection_task = async move {
            let (_, peer_id, peer_role) = server.upgrade_inbound(listener_socket).await.unwrap();
            assert_eq!(peer_id, client_peer_id);
            assert_eq!(peer_role, PeerRole::Validator);
        };
        // 执行握手。
        block_on(join(client_connection_task, server_connection_task));
    }

    #[test]
    fn test_handshake_peer_roles_vfn_dials_validator() {
        // 初始化测试 logger。
        ::aptos_logger::Logger::init_for_testing();
        // 创建空 trusted peer set 的 peers/metadata 容器。
        let network_ids = vec![NetworkId::Validator, NetworkId::Vfn];
        let peers_and_metadata = PeersAndMetadata::new(&network_ids);
        // 创建 mutual auth 关闭的 client/server。
        let ((mut client, _), (mut server, server_public_key)) =
            build_peers(false, Some(peers_and_metadata.clone()));
        // 更新 client network context。
        let client_peer_id = client.network_context.peer_id();
        let client_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Vfn, client_peer_id);
        client.network_context = client_network_context;
        // 更新 server network context。
        let server_peer_id = server.network_context.peer_id();
        let server_network_context =
            NetworkContext::new(RoleType::Validator, NetworkId::Vfn, server_peer_id);
        server.network_context = server_network_context;
        // 将 validator 写入 trusted peer set。
        let server_peer = (
            server_peer_id,
            Peer::new(
                vec![],
                [server_public_key].into_iter().collect(),
                PeerRole::Validator,
            ),
        );
        insert_new_trusted_peers(&peers_and_metadata, NetworkId::Vfn, vec![server_peer]);
        // 创建测试用 in-memory socket。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 创建 client 连接任务。
        let client_connection_task = async move {
            let (_, peer_role) = client
                .upgrade_outbound(
                    dialer_socket,
                    server_peer_id,
                    server_public_key,
                    AntiReplayTimestamps::now,
                )
                .await
                .unwrap();
            assert_eq!(peer_role, PeerRole::Validator);
        };
        // 创建 server 连接任务。
        let server_connection_task = async move {
            let (_, peer_id, peer_role) = server.upgrade_inbound(listener_socket).await.unwrap();
            assert_eq!(peer_id, client_peer_id);
            assert_eq!(peer_role, PeerRole::ValidatorFullNode);
        };
        // 执行握手。
        block_on(join(client_connection_task, server_connection_task));
    }

    #[test]
    fn test_handshake_peer_roles_vfn_dials_vfn() {
        // 初始化测试 logger。
        ::aptos_logger::Logger::init_for_testing();
        // 创建空 trusted peer set 的 peers/metadata 容器。
        let network_ids = vec![NetworkId::Vfn, NetworkId::Public];
        let peers_and_metadata = PeersAndMetadata::new(&network_ids);
        // 创建 mutual auth 关闭的 client/server。
        let ((mut client, client_public_key), (mut server, server_public_key)) =
            build_peers(false, Some(peers_and_metadata.clone()));
        // 更新 client network context。
        let client_peer_id = client.network_context.peer_id();
        let client_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Public, client_peer_id);
        client.network_context = client_network_context;
        // 更新 server network context。
        let server_peer_id = server.network_context.peer_id();
        let server_network_context =
            NetworkContext::new(RoleType::FullNode, NetworkId::Public, server_peer_id);
        server.network_context = server_network_context;
        // 将 client VFN 和 server VFN 写入 trusted peer set。
        let client_peer = (
            client_peer_id,
            Peer::new(
                vec![],
                [client_public_key].into_iter().collect(),
                PeerRole::ValidatorFullNode,
            ),
        );
        let server_peer = (
            server_peer_id,
            Peer::new(
                vec![],
                [server_public_key].into_iter().collect(),
                PeerRole::ValidatorFullNode,
            ),
        );
        insert_new_trusted_peers(&peers_and_metadata, NetworkId::Public, vec![
            client_peer,
            server_peer,
        ]);
        // 创建测试用 in-memory socket。
        let (dialer_socket, listener_socket) = MemorySocket::new_pair();
        // 创建 client 连接任务。
        let client_connection_task = async move {
            let (_, peer_role) = client
                .upgrade_outbound(
                    dialer_socket,
                    server_peer_id,
                    server_public_key,
                    AntiReplayTimestamps::now,
                )
                .await
                .unwrap();
            assert_eq!(peer_role, PeerRole::ValidatorFullNode);
        };
        // 创建 server 连接任务。
        let server_connection_task = async move {
            let (_, peer_id, peer_role) = server.upgrade_inbound(listener_socket).await.unwrap();
            assert_eq!(peer_id, client_peer_id);
            assert_eq!(peer_role, PeerRole::ValidatorFullNode);
        };
        // 执行握手。
        block_on(join(client_connection_task, server_connection_task));
    }

    /// 将给定 peers 插入指定 network 的 trusted peer set。
    fn insert_new_trusted_peers(
        peers_and_metadata: &Arc<PeersAndMetadata>,
        network_id: NetworkId,
        peers: Vec<(AccountAddress, Peer)>,
    ) {
        // 读取 trusted peers 的当前副本。
        let mut trusted_peers = peers_and_metadata.get_trusted_peers(&network_id).unwrap();
        // 插入新增 peers。
        for (peer_address, peer) in peers {
            trusted_peers.insert(peer_address, peer);
        }
        // 发布更新后的 trusted peers。
        peers_and_metadata
            .set_trusted_peers(&network_id, trusted_peers)
            .unwrap();
    }
}
