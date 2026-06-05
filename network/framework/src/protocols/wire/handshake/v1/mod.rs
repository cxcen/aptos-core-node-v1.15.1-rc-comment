// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! AptosNet handshake v1 在线路上交换链 ID、network ID、peer role 和每个 messaging
//! protocol version 支持的 `ProtocolIdSet`。双方选择最高的共同 messaging version，并只启用
//! 交集中的应用协议。
//! 该协商发生在 Noise 身份认证之后、应用消息之前；失败表示连接没有共同协议或身份上下文
//! 不匹配，PeerManager 不应把该连接暴露给上层。

use crate::counters::{start_serialization_timer, DESERIALIZATION_LABEL, SERIALIZATION_LABEL};
use anyhow::anyhow;
use aptos_compression::client::CompressionClient;
use aptos_config::{config::MAX_APPLICATION_MESSAGE_SIZE, network_id::NetworkId};
use aptos_types::chain_id::ChainId;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    iter::{FromIterator, Iterator},
    ops::{BitAnd, BitOr},
    sync::Arc,
};
use thiserror::Error;

#[cfg(test)]
mod test;

//
// ProtocolId
//

pub const USER_INPUT_RECURSION_LIMIT: usize = 32;
pub const RECURSION_LIMIT: usize = 64;

/// 每个应用协议对应的唯一标识。
#[repr(u8)]
#[derive(Clone, Copy, Hash, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum ProtocolId {
    ConsensusRpcBcs = 0,
    ConsensusDirectSendBcs = 1,
    MempoolDirectSend = 2,
    StateSyncDirectSend = 3,
    DiscoveryDirectSend = 4, // 当前未使用。
    HealthCheckerRpc = 5,
    ConsensusDirectSendJson = 6, // Json 为向后兼容升级保留灵活性。
    ConsensusRpcJson = 7,
    StorageServiceRpc = 8,
    MempoolRpc = 9, // 当前未使用。
    PeerMonitoringServiceRpc = 10,
    ConsensusRpcCompressed = 11,
    ConsensusDirectSendCompressed = 12,
    NetbenchDirectSend = 13, // 当前未使用。
    NetbenchRpc = 14,        // 当前未使用。
    DKGDirectSendCompressed = 15,
    DKGDirectSendBcs = 16,
    DKGDirectSendJson = 17,
    DKGRpcCompressed = 18,
    DKGRpcBcs = 19,
    DKGRpcJson = 20,
    JWKConsensusDirectSendCompressed = 21,
    JWKConsensusDirectSendBcs = 22,
    JWKConsensusDirectSendJson = 23,
    JWKConsensusRpcCompressed = 24,
    JWKConsensusRpcBcs = 25,
    JWKConsensusRpcJson = 26,
    ConsensusObserver = 27,
    ConsensusObserverRpc = 28,
}

/// ProtocolId 对应的消息编码方式。
enum Encoding {
    Bcs(usize),
    CompressedBcs(usize),
    Json,
}

impl ProtocolId {
    pub fn as_str(self) -> &'static str {
        use ProtocolId::*;
        match self {
            ConsensusRpcBcs => "ConsensusRpcBcs",
            ConsensusDirectSendBcs => "ConsensusDirectSendBcs",
            MempoolDirectSend => "MempoolDirectSend",
            StateSyncDirectSend => "StateSyncDirectSend",
            DiscoveryDirectSend => "DiscoveryDirectSend",
            HealthCheckerRpc => "HealthCheckerRpc",
            ConsensusDirectSendJson => "ConsensusDirectSendJson",
            ConsensusRpcJson => "ConsensusRpcJson",
            StorageServiceRpc => "StorageServiceRpc",
            MempoolRpc => "MempoolRpc",
            PeerMonitoringServiceRpc => "PeerMonitoringServiceRpc",
            ConsensusRpcCompressed => "ConsensusRpcCompressed",
            ConsensusDirectSendCompressed => "ConsensusDirectSendCompressed",
            NetbenchDirectSend => "NetbenchDirectSend",
            NetbenchRpc => "NetbenchRpc",
            DKGDirectSendCompressed => "DKGDirectSendCompressed",
            DKGDirectSendBcs => "DKGDirectSendBcs",
            DKGDirectSendJson => "DKGDirectSendJson",
            DKGRpcCompressed => "DKGRpcCompressed",
            DKGRpcBcs => "DKGRpcBcs",
            DKGRpcJson => "DKGRpcJson",
            JWKConsensusDirectSendCompressed => "JWKConsensusDirectSendCompressed",
            JWKConsensusDirectSendBcs => "JWKConsensusDirectSendBcs",
            JWKConsensusDirectSendJson => "JWKConsensusDirectSendJson",
            JWKConsensusRpcCompressed => "JWKConsensusRpcCompressed",
            JWKConsensusRpcBcs => "JWKConsensusRpcBcs",
            JWKConsensusRpcJson => "JWKConsensusRpcJson",
            ConsensusObserver => "ConsensusObserver",
            ConsensusObserverRpc => "ConsensusObserverRpc",
        }
    }

    /// 返回当前版本已知的所有 ProtocolId。
    pub fn all() -> &'static [ProtocolId] {
        &[
            ProtocolId::ConsensusRpcBcs,
            ProtocolId::ConsensusDirectSendBcs,
            ProtocolId::MempoolDirectSend,
            ProtocolId::StateSyncDirectSend,
            ProtocolId::DiscoveryDirectSend,
            ProtocolId::HealthCheckerRpc,
            ProtocolId::ConsensusDirectSendJson,
            ProtocolId::ConsensusRpcJson,
            ProtocolId::StorageServiceRpc,
            ProtocolId::MempoolRpc,
            ProtocolId::PeerMonitoringServiceRpc,
            ProtocolId::ConsensusRpcCompressed,
            ProtocolId::ConsensusDirectSendCompressed,
            ProtocolId::NetbenchDirectSend,
            ProtocolId::NetbenchRpc,
            ProtocolId::DKGDirectSendCompressed,
            ProtocolId::DKGDirectSendBcs,
            ProtocolId::DKGDirectSendJson,
            ProtocolId::DKGRpcCompressed,
            ProtocolId::DKGRpcBcs,
            ProtocolId::DKGRpcJson,
            ProtocolId::JWKConsensusDirectSendCompressed,
            ProtocolId::JWKConsensusDirectSendBcs,
            ProtocolId::JWKConsensusDirectSendJson,
            ProtocolId::JWKConsensusRpcCompressed,
            ProtocolId::JWKConsensusRpcBcs,
            ProtocolId::JWKConsensusRpcJson,
            ProtocolId::ConsensusObserver,
            ProtocolId::ConsensusObserverRpc,
        ]
    }

    /// 指定当前 ProtocolId 应使用的编码和递归限制。
    fn encoding(self) -> Encoding {
        match self {
            ProtocolId::ConsensusDirectSendJson | ProtocolId::ConsensusRpcJson => Encoding::Json,
            ProtocolId::ConsensusDirectSendCompressed | ProtocolId::ConsensusRpcCompressed => {
                Encoding::CompressedBcs(RECURSION_LIMIT)
            },
            ProtocolId::ConsensusObserver => Encoding::CompressedBcs(RECURSION_LIMIT),
            ProtocolId::DKGDirectSendCompressed | ProtocolId::DKGRpcCompressed => {
                Encoding::CompressedBcs(RECURSION_LIMIT)
            },
            ProtocolId::JWKConsensusDirectSendCompressed
            | ProtocolId::JWKConsensusRpcCompressed => Encoding::CompressedBcs(RECURSION_LIMIT),
            ProtocolId::MempoolDirectSend => Encoding::CompressedBcs(USER_INPUT_RECURSION_LIMIT),
            ProtocolId::MempoolRpc => Encoding::Bcs(USER_INPUT_RECURSION_LIMIT),
            _ => Encoding::Bcs(RECURSION_LIMIT),
        }
    }

    /// 返回压缩协议使用的 compression client 标签。
    fn get_compression_client(self) -> CompressionClient {
        match self {
            ProtocolId::ConsensusDirectSendCompressed | ProtocolId::ConsensusRpcCompressed => {
                CompressionClient::Consensus
            },
            ProtocolId::ConsensusObserver => CompressionClient::ConsensusObserver,
            ProtocolId::MempoolDirectSend => CompressionClient::Mempool,
            ProtocolId::DKGDirectSendCompressed | ProtocolId::DKGRpcCompressed => {
                CompressionClient::DKG
            },
            ProtocolId::JWKConsensusDirectSendCompressed
            | ProtocolId::JWKConsensusRpcCompressed => CompressionClient::JWKConsensus,
            protocol_id => unreachable!(
                "The given protocol ({:?}) should not be using compression!",
                protocol_id
            ),
        }
    }

    /// 按 ProtocolId 对应的编码方式把消息序列化为 bytes。
    pub fn to_bytes<T: Serialize>(&self, value: &T) -> anyhow::Result<Vec<u8>> {
        // 启动序列化耗时指标。
        let serialization_timer = start_serialization_timer(*self, SERIALIZATION_LABEL);
        // 根据协议编码选择 BCS、压缩 BCS 或 JSON。
        let result = match self.encoding() {
            Encoding::Bcs(limit) => self.bcs_encode(value, limit),
            Encoding::CompressedBcs(limit) => {
                let compression_client = self.get_compression_client();
                let bcs_bytes = self.bcs_encode(value, limit)?;
                aptos_compression::compress(
                    bcs_bytes,
                    compression_client,
                    MAX_APPLICATION_MESSAGE_SIZE,
                )
                .map_err(|e| anyhow!("{:?}", e))
            },
            Encoding::Json => serde_json::to_vec(value).map_err(|e| anyhow!("{:?}", e)),
        };
        // 只记录成功序列化的耗时，避免错误样本污染正常路径指标。
        if result.is_ok() {
            serialization_timer.observe_duration();
        }

        result
    }

    /// 按 ProtocolId 对应的编码方式把 bytes 反序列化为类型化消息。
    pub fn from_bytes<T: DeserializeOwned>(&self, bytes: &[u8]) -> anyhow::Result<T> {
        // 启动反序列化耗时指标。
        let deserialization_timer = start_serialization_timer(*self, DESERIALIZATION_LABEL);
        // 根据协议编码选择 BCS、压缩 BCS 或 JSON。
        let result = match self.encoding() {
            Encoding::Bcs(limit) => self.bcs_decode(bytes, limit),
            Encoding::CompressedBcs(limit) => {
                let compression_client = self.get_compression_client();
                let raw_bytes = aptos_compression::decompress(
                    &bytes.to_vec(),
                    compression_client,
                    MAX_APPLICATION_MESSAGE_SIZE,
                )
                .map_err(|e| anyhow! {"{:?}", e})?;
                self.bcs_decode(&raw_bytes, limit)
            },
            Encoding::Json => serde_json::from_slice(bytes).map_err(|e| anyhow!("{:?}", e)),
        };
        // 只记录成功反序列化的耗时，避免错误样本污染正常路径指标。
        if result.is_ok() {
            deserialization_timer.observe_duration();
        }

        result
    }

    /// 使用指定递归限制执行 BCS 序列化。
    fn bcs_encode<T: Serialize>(&self, value: &T, limit: usize) -> anyhow::Result<Vec<u8>> {
        bcs::to_bytes_with_limit(value, limit).map_err(|e| anyhow!("{:?}", e))
    }

    /// 使用指定递归限制执行 BCS 反序列化。
    fn bcs_decode<T: DeserializeOwned>(&self, bytes: &[u8], limit: usize) -> anyhow::Result<T> {
        bcs::from_bytes_with_limit(bytes, limit).map_err(|e| anyhow!("{:?}", e))
    }
}

impl fmt::Debug for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

//
//
/// 用在新的 AptosNet 连接上。
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ProtocolIdSet(aptos_bitvec::BitVec);

impl ProtocolIdSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn all_known() -> Self {
        Self::from_iter(ProtocolId::all())
    }

    #[cfg(test)]
    pub fn mock() -> Self {
        Self::from_iter([ProtocolId::DiscoveryDirectSend])
    }

    pub fn is_empty(&self) -> bool {
        self.0.all_zeros()
    }

    /// 遍历所有当前节点版本能识别且支持的 ProtocolId。
    pub fn iter(&self) -> impl Iterator<Item = ProtocolId> + '_ {
        self.0
            .iter_ones()
            .filter_map(|idx| bcs::from_bytes(&[idx as u8]).ok())
    }

    /// 计算两个协议集合的交集。
    pub fn intersect(&self, other: &ProtocolIdSet) -> ProtocolIdSet {
        ProtocolIdSet(self.0.bitand(&other.0))
    }

    /// 计算两个协议集合的并集。
    pub fn union(&self, other: &ProtocolIdSet) -> ProtocolIdSet {
        ProtocolIdSet(self.0.bitor(&other.0))
    }

    /// 判断集合中是否包含指定协议。
    pub fn contains(&self, protocol: ProtocolId) -> bool {
        self.0.is_set(protocol as u16)
    }

    /// 向集合中插入指定协议。
    pub fn insert(&mut self, protocol: ProtocolId) {
        self.0.set(protocol as u16)
    }
}

impl FromIterator<ProtocolId> for ProtocolIdSet {
    fn from_iter<T: IntoIterator<Item = ProtocolId>>(iter: T) -> Self {
        Self(iter.into_iter().map(|protocol| protocol as u8).collect())
    }
}

impl<'a> FromIterator<&'a ProtocolId> for ProtocolIdSet {
    fn from_iter<T: IntoIterator<Item = &'a ProtocolId>>(iter: T) -> Self {
        iter.into_iter().copied().collect()
    }
}

//
//
/// [`PartialOrd`]，因为节点需要找到双方都支持的最高协议版本。
#[derive(Eq, PartialEq, Ord, PartialOrd, Clone, Copy, Hash, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum MessagingProtocolVersion {
    V1 = 0,
}

impl MessagingProtocolVersion {
    fn as_str(&self) -> &str {
        match self {
            Self::V1 => "V1",
        }
    }
}

impl fmt::Debug for MessagingProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl fmt::Display for MessagingProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

//
// HandshakeMsg
//

/// Aptos handshake 协商期间可能出现的错误。
#[derive(Debug, Error, Eq, PartialEq)]
pub enum HandshakeError {
    #[error("aptos-handshake: the received message has a different chain id: {0}, expected: {1}")]
    InvalidChainId(ChainId, ChainId),
    #[error(
        "aptos-handshake: the received message has an different network id: {0}, expected: {1}"
    )]
    InvalidNetworkId(NetworkId, NetworkId),
    #[error("aptos-handshake: could not find an intersection of supported protocol with the peer")]
    NoCommonProtocols,
}

/// 握手消息，包含节点支持的 messaging protocol version 到应用协议集合的映射。
///
/// supported_protocols 使用 Arc 包装，这样从共享 UpgradeContext 构造每条连接的 HandshakeMsg
/// 时只需增加引用计数，不需要深拷贝 BTreeMap；serde 会透明处理 Arc，wire 格式不变。
#[derive(Clone, Deserialize, Serialize, Default)]
pub struct HandshakeMsg {
    pub supported_protocols: Arc<BTreeMap<MessagingProtocolVersion, ProtocolIdSet>>,
    pub chain_id: ChainId,
    pub network_id: NetworkId,
}

impl HandshakeMsg {
    /// 测试用默认 handshake 消息。
    #[cfg(test)]
    pub fn new_for_testing() -> Self {
        Self::from_supported([ProtocolId::HealthCheckerRpc].iter().collect())
    }

    #[cfg(test)]
    pub fn from_supported(protos: ProtocolIdSet) -> Self {
        let mut supported_protocols = BTreeMap::new();
        supported_protocols.insert(MessagingProtocolVersion::V1, protos);
        Self {
            chain_id: ChainId::test(),
            network_id: NetworkId::Validator,
            supported_protocols: Arc::new(supported_protocols),
        }
    }

    /// 校验双方 chain/network 一致，并找出最高共同 messaging version 下的共同协议集合。
    pub fn perform_handshake(
        &self,
        other: &HandshakeMsg,
    ) -> Result<(MessagingProtocolVersion, ProtocolIdSet), HandshakeError> {
        // 双方必须位于同一条链。
        if self.chain_id != other.chain_id {
            return Err(HandshakeError::InvalidChainId(
                other.chain_id,
                self.chain_id,
            ));
        }
        // 双方必须位于同一个 Aptos network。
        if self.network_id != other.network_id {
            return Err(HandshakeError::InvalidNetworkId(
                other.network_id,
                self.network_id,
            ));
        }
        // 从高到低扫描本地支持的 messaging version，选择首个拥有非空协议交集的版本。
        for (our_handshake_version, our_protocols) in self.supported_protocols.iter().rev() {
            if let Some(their_protocols) = other.supported_protocols.get(our_handshake_version) {
                let common_protocols = our_protocols.intersect(their_protocols);

                if !common_protocols.is_empty() {
                    return Ok((*our_handshake_version, common_protocols));
                }
            }
        }
        // 没有任何共同协议时握手失败，连接不会暴露给上层。
        Err(HandshakeError::NoCommonProtocols)
    }
}

impl fmt::Debug for HandshakeMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl fmt::Display for HandshakeMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{},{},{:?}]",
            self.chain_id, self.network_id, self.supported_protocols
        )
    }
}
