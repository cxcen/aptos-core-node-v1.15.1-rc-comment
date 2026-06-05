// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 标识 compression crate 调用方的枚举。
///
/// 该分类只用于按 client 拆分运行时压缩指标；不会影响压缩格式或上层协议语义。
#[derive(Clone, Copy, Debug)]
pub enum CompressionClient {
    Consensus,
    ConsensusObserver,
    DKG,
    JWKConsensus,
    Mempool,
    StateSync,
}

impl CompressionClient {
    /// 返回用于 metrics label 的 client 摘要。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::Consensus => "consensus",
            Self::ConsensusObserver => "consensus_observer",
            Self::DKG => "dkg",
            Self::JWKConsensus => "jwk_consensus",
            Self::Mempool => "mempool",
            Self::StateSync => "state_sync",
        }
    }
}
