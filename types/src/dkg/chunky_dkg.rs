// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Chunky DKG transcript、session 和密钥材料类型。
//!
//! Chunky DKG 使用 dealer epoch 的 validator 集合产生面向 target validator set
//! 的 transcript，并派生下一阶段使用的加密密钥。`DigestKey` 只应存在于参与解密
//! 的 validator；fullnode 可持有 public parameters 以验证和同步状态，但不应持有
//! 解密私有材料。

use crate::{
    aggregate_signature::AggregateSignature,
    chain_id::ChainId,
    dkg::{
        real_dkg::rounding::{
            DKGRoundingProfile, DEFAULT_RECONSTRUCT_THRESHOLD, DEFAULT_SECRECY_THRESHOLD,
        },
        DKGTranscriptMetadata,
    },
    on_chain_config::{ChunkyDKGConfigMoveStruct, OnChainChunkyDKGConfig, OnChainConfig},
    validator_verifier::{ValidatorConsensusInfo, ValidatorConsensusInfoMoveStruct},
};
use anyhow::Result;
use aptos_batch_encryption::{
    group::{Fr, G2Affine, Pairing},
    shared::{digest::DigestKey, digest_key_file, encryption_key::EncryptionKey},
};
use aptos_bitvec::BitVec;
use aptos_crypto::{bls12381, weighted_config::WeightedConfigArkworks};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use aptos_dkg::pvss::{
    chunky::{
        DecryptPrivKey, EncryptPubKey, InputSecret, PublicParameters, SignedWeightedTranscript,
        WeightedSubtranscript,
    },
    traits::TranscriptCore,
};
use ark_ec::AffineRepr;
use fixed::types::U64F64;
use move_core_types::{
    account_address::AccountAddress, ident_str, identifier::IdentStr, language_storage::TypeTag,
    move_resource::MoveStructType,
};
use once_cell::sync::Lazy;
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::{
    cmp::max,
    fmt::{Debug, Formatter},
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Instant,
};

pub type ChunkyTranscript = SignedWeightedTranscript<Pairing>;
pub type ChunkySubtranscript = WeightedSubtranscript<Pairing>;
pub type DealerPrivateKey = bls12381::PrivateKey;
pub type DealerPublicKey = bls12381::PublicKey;
pub type ChunkyDKGThresholdConfig = WeightedConfigArkworks<Fr>;
pub type ChunkyEncryptPubKey = EncryptPubKey<Pairing>;
pub type ChunkyDecryptPrivKey = DecryptPrivKey<Pairing>;
pub type ChunkyDKGPublicParameters = PublicParameters<Pairing>;
pub type ChunkyInputSecret = InputSecret<Fr>;
/// 用于加密密钥派生的共享测试 `DigestKey`，仅限单元测试。
pub static TEST_DIGEST_KEY: Lazy<Arc<DigestKey>> = Lazy::new(|| {
    use ark_std::rand::SeedableRng;
    let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(100u64);
    Arc::new(DigestKey::new(&mut rng, 32, 200).expect("DigestKey creation should not fail"))
});
/// Chunky DKG 的共享测试 `PublicParameters`，仅限单元测试。
pub static TEST_PUBLIC_PARAMETERS: Lazy<Arc<ChunkyDKGPublicParameters>> = Lazy::new(|| {
    let mut rng = StdRng::seed_from_u64(200u64);
    Arc::new(PublicParameters::new_for_testing(
        24,
        aptos_dkg::pvss::chunky::DEFAULT_ELL_FOR_DEPLOYMENT,
        4,
        G2Affine::generator(),
        &mut rng,
    ))
});

/// BCS 序列化 `PublicParameters` blob 文件路径。
static PUBLIC_PARAMETERS_PATH: OnceLock<PathBuf> = OnceLock::new();

/// 延迟解析的 `PublicParameters` 来源，初始化阶段不做昂贵工作。
#[derive(Debug)]
enum PublicParametersOverride {
    /// 首次访问时解析为 `TEST_PUBLIC_PARAMETERS`。
    TestFallback,
    /// 显式传入的 `Arc`，例如测试中直接设置。
    Explicit(Arc<ChunkyDKGPublicParameters>),
}

/// 延迟生效的 `PublicParameters` override，供测试链使用。
static PUBLIC_PARAMETERS_OVERRIDE: OnceLock<PublicParametersOverride> = OnceLock::new();

/// 生产 `PublicParameters` 入口。
///
/// 先检查 override，再从文件路径读取。若未配置、读取失败或反序列化失败则返回
/// `None`。`TEST_PUBLIC_PARAMETERS` 只会在首次访问这里时求值，不在启动时求值。
pub static PUBLIC_PARAMETERS: Lazy<Option<Arc<ChunkyDKGPublicParameters>>> = Lazy::new(|| {
    match PUBLIC_PARAMETERS_OVERRIDE.get() {
        Some(PublicParametersOverride::TestFallback) => {
            return Some(Arc::clone(&TEST_PUBLIC_PARAMETERS));
        },
        Some(PublicParametersOverride::Explicit(pp)) => {
            return Some(Arc::clone(pp));
        },
        None => {},
    }
    let path = PUBLIC_PARAMETERS_PATH.get()?;
    let start = Instant::now();
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(
                "[PublicParameters] failed to read blob file {}: {}",
                path.display(),
                e
            );
            return None;
        },
    };
    let pp: ChunkyDKGPublicParameters = match bcs::from_bytes(&bytes) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(
                "[PublicParameters] failed to deserialize blob ({} bytes): {}",
                bytes.len(),
                e
            );
            return None;
        },
    };
    let elapsed = start.elapsed();
    tracing::info!(
        "[PublicParameters] loaded from {} ({} bytes) in {:?}",
        path.display(),
        bytes.len(),
        elapsed,
    );
    Some(Arc::new(pp))
});

/// 记录 `PublicParameters` blob 文件路径，不执行 I/O。
pub fn set_public_parameters_path(path: PathBuf) {
    PUBLIC_PARAMETERS_PATH
        .set(path)
        .expect("PublicParameters path already set");
}

/// 直接设置 `PublicParameters`。
pub fn set_public_parameters(pp: Arc<ChunkyDKGPublicParameters>) {
    PUBLIC_PARAMETERS_OVERRIDE
        .set(PublicParametersOverride::Explicit(pp))
        .expect("PublicParameters already set");
}

/// `PublicParameters` 早期初始化结果，只检查元数据，不读取文件内容。
#[derive(Debug)]
pub enum PublicParametersSource {
    /// blob 文件存在，将在首次访问时延迟读取。
    WillLoadFromFile { file_size: u64 },
    /// 首次访问时回退到内置测试参数。
    TestKeyFallback,
    /// 没有可用 `PublicParameters`，例如未配置路径且不是测试链。
    NotAvailable,
}

/// 初始化 `PublicParameters` 来源。
///
/// 这里只做轻量元数据检查；`TEST_PUBLIC_PARAMETERS` 构造延迟到首次访问。不同于
/// `DigestKey`，`PublicParameters` 在 state sync 构造 `ChunkyDKGSession` 时
/// 对 validator 和 fullnode 都有用。
pub fn initialize_public_parameters(chain_id: ChainId) -> PublicParametersSource {
    if let Some(path) = PUBLIC_PARAMETERS_PATH.get() {
        match std::fs::metadata(path) {
            Ok(meta) => PublicParametersSource::WillLoadFromFile {
                file_size: meta.len(),
            },
            Err(_) => PublicParametersSource::NotAvailable,
        }
    } else if chain_id == ChainId::test() {
        let _ = PUBLIC_PARAMETERS_OVERRIDE.set(PublicParametersOverride::TestFallback);
        PublicParametersSource::TestKeyFallback
    } else {
        PublicParametersSource::NotAvailable
    }
}

/// BCS 序列化 `DigestKey` blob 文件路径。
static DIGEST_KEY_PATH: OnceLock<PathBuf> = OnceLock::new();

/// 延迟解析的 `DigestKey` 来源，初始化阶段不做昂贵工作。
#[derive(Debug)]
enum DigestKeyOverride {
    /// 首次访问时解析为 `TEST_DIGEST_KEY`。
    TestFallback,
    /// 显式传入的 `Arc`，例如测试中直接设置。
    Explicit(Arc<DigestKey>),
}

/// 延迟生效的 `DigestKey` override，供测试链使用。
static DIGEST_KEY_OVERRIDE: OnceLock<DigestKeyOverride> = OnceLock::new();

/// 生产 `DigestKey` 入口。
///
/// 先检查 override，再从文件路径读取。若未配置、读取失败或反序列化失败则返回
/// `None`。测试 key 只在首次访问时求值，且不应在非 validator 节点上作为解密材料使用。
pub static DIGEST_KEY: Lazy<Option<Arc<DigestKey>>> = Lazy::new(|| {
    match DIGEST_KEY_OVERRIDE.get() {
        Some(DigestKeyOverride::TestFallback) => {
            return Some(Arc::clone(&TEST_DIGEST_KEY));
        },
        Some(DigestKeyOverride::Explicit(key)) => {
            return Some(Arc::clone(key));
        },
        None => {},
    }
    let path = DIGEST_KEY_PATH.get()?;
    let start = Instant::now();
    let key: DigestKey = match digest_key_file::read_digest_key(path) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("[DigestKey] failed to read file: {}", e);
            return None;
        },
    };
    let elapsed = start.elapsed();
    tracing::info!(
        "[DigestKey] loaded from {} in {:?}",
        path.display(),
        elapsed,
    );
    Some(Arc::new(key))
});

/// 记录 `DigestKey` blob 文件路径，不执行 I/O。
pub fn set_digest_key_path(path: PathBuf) {
    DIGEST_KEY_PATH
        .set(path)
        .expect("DigestKey path already set");
}

/// 直接设置 `DigestKey`。
pub fn set_digest_key(key: Arc<DigestKey>) {
    DIGEST_KEY_OVERRIDE
        .set(DigestKeyOverride::Explicit(key))
        .expect("DigestKey already set");
}

/// `DigestKey` 早期初始化结果，只检查元数据，不读取文件内容。
#[derive(Debug)]
pub enum DigestKeySource {
    /// blob 文件存在，将在首次访问时延迟读取。
    WillLoadFromFile { file_size: u64 },
    /// 回退到内置测试 key。
    TestKeyFallback,
    /// 没有可用 `DigestKey`，例如未配置路径且不是测试链。
    NotAvailable,
}

/// 初始化 `DigestKey` 来源。
///
/// 这里只做元数据检查，不读取文件。测试链若未显式配置路径，仅 validator 节点会设置
/// 测试 key override；非 validator 节点（fullnode）不参与解密，不应持有 digest key。
pub fn initialize_digest_key(chain_id: ChainId, is_validator: bool) -> DigestKeySource {
    if let Some(path) = DIGEST_KEY_PATH.get() {
        match std::fs::metadata(path) {
            Ok(meta) => DigestKeySource::WillLoadFromFile {
                file_size: meta.len(),
            },
            Err(_) => DigestKeySource::NotAvailable,
        }
    } else if chain_id == ChainId::test() && is_validator {
        let _ = DIGEST_KEY_OVERRIDE.set(DigestKeyOverride::TestFallback);
        DigestKeySource::TestKeyFallback
    } else {
        DigestKeySource::NotAvailable
    }
}

/// 聚合后的 subtranscript 及其 dealer 集合。
///
/// dealer 使用 validator index 上的 `BitVec` bitmask 表示，可天然去重并保证规范顺序。
#[derive(Clone, Debug, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct AggregatedSubtranscript {
    pub dealer_epoch: u64,
    pub subtranscript: ChunkySubtranscript,
    pub dealer_bitmask: BitVec,
}

impl AggregatedSubtranscript {
    /// 使用给定 `tau_g2` 从 transcript 派生加密密钥字节。
    pub fn derive_encryption_key_bytes(&self, tau_g2: G2Affine) -> Result<Vec<u8>> {
        let mpk_g2 = self.subtranscript.get_dealt_public_key().as_g2();
        let encryption_key = EncryptionKey::new(mpk_g2, tau_g2);
        bcs::to_bytes(&encryption_key)
            .map_err(|e| anyhow::anyhow!("encryption key serialization error: {e}"))
    }
}

/// Chunky DKG transcript 及其 metadata。
///
/// 与 `DKGTranscript` 类似，但 transcript 字节编码的是 Chunky DKG transcript。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkyDKGTranscript {
    pub metadata: DKGTranscriptMetadata,
    #[serde(with = "serde_bytes")]
    pub transcript_bytes: Vec<u8>,
}

impl Debug for ChunkyDKGTranscript {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkyDKGTranscript")
            .field("metadata", &self.metadata)
            .field("transcript_bytes_len", &self.transcript_bytes.len())
            .finish()
    }
}

impl ChunkyDKGTranscript {
    pub fn new(epoch: u64, author: AccountAddress, transcript_bytes: Vec<u8>) -> Self {
        Self {
            metadata: DKGTranscriptMetadata { epoch, author },
            transcript_bytes,
        }
    }

    pub fn dummy() -> Self {
        Self {
            metadata: DKGTranscriptMetadata {
                epoch: 0,
                author: AccountAddress::ZERO,
            },
            transcript_bytes: vec![],
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChunkyDKGSession {
    pub threshold_config: ChunkyDKGThresholdConfig,
    pub public_parameters: Arc<ChunkyDKGPublicParameters>,
    pub session_metadata: ChunkyDKGSessionMetadata,
    pub eks: Vec<ChunkyEncryptPubKey>,
}

impl ChunkyDKGSession {
    /// 基于链上 session metadata 创建 Chunky DKG session。
    ///
    /// 阈值来自链上 Chunky DKG 配置，并按 target validator set 的 voting power
    /// 取整成加权配置；`dealer_epoch` 仍来自 session metadata。
    pub fn new(dkg_session_metadata: &ChunkyDKGSessionMetadata) -> Arc<ChunkyDKGSession> {
        let onchain_config = dkg_session_metadata
            .into_on_chain_chunky_dkg_config()
            .unwrap_or_else(OnChainChunkyDKGConfig::default_disabled);
        let secrecy_threshold = onchain_config
            .secrecy_threshold()
            .unwrap_or_else(|| *DEFAULT_SECRECY_THRESHOLD);
        let reconstruct_threshold = onchain_config
            .reconstruct_threshold()
            .unwrap_or_else(|| *DEFAULT_RECONSTRUCT_THRESHOLD);
        let reconstruct_threshold = max(reconstruct_threshold, secrecy_threshold + U64F64::DELTA);

        let target_validators = dkg_session_metadata.target_validator_consensus_infos_cloned();
        let validator_stakes: Vec<u64> =
            target_validators.iter().map(|vi| vi.voting_power).collect();

        let eks: Vec<ChunkyEncryptPubKey> = target_validators
            .iter()
            .map(|vi| (&vi.public_key).into())
            .collect();

        let profile = DKGRoundingProfile::new(
            &validator_stakes,
            secrecy_threshold,
            reconstruct_threshold,
            None,
        )
        .unwrap_or_else(|_| {
            DKGRoundingProfile::infallible(
                &validator_stakes,
                secrecy_threshold,
                reconstruct_threshold,
                None,
            )
        });

        // 根据计算出的权重构造 WeightedConfigArkworks<Fr>。
        let threshold_config = ChunkyDKGThresholdConfig::new(
            profile.reconstruct_threshold_in_weights as usize,
            profile
                .validator_weights
                .iter()
                .map(|w| *w as usize)
                .collect(),
        )
        .expect("Failed to create WeightedConfigArkworks");

        let public_parameters = PUBLIC_PARAMETERS
            .as_ref()
            .expect("PublicParameters not initialized; call initialize_public_parameters first")
            .clone();

        Arc::new(ChunkyDKGSession {
            threshold_config,
            public_parameters,
            session_metadata: dkg_session_metadata.clone(),
            eks,
        })
    }
}

/// `0x1::chunky_dkg::DKGSessionMetadata` 的 Rust 映射。
///
/// `dealer_validator_set` 表示出 transcript 的 validator 集合，`target_validator_set`
/// 表示接收下一 epoch 密钥材料的 validator 集合。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChunkyDKGSessionMetadata {
    pub dealer_epoch: u64,
    pub chunky_dkg_config: ChunkyDKGConfigMoveStruct,
    pub dealer_validator_set: Vec<ValidatorConsensusInfoMoveStruct>,
    pub target_validator_set: Vec<ValidatorConsensusInfoMoveStruct>,
}

impl ChunkyDKGSessionMetadata {
    pub fn target_validator_consensus_infos_cloned(&self) -> Vec<ValidatorConsensusInfo> {
        self.target_validator_set
            .clone()
            .into_iter()
            .map(|obj| obj.try_into().unwrap())
            .collect()
    }

    pub fn dealer_consensus_infos_cloned(&self) -> Vec<ValidatorConsensusInfo> {
        self.dealer_validator_set
            .clone()
            .into_iter()
            .map(|obj| obj.try_into().unwrap())
            .collect()
    }

    pub fn into_on_chain_chunky_dkg_config(&self) -> Option<OnChainChunkyDKGConfig> {
        OnChainChunkyDKGConfig::try_from(self.chunky_dkg_config.clone()).ok()
    }
}

/// Chunky DKG 的 `0x1::chunky_dkg::ChunkyDKGStartEvent` Rust 映射。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkyDKGStartEvent {
    pub session_metadata: ChunkyDKGSessionMetadata,
    pub start_time_us: u64,
}

impl MoveStructType for ChunkyDKGStartEvent {
    const MODULE_NAME: &'static IdentStr = ident_str!("chunky_dkg");
    const STRUCT_NAME: &'static IdentStr = ident_str!("ChunkyDKGStartEvent");
}

pub static CHUNKY_DKG_START_EVENT_MOVE_TYPE_TAG: Lazy<TypeTag> =
    Lazy::new(|| TypeTag::Struct(Box::new(ChunkyDKGStartEvent::struct_tag())));

/// 已验证的聚合 Chunky subtranscript 及其 metadata。
///
/// `signature` 应由当前 verifier 验证，以确认 transcript 聚合结果获得足够投票权。
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertifiedAggregatedChunkySubtranscript {
    pub metadata: DKGTranscriptMetadata,
    #[serde(with = "serde_bytes")]
    pub transcript_bytes: Vec<u8>,
    pub signature: AggregateSignature,
}

impl std::fmt::Debug for CertifiedAggregatedChunkySubtranscript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertifiedAggregatedChunkySubtranscript")
            .field("metadata", &self.metadata)
            .field("transcript_bytes_len", &self.transcript_bytes.len())
            .finish()
    }
}

/// Chunky DKG 输出：认证 transcript 与派生出的加密密钥。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertifiedChunkyDKGOutput {
    pub certified_transcript: CertifiedAggregatedChunkySubtranscript,
    #[serde(with = "serde_bytes")]
    pub encryption_key: Vec<u8>,
}

/// Move 类型 `0x1::chunky_dkg::ChunkyDKGSessionState` 的 Rust 映射。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChunkyDKGSessionState {
    pub metadata: ChunkyDKGSessionMetadata,
    pub start_time_us: u64,
    pub transcript: Vec<u8>,
}

impl ChunkyDKGSessionState {
    pub fn target_epoch(&self) -> u64 {
        self.metadata.dealer_epoch + 1
    }
}

/// Move 类型 `0x1::chunky_dkg::ChunkyDKGState` 的 Rust 映射。
///
/// `last_completed` 只对 `target_epoch() == epoch` 的查询有效，调用方不能把旧 epoch
/// 的 transcript 当作当前 epoch 密钥材料使用。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChunkyDKGState {
    pub last_completed: Option<ChunkyDKGSessionState>,
    pub in_progress: Option<ChunkyDKGSessionState>,
}

impl ChunkyDKGState {
    pub fn maybe_last_complete(&self, epoch: u64) -> Option<&ChunkyDKGSessionState> {
        match &self.last_completed {
            Some(session) if session.target_epoch() == epoch => Some(session),
            _ => None,
        }
    }

    pub fn last_complete(&self) -> &ChunkyDKGSessionState {
        self.last_completed.as_ref().unwrap()
    }
}

impl OnChainConfig for ChunkyDKGState {
    const MODULE_IDENTIFIER: &'static str = "chunky_dkg";
    const TYPE_IDENTIFIER: &'static str = "ChunkyDKGState";
}
