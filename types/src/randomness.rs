// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识随机数输出和密钥份额类型。
//!
//! 随机数必须绑定 `(epoch, round)`，否则同一证明或分享可能被跨 round 重放。
//! `FullRandMetadata` 中的 `block_id`/`timestamp` 只用于上下文，不进入签名
//! metadata；签名和验证路径应以 `RandMetadata` 为准。

use crate::{block_info::Round, on_chain_config::OnChainConfig};
use aptos_crypto::HashValue;
use aptos_crypto_derive::SilentDebug;
use aptos_dkg::{weighted_vuf, weighted_vuf::traits::WeightedVUF};
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};

pub type WVUF = weighted_vuf::pinkas::PinkasWUF;
pub type WvufPP = <WVUF as WeightedVUF>::PublicParameters;
pub type PK = <WVUF as WeightedVUF>::PubKey;
pub type SKShare = <WVUF as WeightedVUF>::SecretKeyShare;
pub type PKShare = <WVUF as WeightedVUF>::PubKeyShare;
pub type ASK = <WVUF as WeightedVUF>::AugmentedSecretKeyShare;
pub type APK = <WVUF as WeightedVUF>::AugmentedPubKeyShare;
pub type ProofShare = <WVUF as WeightedVUF>::ProofShare;
pub type Delta = <WVUF as WeightedVUF>::Delta;
pub type Evaluation = <WVUF as WeightedVUF>::Evaluation;
pub type Proof = <WVUF as WeightedVUF>::Proof;

/// 随机数签名/证明使用的最小 metadata。
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq, Hash)]
pub struct RandMetadata {
    pub epoch: u64,
    pub round: Round,
}

/// 随机数生成时携带的完整上下文。
///
/// `block_id` 和 `timestamp` 不参与签名，仅帮助调用方把随机数与 block 上下文关联。
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq, Hash)]
pub struct FullRandMetadata {
    pub metadata: RandMetadata,
    // 不参与签名。
    pub block_id: HashValue,
    pub timestamp: u64,
}

impl FullRandMetadata {
    pub fn new(epoch: u64, round: Round, block_id: HashValue, timestamp: u64) -> Self {
        Self {
            metadata: RandMetadata { epoch, round },
            block_id,
            timestamp,
        }
    }

    pub fn round(&self) -> Round {
        self.metadata.round
    }

    pub fn epoch(&self) -> u64 {
        self.metadata.epoch
    }
}

/// 已生成的随机数及其 `(epoch, round)` metadata。
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
pub struct Randomness {
    metadata: RandMetadata,
    #[serde(with = "serde_bytes")]
    randomness: Vec<u8>,
}

impl Randomness {
    pub fn new(metadata: RandMetadata, randomness: Vec<u8>) -> Self {
        Self {
            metadata,
            randomness,
        }
    }

    pub fn metadata(&self) -> &RandMetadata {
        &self.metadata
    }

    pub fn epoch(&self) -> u64 {
        self.metadata.epoch
    }

    pub fn round(&self) -> Round {
        self.metadata.round
    }

    pub fn randomness(&self) -> &[u8] {
        &self.randomness
    }

    pub fn randomness_cloned(&self) -> Vec<u8> {
        self.randomness.clone()
    }
}

/// 写入链上的每 block 随机数资源表示。
///
/// `seed = None` 表示该 block 没有可用随机数；调用方必须同时检查 epoch/round。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PerBlockRandomness {
    pub epoch: u64,
    pub round: u64,
    pub seed: Option<Vec<u8>>,
}

impl OnChainConfig for PerBlockRandomness {
    const MODULE_IDENTIFIER: &'static str = "randomness";
    const TYPE_IDENTIFIER: &'static str = "PerBlockRandomness";
}

/// 当前 validator 持有的随机数生成密钥材料。
///
/// `ask`/`apk` 来自上一 epoch DKG transcript；`certified_apks` 在新 epoch 中由
/// validator 认证，用于验证随机数 share；`pk_shares` 同样来自上一 epoch transcript。
#[derive(Clone, SilentDebug)]
pub struct RandKeys {
    // 本 validator 的 augmented secret/public key share，来自上一 epoch 的 DKG transcript。
    pub ask: ASK,
    pub apk: APK,
    // 全部 validator 的 certified augmented public key share，来自新 epoch 的 validator，
    // 用于验证 randomness share。
    pub certified_apks: Vec<OnceCell<APK>>,
    // 全部 validator 的 public key share，来自上一 epoch 的 DKG transcript。
    pub pk_shares: Vec<PKShare>,
}

impl RandKeys {
    pub fn new(ask: ASK, apk: APK, pk_shares: Vec<PKShare>, num_validators: usize) -> Self {
        let certified_apks = vec![OnceCell::new(); num_validators];

        Self {
            ask,
            apk,
            certified_apks,
            pk_shares,
        }
    }

    pub fn add_certified_apk(&self, index: usize, apk: APK) -> anyhow::Result<()> {
        assert!(index < self.certified_apks.len());
        if self.certified_apks[index].get().is_some() {
            return Ok(());
        }
        self.certified_apks[index].set(apk).unwrap();
        Ok(())
    }
}
