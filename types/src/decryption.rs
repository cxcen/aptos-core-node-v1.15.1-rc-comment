// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 加密交易的解密 key 链上/内存表示。
//!
//! 解密 key 必须绑定 `(epoch, round)`。`BlockTxnDecryptionKey` 保存的是
//! `SecretSharedKey` 中实际解密 key 的 BCS 字节；链上资源使用 `Option<Vec<u8>>`
//! 表示某个 block 是否已有可用解密 key。

use crate::{block_info::Round, on_chain_config::OnChainConfig, secret_sharing::SecretSharedKey};
use anyhow::Context;
use move_core_types::{ident_str, identifier::IdentStr, move_resource::MoveResource};
use serde::{Deserialize, Serialize};

/// block 交易解密 key 的最小 metadata。
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecKeyMetadata {
    pub epoch: u64,
    pub round: Round,
}

/// block 交易解密 key 及其 `(epoch, round)` metadata。
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
pub struct BlockTxnDecryptionKey {
    metadata: DecKeyMetadata,
    #[serde(with = "serde_bytes")]
    decryption_key: Vec<u8>,
}

impl BlockTxnDecryptionKey {
    pub fn new(metadata: DecKeyMetadata, decryption_key: Vec<u8>) -> Self {
        Self {
            metadata,
            decryption_key,
        }
    }

    pub fn metadata(&self) -> &DecKeyMetadata {
        &self.metadata
    }

    pub fn epoch(&self) -> u64 {
        self.metadata.epoch
    }

    pub fn round(&self) -> Round {
        self.metadata.round
    }

    pub fn decryption_key(&self) -> &[u8] {
        &self.decryption_key
    }

    pub fn decryption_key_cloned(&self) -> Vec<u8> {
        self.decryption_key.clone()
    }

    pub fn from_secret_shared_key(key: &SecretSharedKey) -> anyhow::Result<Self> {
        Ok(Self::new(
            DecKeyMetadata {
                epoch: key.metadata.epoch,
                round: key.metadata.round,
            },
            bcs::to_bytes(&key.key).context("SecretSharedKey serialization")?,
        ))
    }
}

/// 写入链上的每 block 解密 key 资源。
///
/// `decryption_key = None` 表示该 `(epoch, round)` 尚未产生可用解密 key。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OnchainPerBlockDecryptionKey {
    pub epoch: u64,
    pub round: u64,
    pub decryption_key: Option<Vec<u8>>,
}

impl OnChainConfig for OnchainPerBlockDecryptionKey {
    const MODULE_IDENTIFIER: &'static str = "decryption";
    const TYPE_IDENTIFIER: &'static str = "PerBlockDecryptionKey";
}

/// 每 epoch 的加密公钥资源。
///
/// 该 key 用于加密交易 payload，解密端需要相同 epoch 的 DKG/secret sharing
/// 材料才能恢复对应解密 key。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PerEpochEncryptionKeyResource {
    pub epoch: u64,
    pub encryption_key: Option<Vec<u8>>,
}

impl move_core_types::move_resource::MoveStructType for PerEpochEncryptionKeyResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("decryption");
    const STRUCT_NAME: &'static IdentStr = ident_str!("PerEpochEncryptionKey");
}

impl MoveResource for PerEpochEncryptionKeyResource {}
