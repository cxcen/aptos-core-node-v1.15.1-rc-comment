// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    account_address::AccountAddress,
    account_config::CORE_CODE_ADDRESS,
    event::{EventHandle, EventKey},
};
use anyhow::Result;
use aptos_crypto::HashValue;
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    move_resource::{MoveResource, MoveStructType},
};
use serde::{Deserialize, Serialize};

/// 表示 block 模块 `NewBlockEvent` 事件。
///
/// 必须与 `block.move` 中的 NewBlockEvent Move 结构保持同步，字段顺序和类型用于 BCS、
/// API 和 indexer 解码。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewBlockEvent {
    pub hash: AccountAddress,
    pub epoch: u64,
    pub round: u64,
    pub height: u64,
    pub previous_block_votes_bitvec: Vec<u8>,
    pub proposer: AccountAddress,
    pub failed_proposer_indices: Vec<u64>,
    // 微秒（usecs）。
    pub timestamp: u64,
}

impl NewBlockEvent {
    pub fn hash(&self) -> Result<HashValue> {
        Ok(HashValue::from_slice(self.hash.to_vec())?)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn round(&self) -> u64 {
        self.round
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn previous_block_votes_bitvec(&self) -> &Vec<u8> {
        &self.previous_block_votes_bitvec
    }

    pub fn proposer(&self) -> AccountAddress {
        self.proposer
    }

    /// 验证者列表中的索引列表，表示紧邻此前若干 round 中未成功产块的连续 proposer。
    pub fn failed_proposer_indices(&self) -> &Vec<u64> {
        &self.failed_proposer_indices
    }

    pub fn proposed_time(&self) -> u64 {
        self.timestamp
    }

    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes(bytes).map_err(Into::into)
    }

    pub fn new(
        hash: AccountAddress,
        epoch: u64,
        round: u64,
        height: u64,
        previous_block_votes_bitvec: Vec<u8>,
        proposer: AccountAddress,
        failed_proposer_indices: Vec<u64>,
        timestamp: u64,
    ) -> Self {
        Self {
            hash,
            epoch,
            round,
            height,
            previous_block_votes_bitvec,
            proposer,
            failed_proposer_indices,
            timestamp,
        }
    }
}

impl MoveStructType for NewBlockEvent {
    const MODULE_NAME: &'static IdentStr = ident_str!("block");
    const STRUCT_NAME: &'static IdentStr = ident_str!("NewBlockEvent");
}

pub fn new_block_event_key() -> EventKey {
    EventKey::new(3, CORE_CODE_ADDRESS)
}

/// 表示 block 模块 `BlockResource` 资源。
///
/// 必须与 `block.move` 中的 BlockResource Move 结构保持同步。
#[derive(Deserialize, Serialize)]
pub struct BlockResource {
    height: u64,
    epoch_interval: u64,
    new_block_events: EventHandle,
    update_epoch_interval_events: EventHandle,
}

impl BlockResource {
    pub fn new_block_events(&self) -> &EventHandle {
        &self.new_block_events
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn epoch_interval(&self) -> u64 {
        self.epoch_interval
    }
}

impl MoveStructType for BlockResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("block");
    const STRUCT_NAME: &'static IdentStr = ident_str!("BlockResource");
}

impl MoveResource for BlockResource {}
