// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识区块到 randomness 元数据的转换。
//! 该模块只提取 epoch、round、block id 和 timestamp 作为随机数协议的上下文，
//! 不生成随机数，也不改变区块排序或提交证明。

use crate::block::Block;
use aptos_types::randomness::FullRandMetadata;

impl From<&Block> for FullRandMetadata {
    fn from(block: &Block) -> Self {
        Self::new(
            block.epoch(),
            block.round(),
            block.id(),
            block.timestamp_usecs(),
        )
    }
}
