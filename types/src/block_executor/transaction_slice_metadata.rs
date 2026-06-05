// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 交易切片来源元数据。
//!
//! block execution、state sync chunk replay 和测试路径对 checkpoint 追加位置、
//! 连续性判断和版本范围的解释不同。该类型把这些边界显式传给 block executor。

use crate::transaction::Version;
use aptos_crypto::HashValue;

/// 标识传给 block executor 的交易切片类型。
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransactionSliceMetadata {
    /// block execution：包含已执行的 parent block 和即将执行的 child block。
    Block { parent: HashValue, child: HashValue },
    /// chunk execution，例如 state sync 或 replay。`begin` 包含在内，`end` 不包含。
    Chunk { begin: Version, end: Version },
    /// 交易来源未知，例如测试路径。
    Unknown,
}

impl TransactionSliceMetadata {
    pub fn unknown() -> Self {
        Self::Unknown
    }

    pub fn block(parent: HashValue, child: HashValue) -> Self {
        Self::Block { parent, child }
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn block_from_u64(parent: u64, child: u64) -> Self {
        Self::Block {
            parent: HashValue::from_u64(parent),
            child: HashValue::from_u64(child),
        }
    }

    pub fn chunk(begin: Version, end: Version) -> Self {
        debug_assert!(
            begin < end,
            "Chunk must have non-negative size, but it has: {}-{}",
            begin,
            end
        );
        Self::Chunk { begin, end }
    }

    /// 返回需要追加 state checkpoint 的 block hash，即当前
    /// [TransactionSliceMetadata::Block] 的 child hash。其他变体返回 [None]。
    pub fn append_state_checkpoint_to_block(&self) -> Option<HashValue> {
        use TransactionSliceMetadata::*;

        match self {
            Unknown => None,
            Block { child, .. } => Some(*child),
            Chunk { .. } => None,
        }
    }

    /// 判断当前交易切片是否紧接在前一个切片之后：
    /// 1. 二者都是 [TransactionSliceMetadata::Block]，且前一个 child 等于当前 parent；
    /// 2. 二者都是 [TransactionSliceMetadata::Chunk]，且前一个 end version 等于当前 begin version。
    pub fn is_immediately_after(&self, previous: &TransactionSliceMetadata) -> bool {
        use TransactionSliceMetadata::*;

        match (previous, self) {
            (Unknown, Unknown)
            | (Unknown, Block { .. })
            | (Unknown, Chunk { .. })
            | (Block { .. }, Unknown)
            | (Block { .. }, Chunk { .. })
            | (Chunk { .. }, Unknown)
            | (Chunk { .. }, Block { .. }) => false,
            (Block { child, .. }, Block { parent, .. }) => parent == child,
            (Chunk { end, .. }, Chunk { begin, .. }) => begin == end,
        }
    }

    /// 若为 [TransactionSliceMetadata::Chunk]，返回首个交易版本；其他变体返回 [None]。
    pub fn begin_version(&self) -> Option<Version> {
        if let TransactionSliceMetadata::Chunk { begin, .. } = self {
            return Some(*begin);
        }
        None
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use claims::assert_none;

    #[test]
    fn test_append_state_checkpoint_to_block() {
        assert_none!(TransactionSliceMetadata::unknown().append_state_checkpoint_to_block());
        assert_none!(TransactionSliceMetadata::chunk(1, 2).append_state_checkpoint_to_block());

        let metadata = TransactionSliceMetadata::block_from_u64(2, 3);
        assert_eq!(
            metadata.append_state_checkpoint_to_block(),
            Some(HashValue::from_u64(3))
        );
    }

    #[test]
    fn test_is_immediately_after() {
        let is_immediately_after = [
            (
                TransactionSliceMetadata::block_from_u64(2, 3),
                TransactionSliceMetadata::block_from_u64(3, 4),
            ),
            (
                TransactionSliceMetadata::chunk(0, 1),
                TransactionSliceMetadata::chunk(1, 2),
            ),
        ];

        for (fst, snd) in is_immediately_after {
            assert!(snd.is_immediately_after(&fst));
        }
    }

    #[test]
    fn test_is_not_immediately_after() {
        let is_not_immediately_after = [
            (
                TransactionSliceMetadata::unknown(),
                TransactionSliceMetadata::unknown(),
            ),
            (
                TransactionSliceMetadata::unknown(),
                TransactionSliceMetadata::block_from_u64(3, 4),
            ),
            (
                TransactionSliceMetadata::unknown(),
                TransactionSliceMetadata::chunk(3, 4),
            ),
            (
                TransactionSliceMetadata::block_from_u64(0, 1),
                TransactionSliceMetadata::unknown(),
            ),
            (
                TransactionSliceMetadata::block_from_u64(1, 2),
                TransactionSliceMetadata::block_from_u64(0, 1),
            ),
            (
                TransactionSliceMetadata::block_from_u64(1, 2),
                TransactionSliceMetadata::block_from_u64(1, 2),
            ),
            (
                TransactionSliceMetadata::block_from_u64(0, 1),
                TransactionSliceMetadata::chunk(2, 3),
            ),
            (
                TransactionSliceMetadata::chunk(0, 1),
                TransactionSliceMetadata::unknown(),
            ),
            (
                TransactionSliceMetadata::chunk(0, 1),
                TransactionSliceMetadata::block_from_u64(1, 2),
            ),
            (
                TransactionSliceMetadata::chunk(1, 2),
                TransactionSliceMetadata::chunk(0, 1),
            ),
            (
                TransactionSliceMetadata::chunk(1, 2),
                TransactionSliceMetadata::chunk(1, 2),
            ),
        ];

        for (fst, snd) in is_not_immediately_after {
            assert!(!snd.is_immediately_after(&fst));
        }
    }
}
