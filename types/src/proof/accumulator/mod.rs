// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 与 storage 使用方式相近的内存 Merkle Accumulator 实现。
//!
//! 该 accumulator 只保存树的一小部分：对任意已满子树只保存 root，同时只保存 frozen 节点。
//! 因此该结构最多保存 `Log(n)` 个节点，其中 `n` 是树中 leaf 总数。
//!
//! accumulator 构造后不可变。追加新 leaf 会得到新的 accumulator 实例，旧实例保持不变。

#[cfg(test)]
mod accumulator_test;

#[cfg(any(test, feature = "fuzzing"))]
pub mod mock;

use super::MerkleTreeInternalNode;
use crate::proof::definition::{LeafCount, MAX_ACCUMULATOR_LEAVES};
use anyhow::{ensure, format_err, Result};
use aptos_crypto::{
    hash::{
        CryptoHash, CryptoHasher, EventAccumulatorHasher, TransactionAccumulatorHasher,
        ACCUMULATOR_PLACEHOLDER_HASH,
    },
    HashValue,
};
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;

/// 内存 Merkle Accumulator。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InMemoryAccumulator<H> {
    /// 当前 accumulator 中所有 full subtree 的 root，从左到右排列。
    ///
    /// 例如下方 accumulator 中，该向量会包含分别对应 `X` 和 `e` 的两个哈希。
    /// ```text
    ///                 root
    ///                /    \
    ///              /        \
    ///            /            \
    ///           X              o
    ///         /   \           / \
    ///        /     \         /   \
    ///       o       o       o     placeholder
    ///      / \     / \     / \
    ///     a   b   c   d   e   placeholder
    /// ```
    pub frozen_subtree_roots: Vec<HashValue>,

    /// accumulator 中 leaf 总数。
    pub num_leaves: LeafCount,

    /// accumulator 的 root hash。
    pub root_hash: HashValue,

    phantom: PhantomData<H>,
}

impl<H> InMemoryAccumulator<H>
where
    H: CryptoHasher,
{
    /// 使用既有 frozen subtree root 构造 accumulator。
    ///
    /// 若 frozen subtree root 数量与 leaf 数不匹配，则返回错误。
    pub fn new(frozen_subtree_roots: Vec<HashValue>, num_leaves: LeafCount) -> Result<Self> {
        ensure!(
            frozen_subtree_roots.len() == num_leaves.count_ones() as usize,
            "The number of frozen subtrees does not match the number of leaves. \
             frozen_subtree_roots.len(): {}. num_leaves: {}.",
            frozen_subtree_roots.len(),
            num_leaves,
        );

        let root_hash = Self::compute_root_hash(&frozen_subtree_roots, num_leaves);

        Ok(Self {
            frozen_subtree_roots,
            num_leaves,
            root_hash,
            phantom: PhantomData,
        })
    }

    pub fn new_empty() -> Self {
        Self::new_empty_with_root_hash(*ACCUMULATOR_PLACEHOLDER_HASH)
    }

    pub fn new_empty_with_root_hash(root_hash: HashValue) -> Self {
        Self {
            frozen_subtree_roots: Vec::new(),
            num_leaves: 0,
            root_hash,
            phantom: PhantomData,
        }
    }

    /// 使用给定 leaf 构造新的 accumulator。
    pub fn from_leaves(leaves: &[HashValue]) -> Self {
        Self::default().append(leaves)
    }

    /// 向既有 accumulator 追加一组新 leaf。
    ///
    /// accumulator 不可变，因此原实例保持不变，函数返回表示追加结果的新实例。
    pub fn append(&self, leaves: &[HashValue]) -> Self {
        let mut frozen_subtree_roots = self.frozen_subtree_roots.clone();
        let mut num_leaves = self.num_leaves;
        for leaf in leaves {
            Self::append_one(&mut frozen_subtree_roots, num_leaves, *leaf);
            num_leaves += 1;
        }

        Self::new(frozen_subtree_roots, num_leaves).expect(
            "Appending leaves to a valid accumulator should create another valid accumulator.",
        )
    }

    /// 追加单个 leaf。
    ///
    /// 该操作会更新 `frozen_subtree_roots`，保存新的 frozen root；若旧 root 已成为更大 frozen subtree
    /// 的一部分，则将其移除。
    fn append_one(
        frozen_subtree_roots: &mut Vec<HashValue>,
        num_existing_leaves: LeafCount,
        leaf: HashValue,
    ) {
        // 例如 accumulator 原本有 N = 7 个 leaf。追加 leaf 等价于对 N 加一：
        // 0b0111 + 1 = 0b1000。每次向左进位时，都合并最右两个子树并计算父节点。
        // ```text
        //       A
        //     /   \
        //    /     \
        //   o       o       B
        //  / \     / \     / \
        // o   o   o   o   o   o   o
        // ```

        // 先直接追加 leaf。
        frozen_subtree_roots.push(leaf);

        // 然后把最后两个子树合并为一个。如果 `num_existing_leaves` 有 N 个尾随 1，进位会发生 N 次。
        let num_trailing_ones = (!num_existing_leaves).trailing_zeros();

        for _i in 0..num_trailing_ones {
            let right_hash = frozen_subtree_roots.pop().expect("Invalid accumulator.");
            let left_hash = frozen_subtree_roots.pop().expect("Invalid accumulator.");
            let parent_hash = MerkleTreeInternalNode::<H>::new(left_hash, right_hash).hash();
            frozen_subtree_roots.push(parent_hash);
        }
    }

    /// 向既有 accumulator 追加一组新子树。
    ///
    /// 该方法类似 [`append`](InMemoryAccumulator::append)，但调用方不知道新 leaf 本身，只知道由
    /// `subtrees` 表示的子树根。下面示例中 accumulator 当前有 10 个 leaf，并标出了 frozen subtree
    /// roots 和新子树：`subtrees[0]` 表示新 leaf `A`、`B`，`subtrees[1]` 表示 `C`、`D`、`E`、`F`，
    /// `subtrees[2]` 表示 `G`、`H`、`I`、`J`，`subtrees[3]` 表示一个新 leaf `K`。
    ///
    /// ```text
    ///                                                                           new_root
    ///                                                                         /          \
    ///                                                                       /              \
    ///                                                                     /                  \
    ///                                                                   /                      \
    ///                                                                 /                          \
    ///                                                               /                              \
    ///                                                             /                                  \
    ///                                                           /                                      \
    ///                                                         /                                          \
    ///                                                       /                                              \
    ///                                                     /                                                  \
    ///                                                   /                                                      \
    ///                                                 /                                                          \
    ///                                         old_root                                                            o
    ///                                        /        \                                                          / \
    ///                                      /            \                                                       /   placeholder
    ///                                    /                \                                                    /
    ///                                  /                    \                                                 /
    ///                                /                        \                                              /
    ///                              /                            \                                           o
    ///                            /                                \                                        / \
    ///                          /                                    \                                     /    \
    ///                        /                                       o                                  /        \
    /// frozen_subtree_roots[0]                                      /   \                              /            \
    ///                    /   \                                    /     \                           /                \
    ///                   /     \                                  /       \                        /                    \
    ///                  o       o                                o         subtrees[1]  subtrees[2]                     o
    ///                 / \     / \                              / \                / \          / \                    / \
    ///                o   o   o   o      frozen_subtree_roots[1]   subtrees[0]    o   o        o   o                  o   placeholder
    ///               / \ / \ / \ / \                         / \           / \   / \ / \      / \ / \                / \
    ///               o o o o o o o o                         o o           A B   C D E F      G H I J  K (subtrees[3]) placeholder
    /// ```
    pub fn append_subtrees(
        &self,
        subtrees: &[HashValue],
        num_new_leaves: LeafCount,
    ) -> Result<Self> {
        ensure!(
            num_new_leaves <= MAX_ACCUMULATOR_LEAVES - self.num_leaves,
            "Too many new leaves. self.num_leaves: {}. num_new_leaves: {}.",
            self.num_leaves,
            num_new_leaves,
        );

        if self.num_leaves == 0 {
            return Self::new(subtrees.to_vec(), num_new_leaves);
        }

        let mut current_subtree_roots = self.frozen_subtree_roots.clone();
        let mut current_num_leaves = self.num_leaves;
        let mut remaining_new_leaves = num_new_leaves;
        let mut subtree_iter = subtrees.iter();

        // 判断是否要把新子树与最右 frozen subtree 合并。为此，新子树需要表示
        // `rightmost_frozen_subtree_size` 个 leaf，因此剩余新 leaf 至少要有这么多。
        let mut rightmost_frozen_subtree_size = 1 << current_num_leaves.trailing_zeros();
        while remaining_new_leaves >= rightmost_frozen_subtree_size {
            // 最右 frozen subtree 大小为 X，与新子树合并后得到大小为 2X 的子树。
            // 如果原本已经有大小为 2X 的 frozen subtree，还需要继续进位合并。
            let mut mask = rightmost_frozen_subtree_size;
            let mut current_hash = *subtree_iter
                .next()
                .ok_or_else(|| format_err!("Too few subtrees."))?;
            while current_num_leaves & mask != 0 {
                let left_hash = current_subtree_roots
                    .pop()
                    .expect("This frozen subtree must exist.");
                current_hash = MerkleTreeInternalNode::<H>::new(left_hash, current_hash).hash();
                mask <<= 1;
            }
            current_subtree_roots.push(current_hash);

            current_num_leaves += rightmost_frozen_subtree_size;
            remaining_new_leaves -= rightmost_frozen_subtree_size;
            rightmost_frozen_subtree_size = mask;
        }

        // 此时所有新子树都小于最右 frozen subtree，直接全部追加即可。
        // 若新子树数量与新 leaf 数实际不匹配，下面的 `Self::new` 会返回错误。
        current_num_leaves += remaining_new_leaves;
        current_subtree_roots.extend(subtree_iter);

        Self::new(current_subtree_roots, current_num_leaves)
    }

    /// 返回 accumulator root hash。
    pub fn root_hash(&self) -> HashValue {
        self.root_hash
    }

    pub fn version(&self) -> u64 {
        if self.num_leaves() == 0 {
            0
        } else {
            self.num_leaves() - 1
        }
    }

    /// 根据 frozen subtree roots 和 leaf 数计算 accumulator root hash。
    fn compute_root_hash(frozen_subtree_roots: &[HashValue], num_leaves: LeafCount) -> HashValue {
        match frozen_subtree_roots.len() {
            0 => return *ACCUMULATOR_PLACEHOLDER_HASH,
            1 => return frozen_subtree_roots[0],
            _ => (),
        }

        // 尾随 0 不影响结果，因为最低 frozen subtree 以下内容已经由子树 root 表示。
        let mut bitmap = num_leaves >> num_leaves.trailing_zeros();
        let mut current_hash = *ACCUMULATOR_PLACEHOLDER_HASH;
        let mut frozen_subtree_iter = frozen_subtree_roots.iter().rev();

        while bitmap > 0 {
            current_hash = if bitmap & 1 != 0 {
                MerkleTreeInternalNode::<H>::new(
                    *frozen_subtree_iter
                        .next()
                        .expect("This frozen subtree should exist."),
                    current_hash,
                )
            } else {
                MerkleTreeInternalNode::<H>::new(current_hash, *ACCUMULATOR_PLACEHOLDER_HASH)
            }
            .hash();
            bitmap >>= 1;
        }

        current_hash
    }

    /// 返回该 accumulator 中的 frozen subtree roots。
    pub fn frozen_subtree_roots(&self) -> &Vec<HashValue> {
        &self.frozen_subtree_roots
    }

    /// 返回 accumulator 中 leaf 总数。
    pub fn num_leaves(&self) -> LeafCount {
        self.num_leaves
    }

    /// 若 accumulator 为空且没有 leaf，则返回 true。
    pub fn is_empty(&self) -> bool {
        self.num_leaves == 0
    }
}

// 由于 `PhantomData`，`#[derive(..)]` 在这里无法按需工作。
impl<H> std::cmp::Eq for InMemoryAccumulator<H> {}
impl<H> std::cmp::PartialEq for InMemoryAccumulator<H> {
    fn eq(&self, other: &Self) -> bool {
        self.num_leaves == other.num_leaves
            && self.root_hash == other.root_hash
            && self.frozen_subtree_roots == other.frozen_subtree_roots
    }
}

impl<H> Default for InMemoryAccumulator<H>
where
    H: CryptoHasher,
{
    fn default() -> Self {
        Self::new(vec![], 0).expect("Constructing empty accumulator should work.")
    }
}

pub type InMemoryTransactionAccumulator = InMemoryAccumulator<TransactionAccumulatorHasher>;

pub type InMemoryEventAccumulator = InMemoryAccumulator<EventAccumulatorHasher>;
