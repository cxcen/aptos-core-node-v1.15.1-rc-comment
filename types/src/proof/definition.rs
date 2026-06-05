// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 各类 Merkle/accumulator 证明的数据结构和验证逻辑。
//!
//! 这些 proof 对象只携带哈希路径材料；验证时的信任根来自调用方提供且已信任的 root hash、
//! `LedgerInfo` 或本地 accumulator summary。

use super::{
    accumulator::InMemoryAccumulator, position::Position, verify_transaction_info,
    MerkleTreeInternalNode, SparseMerkleInternalNode, SparseMerkleLeafNode,
};
use crate::{
    ledger_info::LedgerInfo,
    proof::accumulator::InMemoryTransactionAccumulator,
    transaction::{TransactionInfo, Version},
};
use anyhow::{bail, ensure, format_err, Context, Result};
#[cfg(any(test, feature = "fuzzing"))]
use aptos_crypto::hash::TestOnlyHasher;
use aptos_crypto::{
    hash::{
        CryptoHash, CryptoHasher, EventAccumulatorHasher, TransactionAccumulatorHasher,
        SPARSE_MERKLE_PLACEHOLDER_HASH,
    },
    HashValue,
};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{any::type_name, marker::PhantomData};

/// 在给定可信 accumulator root hash 的前提下认证单个元素的证明。
///
/// 例如 `LedgerInfoToTransactionInfoProof` 和 `TransactionInfoToEventProof` 都可基于该结构构造。
#[derive(Clone, Serialize, Deserialize)]
pub struct AccumulatorProof<H> {
    /// 证明中的所有 sibling，包括默认 sibling。
    ///
    /// 顺序为从底层到根。
    siblings: Vec<HashValue>,

    phantom: PhantomData<H>,
}

/// 叶子只能占用树中一半编号空间，因此叶子编号不能占满整个整数宽度。
///
/// 对 64-bit 编号，最大证明深度限制为 63。
pub type LeafCount = u64;
pub const MAX_ACCUMULATOR_PROOF_DEPTH: usize = 63;
pub const MAX_ACCUMULATOR_LEAVES: LeafCount = 1 << MAX_ACCUMULATOR_PROOF_DEPTH;

impl<H> AccumulatorProof<H>
where
    H: CryptoHasher,
{
    /// 使用 sibling 列表构造 `AccumulatorProof`。
    pub fn new(siblings: Vec<HashValue>) -> Self {
        AccumulatorProof {
            siblings,
            phantom: PhantomData,
        }
    }

    /// 返回该证明中的 sibling 列表。
    pub fn siblings(&self) -> &[HashValue] {
        &self.siblings
    }

    /// 验证哈希为 `element_hash`、索引为 `element_index` 的元素是否存在于指定 accumulator 中。
    ///
    /// `expected_root_hash` 必须来自调用方已信任的根。
    pub fn verify(
        &self,
        expected_root_hash: HashValue,
        element_hash: HashValue,
        element_index: u64,
    ) -> Result<()> {
        ensure!(
            self.siblings.len() <= MAX_ACCUMULATOR_PROOF_DEPTH,
            "Accumulator proof has more than {} ({}) siblings.",
            MAX_ACCUMULATOR_PROOF_DEPTH,
            self.siblings.len()
        );

        let actual_root_hash = self
            .siblings
            .iter()
            .fold(
                (element_hash, element_index),
                // `index` 表示元素祖先在当前层的索引。
                |(hash, index), sibling_hash| {
                    (
                        if index % 2 == 0 {
                            // 当前节点是左子节点。
                            MerkleTreeInternalNode::<H>::new(hash, *sibling_hash).hash()
                        } else {
                            // 当前节点是右子节点。
                            MerkleTreeInternalNode::<H>::new(*sibling_hash, hash).hash()
                        },
                        // 父节点在其所在层的索引。
                        index / 2,
                    )
                },
            )
            .0;
        ensure!(
            actual_root_hash == expected_root_hash,
            "{}: Root hashes do not match. Actual root hash: {:x}. Expected root hash: {:x}.",
            type_name::<Self>(),
            actual_root_hash,
            expected_root_hash
        );

        Ok(())
    }
}

impl<H> std::fmt::Debug for AccumulatorProof<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AccumulatorProof {{ siblings: {:?} }}", self.siblings)
    }
}

impl<H> PartialEq for AccumulatorProof<H> {
    fn eq(&self, other: &Self) -> bool {
        self.siblings == other.siblings
    }
}

impl<H> Eq for AccumulatorProof<H> {}

pub type TransactionAccumulatorProof = AccumulatorProof<TransactionAccumulatorHasher>;
pub type EventAccumulatorProof = AccumulatorProof<EventAccumulatorHasher>;
#[cfg(any(test, feature = "fuzzing"))]
pub type TestAccumulatorProof = AccumulatorProof<TestOnlyHasher>;

/// 在给定可信 Sparse Merkle Tree root hash 的前提下认证元素存在或不存在的证明。
///
/// 例如 `TransactionInfoToAccountProof` 可基于该结构构造。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SparseMerkleProof {
    /// 用于认证给定 leaf 是否存在。
    ///
    /// - 若为 `Some(leaf_node)`：
    ///   - 如果 `leaf_node.key` 等于请求 key，则这是 inclusion proof，且 `leaf_node.value_hash`
    ///     等于对应状态值的哈希。
    ///   - 否则这是 non-inclusion proof，`leaf_node.key` 是该子树中唯一存在的 key，
    ///     `leaf_node.value_hash` 是对应状态值哈希。
    /// - 若为 `None`，也是 non-inclusion proof，表示该子树为空。
    leaf: Option<SparseMerkleLeafNode>,

    /// 证明中的所有 sibling，包括默认 sibling。
    ///
    /// 顺序为从根到底层。
    siblings: Vec<HashValue>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NodeInProof {
    Leaf(SparseMerkleLeafNode),
    Other(HashValue),
}

impl From<HashValue> for NodeInProof {
    fn from(hash: HashValue) -> Self {
        Self::Other(hash)
    }
}

impl From<SparseMerkleLeafNode> for NodeInProof {
    fn from(leaf: SparseMerkleLeafNode) -> Self {
        Self::Leaf(leaf)
    }
}

impl NodeInProof {
    pub fn hash(&self) -> HashValue {
        match self {
            Self::Leaf(leaf) => leaf.hash(),
            Self::Other(hash) => *hash,
        }
    }
}

/// `SparseMerkleProof` 的扩展形态。
///
/// 与基础证明的区别是 leaf sibling 会显式携带 `SparseMerkleLeafNode`，而不是只携带哈希。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SparseMerkleProofExt {
    leaf: Option<SparseMerkleLeafNode>,
    /// 证明中的所有 sibling，包括默认 sibling；顺序为从根到底层。
    siblings: Vec<NodeInProof>,
    /// 子树根深度；非 0 时表示 partial proof。
    root_depth: usize,
}

impl SparseMerkleProofExt {
    /// 使用 leaf 和 sibling 节点列表构造 `SparseMerkleProofExt`。
    pub fn new(leaf: Option<SparseMerkleLeafNode>, siblings: Vec<NodeInProof>) -> Self {
        Self {
            leaf,
            siblings,
            root_depth: 0,
        }
    }

    pub fn new_empty() -> Self {
        Self::new(None, vec![])
    }

    pub fn new_partial(
        leaf: Option<SparseMerkleLeafNode>,
        siblings: Vec<NodeInProof>,
        root_depth: usize,
    ) -> Self {
        Self {
            leaf,
            siblings,
            root_depth,
        }
    }

    /// 返回该证明中的 leaf 节点。
    pub fn leaf(&self) -> Option<SparseMerkleLeafNode> {
        self.leaf
    }

    pub fn sibling_at_depth(&self, depth: usize) -> Result<&NodeInProof> {
        ensure!(
            depth > self.root_depth() && depth <= self.bottom_depth(),
            "Proof between depth {} and {} does not cover depth {}",
            self.root_depth(),
            self.bottom_depth(),
            depth,
        );
        Ok(&self.siblings[depth - self.root_depth() - 1])
    }

    /// 返回 leaf 深度；若 leaf 为 `None`，则返回证明该 leaf 不存在的位置深度。
    pub fn bottom_depth(&self) -> usize {
        self.root_depth + self.siblings.len()
    }

    /// 返回该证明覆盖的子树根深度。
    ///
    /// 对 partial proof，有 `self.root_depth() + self.siblings.len() == self.bottom_depth()`。
    pub fn root_depth(&self) -> usize {
        self.root_depth
    }

    pub fn verify<V: CryptoHash>(
        &self,
        expected_root_hash: HashValue,
        element_key: HashValue,
        element_value: Option<&V>,
    ) -> Result<()> {
        self.verify_by_hash(
            expected_root_hash,
            element_key,
            element_value.map(|v| v.hash()),
        )
    }

    pub fn verify_by_hash(
        &self,
        expected_root_hash: HashValue,
        element_key: HashValue,
        element_hash: Option<HashValue>,
    ) -> Result<()> {
        SparseMerkleProof::from(self.clone()).verify_by_hash_partial(
            expected_root_hash,
            element_key,
            element_hash,
            self.root_depth(),
        )
    }
}

impl From<SparseMerkleProofExt> for SparseMerkleProof {
    fn from(proof_ext: SparseMerkleProofExt) -> Self {
        Self::new(
            proof_ext.leaf,
            proof_ext
                .siblings
                .into_iter()
                .map(|node| node.hash())
                .collect(),
        )
    }
}

impl SparseMerkleProof {
    /// 使用 leaf 和 sibling 列表构造 `SparseMerkleProof`。
    pub fn new(leaf: Option<SparseMerkleLeafNode>, siblings: Vec<HashValue>) -> Self {
        SparseMerkleProof { leaf, siblings }
    }

    /// 返回该证明中的 leaf 节点。
    pub fn leaf(&self) -> Option<SparseMerkleLeafNode> {
        self.leaf
    }

    /// 返回该证明中的 sibling 列表。
    pub fn siblings(&self) -> &[HashValue] {
        &self.siblings
    }

    pub fn verify<V: CryptoHash>(
        &self,
        expected_root_hash: HashValue,
        element_key: HashValue,
        element_value: Option<&V>,
    ) -> Result<()> {
        self.verify_by_hash(
            expected_root_hash,
            element_key,
            element_value.map(|v| v.hash()),
        )
    }

    /// 根据 `element_hash` 验证 inclusion 或 non-inclusion。
    ///
    /// 若 `element_hash` 存在，则验证 key 为 `element_key`、值哈希为 `element_hash` 的元素存在；
    /// 否则验证该证明是合法的 non-inclusion proof，说明该 key 不在树中。
    pub fn verify_by_hash(
        &self,
        expected_root_hash: HashValue,
        element_key: HashValue,
        element_hash: Option<HashValue>,
    ) -> Result<()> {
        self.verify_by_hash_partial(expected_root_hash, element_key, element_hash, 0)
    }

    pub fn verify_by_hash_partial(
        &self,
        expected_root_hash: HashValue,
        element_key: HashValue,
        element_hash: Option<HashValue>,
        root_depth: usize,
    ) -> Result<()> {
        ensure!(
            self.siblings.len() + root_depth <= HashValue::LENGTH_IN_BITS,
            "Sparse Merkle Tree proof has more than {} ({} + {}) siblings.",
            HashValue::LENGTH_IN_BITS,
            root_depth,
            self.siblings.len(),
        );

        match (element_hash, self.leaf) {
            (Some(hash), Some(leaf)) => {
                // inclusion proof：证明中的 key 和 value hash 必须匹配输入，
                // `siblings` 负责证明从 leaf 到 root 的路径。
                ensure!(
                    element_key == leaf.key,
                    "Keys do not match. Key in proof: {:x}. Expected key: {:x}. \
                     Element hash: {:x}. Value hash in proof {:x}",
                    leaf.key,
                    element_key,
                    hash,
                    leaf.value_hash
                );
                ensure!(
                    hash == leaf.value_hash,
                    "Value hashes do not match for key {:x}. Value hash in proof: {:x}. \
                     Expected value hash: {:x}. ",
                    element_key,
                    leaf.value_hash,
                    hash
                );
            },
            (Some(hash), None) => {
                bail!(
                    "Expected inclusion proof, value hash: {:x}. Found non-inclusion proof.",
                    hash
                )
            },
            (None, Some(leaf)) => {
                // non-inclusion proof：如果插入 `element_key`，它会把证明中现有 leaf
                // 分裂成分支；`siblings` 证明该现有 leaf 到 root 的路径。
                ensure!(
                    element_key != leaf.key,
                    "Expected non-inclusion proof, but key exists in proof. \
                     Key: {:x}. Key in proof: {:x}.",
                    element_key,
                    leaf.key,
                );
                ensure!(
                    element_key.common_prefix_bits_len(leaf.key)
                        >= root_depth + self.siblings.len(),
                    "Key would not have ended up in the subtree where the provided key in proof \
                     is the only existing key, if it existed. So this is not a valid \
                     non-inclusion proof. Key: {:x}. Key in proof: {:x}.",
                    element_key,
                    leaf.key
                );
            },
            (None, None) => {
                // non-inclusion proof：如果插入 `element_key`，它会落到当前空位置；
                // `siblings` 证明该空位置到 root 的路径。
            },
        }

        let current_hash = self
            .leaf
            .map_or(*SPARSE_MERKLE_PLACEHOLDER_HASH, |leaf| leaf.hash());
        let actual_root_hash = self
            .siblings
            .iter()
            .rev()
            .zip(
                element_key
                    .iter_bits()
                    .rev()
                    .skip(HashValue::LENGTH_IN_BITS - self.siblings.len() - root_depth),
            )
            .fold(current_hash, |hash, (sibling_hash, bit)| {
                if bit {
                    SparseMerkleInternalNode::new(*sibling_hash, hash).hash()
                } else {
                    SparseMerkleInternalNode::new(hash, *sibling_hash).hash()
                }
            });
        ensure!(
            actual_root_hash == expected_root_hash,
            "{}: Root hashes do not match. Actual root hash: {:x}. Expected root hash: {:x}.",
            type_name::<Self>(),
            actual_root_hash,
            expected_root_hash,
        );

        Ok(())
    }
}

/// 核心 `TransactionInfo` accumulator 的内存摘要。
///
/// 它只保存最大 frozen subtree 根，而不是保存所有 leaf 和内部节点。轻客户端/轻节点用该类型保存
/// 当前已验证的交易 accumulator 视图；验证状态证明时，客户端可用
/// [`AccumulatorConsistencyProof`] 将可信视图推进到更新状态。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionAccumulatorSummary(pub InMemoryTransactionAccumulator);

impl TransactionAccumulatorSummary {
    pub fn new(accumulator: InMemoryTransactionAccumulator) -> Result<Self> {
        ensure!(
            !accumulator.is_empty(),
            "empty accumulator: we can't verify consistency proofs from an empty accumulator",
        );
        Ok(Self(accumulator))
    }

    pub fn version(&self) -> Version {
        self.0.version()
    }

    pub fn root_hash(&self) -> HashValue {
        self.0.root_hash()
    }

    /// 验证该 accumulator summary 与给定 [`LedgerInfo`] 一致。
    ///
    /// 一致意味着二者版本相同，且交易 accumulator root hash 相同。
    pub fn verify_consistency(&self, ledger_info: &LedgerInfo) -> Result<()> {
        ensure!(
            ledger_info.version() == self.version(),
            "ledger info and accumulator must be at the same version: \
             ledger info version={}, accumulator version={}",
            ledger_info.version(),
            self.version(),
        );
        ensure!(
            ledger_info.transaction_accumulator_hash() == self.root_hash(),
            "ledger info root hash and accumulator root hash must match: \
             ledger info root hash={}, accumulator root hash={}",
            ledger_info.transaction_accumulator_hash(),
            self.root_hash(),
        );
        Ok(())
    }

    /// 尝试使用从 pre-genesis 开始的一致性证明构造 accumulator summary。
    pub fn try_from_genesis_proof(
        genesis_proof: AccumulatorConsistencyProof,
        target_version: Version,
    ) -> Result<Self> {
        let num_txns = target_version.saturating_add(1);
        Ok(Self(InMemoryAccumulator::new(
            genesis_proof.into_subtrees(),
            num_txns,
        )?))
    }

    /// 尝试用从当前版本开始的一致性证明扩展现有 accumulator summary。
    ///
    /// 扩展后会验证新 summary 是否与目标 [`LedgerInfo`] 一致。
    pub fn try_extend_with_proof(
        &self,
        consistency_proof: &AccumulatorConsistencyProof,
        target_li: &LedgerInfo,
    ) -> Result<Self> {
        ensure!(
            target_li.version() >= self.0.version(),
            "target ledger info version ({}) must be newer than our current accumulator \
             summary version ({})",
            target_li.version(),
            self.0.version(),
        );
        let num_new_txns = target_li.version() - self.0.version();
        let new_accumulator = Self(
            self.0
                .append_subtrees(consistency_proof.subtrees(), num_new_txns)?,
        );
        new_accumulator
            .verify_consistency(target_li)
            .context("accumulator is not consistent with the target ledger info after applying consistency proof")?;
        Ok(new_accumulator)
    }
}

/// 用于证明两个 Merkle accumulator 一致的证明。
///
/// “一致”表示较大的 accumulator 可由较小的 accumulator 追加若干 leaf 得到。例如客户端已知版本
/// 10 的账本根 `old_root`（可能来自 waypoint），服务端要证明版本 `N` 的新账本由旧账本演化而来，
/// 可以提供代表新增 leaf 的子树。客户端若能通过追加这些子树得到新根，就能确认两个 accumulator
/// 在哈希结构上连续。
///
/// 详见 [`crate::proof::accumulator::InMemoryAccumulator::append_subtrees`]。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AccumulatorConsistencyProof {
    /// 表示新增 leaf 的子树根。
    subtrees: Vec<HashValue>,
}

impl AccumulatorConsistencyProof {
    /// 使用给定子树根构造 `AccumulatorConsistencyProof`。
    pub fn new(subtrees: Vec<HashValue>) -> Self {
        Self { subtrees }
    }

    pub fn is_empty(&self) -> bool {
        self.subtrees.is_empty()
    }

    /// 返回新增 leaf 对应的子树根。
    pub fn subtrees(&self) -> &[HashValue] {
        &self.subtrees
    }

    pub fn into_subtrees(self) -> Vec<HashValue> {
        self.subtrees
    }
}

/// 用于认证一段连续 leaf 的 accumulator 范围证明。
///
/// 它类似 `AccumulatorProof`，但认证的是范围。如下 accumulator：
///
/// ```text
///                 root
///                /     \
///              /         \
///            /             \
///           o               o
///         /   \           /   \
///        /     \         /     \
///       X       o       o       Y
///      / \     / \     / \     / \
///     o   o   a   b   c   Z   o   o
/// ```
///
/// 若要证明 `[a, b, c]` 存在于 accumulator 中，证明需要左侧的 `X` 以及右侧的 `Y`、`Z`。
#[derive(Clone, Deserialize, Serialize)]
pub struct AccumulatorRangeProof<H> {
    /// 从第一个 leaf 到 root 路径左侧的 sibling；顺序为从底层到根。
    left_siblings: Vec<HashValue>,

    /// 从最后一个 leaf 到 root 路径右侧的 sibling；顺序为从底层到根。
    right_siblings: Vec<HashValue>,

    phantom: PhantomData<H>,
}

impl<H> AccumulatorRangeProof<H>
where
    H: CryptoHasher,
{
    /// 使用左右 sibling 列表构造 `AccumulatorRangeProof`。
    pub fn new(left_siblings: Vec<HashValue>, right_siblings: Vec<HashValue>) -> Self {
        Self {
            left_siblings,
            right_siblings,
            phantom: PhantomData,
        }
    }

    /// 构造用于空 leaf 列表的 `AccumulatorRangeProof`。
    pub fn new_empty() -> Self {
        Self::new(vec![], vec![])
    }

    /// 返回所有左侧 sibling。
    pub fn left_siblings(&self) -> &Vec<HashValue> {
        &self.left_siblings
    }

    /// 返回所有右侧 sibling。
    pub fn right_siblings(&self) -> &Vec<HashValue> {
        &self.right_siblings
    }

    /// 验证范围证明是否正确。
    ///
    /// 验证方需要持有可信的 `expected_root_hash`、第一个 leaf 的索引以及范围内所有 leaf 哈希。
    pub fn verify(
        &self,
        expected_root_hash: HashValue,
        first_leaf_index: Option<u64>,
        leaf_hashes: &[HashValue],
    ) -> Result<()> {
        if first_leaf_index.is_none() {
            ensure!(
                leaf_hashes.is_empty(),
                "first_leaf_index indicated empty list while leaf_hashes is not empty.",
            );
            ensure!(
                self.left_siblings.is_empty() && self.right_siblings.is_empty(),
                "No siblings are needed.",
            );
            return Ok(());
        }

        ensure!(
            self.left_siblings.len() <= MAX_ACCUMULATOR_PROOF_DEPTH,
            "Proof has more than {} ({}) left siblings.",
            MAX_ACCUMULATOR_PROOF_DEPTH,
            self.left_siblings.len(),
        );
        ensure!(
            self.right_siblings.len() <= MAX_ACCUMULATOR_PROOF_DEPTH,
            "Proof has more than {} ({}) right siblings.",
            MAX_ACCUMULATOR_PROOF_DEPTH,
            self.right_siblings.len(),
        );
        ensure!(
            !leaf_hashes.is_empty(),
            "leaf_hashes is empty while first_leaf_index indicated non-empty list.",
        );

        let mut left_sibling_iter = self.left_siblings.iter().peekable();
        let mut right_sibling_iter = self.right_siblings.iter().peekable();

        let mut first_pos = Position::from_leaf_index(
            first_leaf_index.expect("first_leaf_index should not be None."),
        );
        let mut current_hashes = leaf_hashes.to_vec();
        let mut parent_hashes = vec![];

        // 不断把子节点成对合并为父节点，直到只剩一个哈希。
        while current_hashes.len() > 1
            || left_sibling_iter.peek().is_some()
            || right_sibling_iter.peek().is_some()
        {
            let mut children_iter = current_hashes.iter();

            // 如果当前层的第一个位置是右子节点，需要与左侧 sibling 合并。
            if first_pos.is_right_child() {
                let left_hash = *left_sibling_iter.next().ok_or_else(|| {
                    format_err!("First child is a right child, but missing sibling on the left.")
                })?;
                let right_hash = *children_iter.next().expect("The first leaf must exist.");
                parent_hashes.push(MerkleTreeInternalNode::<H>::new(left_hash, right_hash).hash());
            }

            // 接着每次取两个子节点并计算父节点。
            let mut children_iter = children_iter.as_slice().chunks_exact(2);
            for chunk in children_iter.by_ref() {
                let left_hash = chunk[0];
                let right_hash = chunk[1];
                parent_hashes.push(MerkleTreeInternalNode::<H>::new(left_hash, right_hash).hash());
            }

            // 类似地，如果最后一个位置是左子节点，需要与右侧 sibling 合并。
            let remainder = children_iter.remainder();
            assert!(remainder.len() <= 1);
            if !remainder.is_empty() {
                let left_hash = remainder[0];
                let right_hash = *right_sibling_iter.next().ok_or_else(|| {
                    format_err!("Last child is a left child, but missing sibling on the right.")
                })?;
                parent_hashes.push(MerkleTreeInternalNode::<H>::new(left_hash, right_hash).hash());
            }

            first_pos = first_pos.parent();
            current_hashes.clear();
            std::mem::swap(&mut current_hashes, &mut parent_hashes);
        }

        ensure!(
            current_hashes[0] == expected_root_hash,
            "{}: Root hashes do not match. Actual root hash: {:x}. Expected root hash: {:x}.",
            type_name::<Self>(),
            current_hashes[0],
            expected_root_hash,
        );

        Ok(())
    }
}

impl<H> std::fmt::Debug for AccumulatorRangeProof<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AccumulatorRangeProof {{ left_siblings: {:?}, right_siblings: {:?} }}",
            self.left_siblings, self.right_siblings,
        )
    }
}

impl<H> PartialEq for AccumulatorRangeProof<H> {
    fn eq(&self, other: &Self) -> bool {
        self.left_siblings == other.left_siblings && self.right_siblings == other.right_siblings
    }
}

impl<H> Eq for AccumulatorRangeProof<H> {}

pub type TransactionAccumulatorRangeProof = AccumulatorRangeProof<TransactionAccumulatorHasher>;
#[cfg(any(test, feature = "fuzzing"))]
pub type TestAccumulatorRangeProof = AccumulatorRangeProof<TestOnlyHasher>;

/// 注意：这不是“验证任意节点范围”的 range proof。
///
/// 它验证的是 Sparse Merkle Tree 中从最左 leaf 到某个已知最右 leaf 的整个左侧部分。
/// 例如给定如下 sparse Merkle tree：
///
/// ```text
///                   root
///                  /     \
///                 /       \
///                /         \
///               o           o
///              / \         / \
///             a   o       o   h
///                / \     / \
///               o   d   e   X
///              / \         / \
///             b   c       f   g
/// ```
///
/// 若要证明 `[a, b, c, d, e]` 存在于树中，需要右侧 sibling `X` 和 `h`。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SparseMerkleRangeProof {
    /// 从 root 到最后一个 leaf 路径右侧的 sibling。
    ///
    /// 越接近底层的 sibling 越靠前；在上面的例子中是 `[X, h]`。
    right_siblings: Vec<HashValue>,
}

impl SparseMerkleRangeProof {
    /// 构造 `SparseMerkleRangeProof`。
    pub fn new(right_siblings: Vec<HashValue>) -> Self {
        Self { right_siblings }
    }

    /// 返回右侧 sibling。
    pub fn right_siblings(&self) -> &[HashValue] {
        &self.right_siblings
    }

    /// 验证最右侧已知 leaf 存在于树中，且计算出的 root hash 匹配期望根。
    pub fn verify(
        &self,
        expected_root_hash: HashValue,
        rightmost_known_leaf: SparseMerkleLeafNode,
        left_siblings: Vec<HashValue>,
    ) -> Result<()> {
        let num_siblings = left_siblings.len() + self.right_siblings.len();
        let mut left_sibling_iter = left_siblings.iter();
        let mut right_sibling_iter = self.right_siblings().iter();

        let mut current_hash = rightmost_known_leaf.hash();
        for bit in rightmost_known_leaf
            .key()
            .iter_bits()
            .rev()
            .skip(HashValue::LENGTH_IN_BITS - num_siblings)
        {
            let (left_hash, right_hash) = if bit {
                (
                    *left_sibling_iter
                        .next()
                        .ok_or_else(|| format_err!("Missing left sibling."))?,
                    current_hash,
                )
            } else {
                (
                    current_hash,
                    *right_sibling_iter
                        .next()
                        .ok_or_else(|| format_err!("Missing right sibling."))?,
                )
            };
            current_hash = SparseMerkleInternalNode::new(left_hash, right_hash).hash();
        }

        ensure!(
            current_hash == expected_root_hash,
            "{}: Root hashes do not match. Actual root hash: {:x}. Expected root hash: {:x}.",
            type_name::<Self>(),
            current_hash,
            expected_root_hash,
        );

        Ok(())
    }
}

/// `TransactionInfo` 及其连接到账本根的 `TransactionAccumulatorProof`。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct TransactionInfoWithProof {
    /// 从 ledger info root 到 leaf 的 accumulator proof，用于认证 `TransactionInfo` 哈希。
    pub ledger_info_to_transaction_info_proof: TransactionAccumulatorProof,

    /// accumulator leaf 上的 `TransactionInfo` 对象。
    pub transaction_info: TransactionInfo,
}

impl TransactionInfoWithProof {
    /// 使用给定 proof 和 `TransactionInfo` 构造 `TransactionInfoWithProof`。
    pub fn new(
        ledger_info_to_transaction_info_proof: TransactionAccumulatorProof,
        transaction_info: TransactionInfo,
    ) -> Self {
        Self {
            ledger_info_to_transaction_info_proof,
            transaction_info,
        }
    }

    /// 返回该证明中的 `ledger_info_to_transaction_info_proof`。
    pub fn ledger_info_to_transaction_info_proof(&self) -> &TransactionAccumulatorProof {
        &self.ledger_info_to_transaction_info_proof
    }

    /// 返回该证明中的 `transaction_info`。
    pub fn transaction_info(&self) -> &TransactionInfo {
        &self.transaction_info
    }

    /// 验证该 `TransactionInfo` 是否存在于给定 `LedgerInfo` 表示的账本指定版本。
    pub fn verify(&self, ledger_info: &LedgerInfo, transaction_version: Version) -> Result<()> {
        verify_transaction_info(
            ledger_info,
            transaction_version,
            &self.transaction_info,
            &self.ledger_info_to_transaction_info_proof,
        )?;
        Ok(())
    }
}

/// 用于认证连续 `TransactionInfo` 列表的证明。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct TransactionInfoListWithProof {
    pub ledger_info_to_transaction_infos_proof: TransactionAccumulatorRangeProof,
    pub transaction_infos: Vec<TransactionInfo>,
}

impl TransactionInfoListWithProof {
    pub fn new(
        ledger_info_to_transaction_infos_proof: TransactionAccumulatorRangeProof,
        transaction_infos: Vec<TransactionInfo>,
    ) -> Self {
        Self {
            ledger_info_to_transaction_infos_proof,
            transaction_infos,
        }
    }

    /// 构造空 `TransactionInfo` 列表证明，主要用于测试。
    pub fn new_empty() -> Self {
        Self::new(AccumulatorRangeProof::new_empty(), vec![])
    }

    pub fn state_checkpoint_hashes(&self) -> Vec<Option<HashValue>> {
        self.transaction_infos
            .iter()
            .map(|t| t.state_checkpoint_hash())
            .collect()
    }

    /// 使用 proof 验证 `TransactionInfo` 列表是否正确。
    ///
    /// 验证方需要持有可信 `LedgerInfo` 和首个交易版本。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_info_version: Option<Version>,
    ) -> Result<()> {
        let txn_info_hashes: Vec<_> = self
            .transaction_infos
            .iter()
            .map(CryptoHash::hash)
            .collect();
        self.ledger_info_to_transaction_infos_proof.verify(
            ledger_info.transaction_accumulator_hash(),
            first_transaction_info_version,
            &txn_info_hashes,
        )
    }

    pub fn verify_extends_ledger(
        &self,
        num_txns_in_ledger: LeafCount,
        root_hash: HashValue,
        first_transaction_info_version: Option<Version>,
    ) -> Result<usize> {
        if let Some(first_version) = first_transaction_info_version {
            ensure!(
                first_version <= num_txns_in_ledger,
                "Transaction list too new. Expected version: {}. First transaction version: {}.",
                num_txns_in_ledger,
                first_version
            );
            let num_overlap_txns = (num_txns_in_ledger - first_version) as usize;
            if num_overlap_txns > self.transaction_infos.len() {
                // 整个 chunk 都在过去，难以在这里判断是否存在分叉；分叉需要稍后检测。
                return Ok(self.transaction_infos.len());
            }
            let overlap_txn_infos = &self.transaction_infos[..num_overlap_txns];

            // proof 左侧刚好是应用该交易列表之前 accumulator 的 frozen subtree roots。
            let frozen_subtree_roots_from_proof = self
                .ledger_info_to_transaction_infos_proof
                .left_siblings()
                .iter()
                .rev()
                .cloned()
                .collect::<Vec<_>>();
            let accu_from_proof = InMemoryTransactionAccumulator::new(
                frozen_subtree_roots_from_proof,
                first_version,
            )?
            .append(
                &overlap_txn_infos
                    .iter()
                    .map(CryptoHash::hash)
                    .collect::<Vec<_>>()[..],
            );
            // 两个 accumulator root hash 应完全相同。
            ensure!(
                accu_from_proof.root_hash() == root_hash,
                "Fork happens because the current synced_trees doesn't match the txn list provided."
            );
            Ok(num_overlap_txns)
        } else {
            // 输入应为空。
            ensure!(self.transaction_infos.is_empty());
            Ok(0)
        }
    }
}

/// 扩展 accumulator 的证明。
///
/// 它先验证原始 frozen subtree roots 能计算出给定旧根，再追加新 leaf 并返回新树，
/// 供调用方取得新 root 和版本。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AccumulatorExtensionProof<H> {
    /// 原始 accumulator 中所有 full subtree root，从左到右排列。
    frozen_subtree_roots: Vec<HashValue>,
    /// 原始 accumulator 的 leaf 总数。
    num_leaves: LeafCount,
    /// 新追加 leaf 的哈希值。
    leaves: Vec<HashValue>,

    hasher: PhantomData<H>,
}

impl<H: CryptoHasher> AccumulatorExtensionProof<H> {
    pub fn new(
        frozen_subtree_roots: Vec<HashValue>,
        num_leaves: LeafCount,
        leaves: Vec<HashValue>,
    ) -> Self {
        Self {
            frozen_subtree_roots,
            num_leaves,
            leaves,
            hasher: PhantomData,
        }
    }

    pub fn verify(&self, original_root: HashValue) -> anyhow::Result<InMemoryAccumulator<H>> {
        let original_tree =
            InMemoryAccumulator::<H>::new(self.frozen_subtree_roots.clone(), self.num_leaves)?;
        ensure!(
            original_tree.root_hash() == original_root,
            "{}: Root hashes do not match. Actual root hash: {:x}. Expected root hash: {:x}.",
            type_name::<Self>(),
            original_tree.root_hash(),
            original_root
        );

        Ok(original_tree.append(self.leaves.as_slice()))
    }
}
