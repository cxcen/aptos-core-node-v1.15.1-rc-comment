// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! [`JellyfishMerkleTree`](crate::JellyfishMerkleTree) 的节点类型。
//!
//! 本模块定义 JMT 的两个基础节点：[`InternalNode`] 和 [`LeafNode`]。`InternalNode` 以一个
//! 16-way 节点压缩四层二叉树，从而减少 I/O 和哈希层级；`LeafNode` 保存完整 key 以及
//! value index。节点的磁盘地址由 [`NodeKey`] 决定，编码顺序会被 AptosDB schema 直接用于
//! 版本和 shard 前缀扫描。

#[cfg(test)]
mod node_type_test;

use crate::{
    get_hash,
    metrics::{APTOS_JELLYFISH_INTERNAL_ENCODED_BYTES, APTOS_JELLYFISH_LEAF_ENCODED_BYTES},
    Key, TreeReader,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::{
    nibble::{nibble_path::NibblePath, Nibble, ROOT_NIBBLE_HEIGHT},
    proof::{definition::NodeInProof, SparseMerkleInternalNode, SparseMerkleLeafNode},
    transaction::Version,
};
use byteorder::{BigEndian, LittleEndian, ReadBytesExt, WriteBytesExt};
use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::cast::FromPrimitive;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::{collection::btree_map, prelude::*};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{prelude::*, Cursor, Read, SeekFrom, Write},
    mem::size_of,
    sync::Arc,
};
use thiserror::Error;

/// 每个 JMT 节点的唯一存储 key。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct NodeKey {
    // 创建该节点的 ledger 版本。
    version: Version,
    // 该节点在树中覆盖的 nibble path。
    nibble_path: NibblePath,
}

impl NodeKey {
    /// 创建一个 `NodeKey`。
    pub fn new(version: Version, nibble_path: NibblePath) -> Self {
        Self {
            version,
            nibble_path,
        }
    }

    /// 创建 root 节点 key：指定版本加空 nibble path。
    pub fn new_empty_path(version: Version) -> Self {
        Self::new(version, NibblePath::new_even(vec![]))
    }

    /// 返回节点创建版本。
    pub fn version(&self) -> Version {
        self.version
    }

    /// 返回节点覆盖的 nibble path。
    pub fn nibble_path(&self) -> &NibblePath {
        &self.nibble_path
    }

    /// 基于当前节点和 child nibble 生成子节点 key。
    pub fn gen_child_node_key(&self, version: Version, n: Nibble) -> Self {
        let mut node_nibble_path = self.nibble_path().clone();
        node_nibble_path.push(n);
        Self::new(version, node_nibble_path)
    }

    /// 基于当前节点生成同版本父节点 key。
    pub fn gen_parent_node_key(&self) -> Self {
        let mut node_nibble_path = self.nibble_path().clone();
        assert!(
            node_nibble_path.pop().is_some(),
            "Current node key is root.",
        );
        Self::new(self.version, node_nibble_path)
    }

    /// 把节点 key 的版本改为指定版本。
    pub fn set_version(&mut self, version: Version) {
        self.version = version;
    }

    /// 编码为物理存储 key，并保持与内存中 `Ord` 一致的排序。
    ///
    /// 布局为 big-endian `version`、nibble 数量和 nibble 字节。AptosDB 的
    /// `JellyfishMerkleNodeSchema` 依赖这个布局进行 `(version, shard_id)` 前缀 seek。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![];
        out.write_u64::<BigEndian>(self.version())?;
        out.write_u8(self.nibble_path().num_nibbles() as u8)?;
        out.write_all(self.nibble_path().bytes())?;
        Ok(out)
    }

    /// 从物理存储 key 字节恢复 `NodeKey`，并校验 nibble 数量和 odd path padding。
    pub fn decode(val: &[u8]) -> Result<NodeKey> {
        let mut reader = Cursor::new(val);
        let version = reader.read_u64::<BigEndian>()?;
        let num_nibbles = reader.read_u8()? as usize;
        ensure!(
            num_nibbles <= ROOT_NIBBLE_HEIGHT,
            "Invalid number of nibbles: {}",
            num_nibbles,
        );
        let mut nibble_bytes = Vec::with_capacity(num_nibbles.div_ceil(2));
        reader.read_to_end(&mut nibble_bytes)?;
        ensure!(
            num_nibbles.div_ceil(2) == nibble_bytes.len(),
            "encoded num_nibbles {} mismatches nibble path bytes {:?}",
            num_nibbles,
            nibble_bytes
        );
        let nibble_path = if num_nibbles.is_multiple_of(2) {
            NibblePath::new_even(nibble_bytes)
        } else {
            let padding = nibble_bytes.last().unwrap() & 0x0F;
            ensure!(
                padding == 0,
                "Padding nibble expected to be 0, got: {}",
                padding,
            );
            NibblePath::new_odd(nibble_bytes)
        };
        Ok(NodeKey::new(version, nibble_path))
    }

    pub fn unpack(self) -> (Version, NibblePath) {
        (self.version, self.nibble_path)
    }

    // 返回 `NodeKey` 所属 shard；root path 没有 shard id。
    pub fn get_shard_id(&self) -> Option<usize> {
        self.nibble_path().get_shard_id()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeType {
    Leaf,
    Null,
    /// internal node，并携带其子树 leaf 数量。
    Internal {
        leaf_count: usize,
    },
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for NodeType {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: ()) -> Self::Strategy {
        prop_oneof![
            Just(NodeType::Leaf),
            (2..100usize).prop_map(|leaf_count| NodeType::Internal { leaf_count })
        ]
        .boxed()
    }
}

/// [`InternalNode`] 的一个 child 分支，对应当前 nibble path 下的一个 nibble 分叉。
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct Child {
    /// child 节点哈希。
    pub hash: HashValue,
    /// child 节点的创建版本。
    ///
    /// 父节点的 nibble path、该版本和 child index 共同构成 child 的 `NodeKey`。
    pub version: Version,
    /// child 是 leaf、null，还是 internal；internal 时同时记录其子树 leaf 数量。
    pub node_type: NodeType,
}

impl Child {
    pub fn new(hash: HashValue, version: Version, node_type: NodeType) -> Self {
        Self {
            hash,
            version,
            node_type,
        }
    }

    pub fn for_node<K: Key>(
        parent_key: &NodeKey,
        child_index: Nibble,
        child_node: &Node<K>,
        hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
        version: Version,
    ) -> Self {
        let key = parent_key.gen_child_node_key(version, child_index);
        Self {
            hash: get_hash(&key, child_node, hash_cache),
            version,
            node_type: child_node.node_type(),
        }
    }

    pub fn is_leaf(&self) -> bool {
        matches!(self.node_type, NodeType::Leaf)
    }

    pub fn leaf_count(&self) -> usize {
        match self.node_type {
            NodeType::Leaf => 1,
            NodeType::Internal { leaf_count } => leaf_count,
            NodeType::Null => unreachable!("Child cannot be Null"),
        }
    }
}

/// [`Children`] is just a collection of children belonging to a [`InternalNode`], indexed from 0 to
/// 15, inclusive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Children(Arc<[(Nibble, Child)]>);

impl Children {
    pub fn from_sorted(children: impl IntoIterator<Item = (Nibble, Child)>) -> Self {
        let children = children.into_iter().collect::<Vec<_>>();

        Self(children.into())
    }

    fn get(&self, nibble: &Nibble) -> Option<&Child> {
        self.0
            .binary_search_by_key(nibble, |(nibble, _child)| *nibble)
            .ok()
            .map(|idx| &self.0[idx].1)
    }

    fn iter(&self) -> impl Iterator<Item = (&Nibble, &Child)> {
        self.0.iter().map(|(nibble, child)| (nibble, child))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// 表示一个 4 层 subtree，最底层有 16 个 children。
/// 理论上这会把树查询 IOPS 降低为原来的 1/4，因为标准 Merkle tree 的 4 层被压缩成 1 个节点。
/// 虽然这里选择了和 Patricia Merkle tree 相同的 internal node 结构，root hash 计算逻辑仍类似
/// 4 层 sparse Merkle tree，只做了少量定制。细节见下面的 `CryptoHash` trait 实现。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InternalNode {
    /// 最多 16 个 children。
    children: Children,
    /// 该 internal node 下的 leaf 总数。
    leaf_count: usize,
}

/// 按 [`JellyfishMerkleTree`](crate::JellyfishMerkleTree) 的逻辑视图计算 internal node hash。
/// `start` 和 `nibble_height` 决定要计算 root hash 的 subtree。
/// 对底层有 16 个 children 的 internal node，会像下面这样把它当作拥有 16 个叶子的完整二叉
/// Merkle tree 来计算 root hash：
///
/// ```text
///   4 ->              +------ root hash ------+
///                     |                       |
///   3 ->        +---- # ----+           +---- # ----+
///               |           |           |           |
///   2 ->        #           #           #           #
///             /   \       /   \       /   \       /   \
///   1 ->     #     #     #     #     #     #     #     #
///           / \   / \   / \   / \   / \   / \   / \   / \
///   0 ->   0   1 2   3 4   5 6   7 8   9 A   B C   D E   F
///   ^
/// height
/// ```
///
/// 如上图所示，在 nibble height 0，十六进制 `0..F` 表示 16 个 children hashes。每个 `#`
/// 表示它的两个直接 children 的 hash，该 hash 会和 sibling hash 一起生成父节点 hash。
/// 最终得到这个 internal node 的 hash。
///
/// 不过，如果 internal node 在 height 0 并非 16 个 children 都存在，而只有少量 children，
/// 则在上述规则上叠加以下修正规则：
/// 1. 自顶向下，如果以某节点为 root 的 subtree 在 height 0 只有一个 child，且该 child 是 leaf，
///    则该节点被这个 leaf child 替换。
/// 2. 自顶向下，如果以某节点为 root 的 subtree 在 height 0 没有任何 child，则该节点被
///    placeholder node 替换。例如，如果 internal node 分别在索引 0、3、8 有 3 个 leaf
///    children，并且在索引 C 有 1 个 internal node，则计算图如下：
///
/// ```text
///   4 ->              +------ root hash ------+
///                     |                       |
///   3 ->        +---- # ----+           +---- # ----+
///               |           |           |           |
///   2 ->        #           @           8           #
///             /   \                               /   \
///   1 ->     0     3                             #     @
///                                               / \
///   0 ->                                       C   @
///   ^
/// height
/// 注意：@ 表示 placeholder hash。
/// ```
#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for InternalNode {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: ()) -> Self::Strategy {
        btree_map(any::<Nibble>(), any::<Child>(), 1..=16)
            .prop_map(|children| InternalNode::new(Children::from_sorted(children)))
            .boxed()
    }
}

impl InternalNode {
    /// 创建新的 Internal node。
    pub fn new(children: Children) -> Self {
        Self::new_impl(children).expect("Input children are logical.")
    }

    pub fn new_impl(children: Children) -> Result<Self> {
        // Assert the internal node must have >= 1 children. If it only has one child, it cannot be
        // a leaf node. Otherwise, the leaf node should be a child of this internal node's parent.
        ensure!(!children.is_empty(), "Children must not be empty");

        let leaf_count = children.iter().map(|(_, child)| child.leaf_count()).sum();
        Ok(Self {
            children,
            leaf_count,
        })
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    pub fn node_type(&self) -> NodeType {
        NodeType::Internal {
            leaf_count: self.leaf_count,
        }
    }

    pub fn hash(&self) -> HashValue {
        self.merkle_hash(
            0,  /* start index */
            16, /* the number of leaves in the subtree of which we want the hash of root */
            self.generate_bitmaps(),
        )
    }

    pub fn children_sorted(&self) -> impl Iterator<Item = (&Nibble, &Child)> {
        self.children.iter()
    }

    pub fn serialize(&self, binary: &mut Vec<u8>) -> Result<()> {
        let (existence_bitmap, leaf_bitmap) = self.generate_bitmaps();
        binary.write_u16::<LittleEndian>(existence_bitmap)?;
        binary.write_u16::<LittleEndian>(leaf_bitmap)?;
        for (_, child) in self.children.iter() {
            serialize_u64_varint(child.version, binary);
            binary.extend(child.hash.to_vec());
            match child.node_type {
                NodeType::Leaf => (),
                NodeType::Internal { leaf_count } => {
                    serialize_u64_varint(leaf_count as u64, binary);
                },
                NodeType::Null => unreachable!("Child cannot be Null"),
            };
        }
        Ok(())
    }

    pub fn deserialize(data: &[u8]) -> Result<Self> {
        let mut reader = Cursor::new(data);
        let len = data.len();

        // Read and validate existence and leaf bitmaps
        let mut existence_bitmap = reader.read_u16::<LittleEndian>()?;
        let leaf_bitmap = reader.read_u16::<LittleEndian>()?;
        match existence_bitmap {
            0 => return Err(NodeDecodeError::NoChildren.into()),
            _ if (existence_bitmap & leaf_bitmap) != leaf_bitmap => {
                return Err(NodeDecodeError::ExtraLeaves {
                    existing: existence_bitmap,
                    leaves: leaf_bitmap,
                }
                .into())
            },
            _ => (),
        }

        // Reconstruct children
        let mut children = Vec::new();
        for _ in 0..existence_bitmap.count_ones() {
            let next_child = existence_bitmap.trailing_zeros() as u8;
            let version = deserialize_u64_varint(&mut reader)?;
            let pos = reader.position() as usize;
            let remaining = len - pos;

            ensure!(
                remaining >= size_of::<HashValue>(),
                "not enough bytes left, children: {}, bytes: {}",
                existence_bitmap.count_ones(),
                remaining
            );
            let hash = HashValue::from_slice(&reader.get_ref()[pos..pos + size_of::<HashValue>()])?;
            reader.seek(SeekFrom::Current(size_of::<HashValue>() as i64))?;

            let child_bit = 1 << next_child;
            let node_type = if (leaf_bitmap & child_bit) != 0 {
                NodeType::Leaf
            } else {
                let leaf_count = deserialize_u64_varint(&mut reader)? as usize;
                NodeType::Internal { leaf_count }
            };

            children.push((
                Nibble::from(next_child),
                Child::new(hash, version, node_type),
            ));
            existence_bitmap &= !child_bit;
        }
        assert_eq!(existence_bitmap, 0);

        Self::new_impl(Children::from_sorted(children))
    }

    /// 获取第 `n` 个 child。
    pub fn child(&self, n: Nibble) -> Option<&Child> {
        self.children.get(&n)
    }

    /// 生成一对 `u16` 形式的 `existence_bitmap` 和 `leaf_bitmap`：
    /// 如果 `existence_bitmap[i]` 被置位，表示索引 `i` 的 child 存在；
    /// 如果 `leaf_bitmap[i]` 被置位，表示索引 `i` 的 child 是 leaf node。
    pub fn generate_bitmaps(&self) -> (u16, u16) {
        let mut existence_bitmap = 0;
        let mut leaf_bitmap = 0;
        for (nibble, child) in self.children.iter() {
            let i = u8::from(*nibble);
            existence_bitmap |= 1u16 << i;
            if child.is_leaf() {
                leaf_bitmap |= 1u16 << i;
            }
        }
        // `leaf_bitmap` must be a subset of `existence_bitmap`.
        assert_eq!(existence_bitmap | leaf_bitmap, existence_bitmap);
        (existence_bitmap, leaf_bitmap)
    }

    /// 给定范围 [start, start + width)，返回该范围对应的 sub-bitmap。
    fn range_bitmaps(start: u8, width: u8, bitmaps: (u16, u16)) -> (u16, u16) {
        assert!(start < 16 && width.count_ones() == 1 && start.is_multiple_of(width));
        assert!(width <= 16 && (start + width) <= 16);
        // `start == 8` 且 `width == 4` 的范围会生成 mask 0b0000111100000000。
        // `width == 16` 时，使用 as 转成更小整数类型。
        let mask = (((1u32 << width) - 1) << start) as u16;
        (bitmaps.0 & mask, bitmaps.1 & mask)
    }

    fn merkle_hash(
        &self,
        start: u8,
        width: u8,
        (existence_bitmap, leaf_bitmap): (u16, u16),
    ) -> HashValue {
        // 给定位范围 [start, 1 << nibble_height]，返回该范围的值。
        let (range_existence_bitmap, range_leaf_bitmap) =
            Self::range_bitmaps(start, width, (existence_bitmap, leaf_bitmap));
        if range_existence_bitmap == 0 {
            // 该 subtree 下没有 child。
            *SPARSE_MERKLE_PLACEHOLDER_HASH
        } else if width == 1 || (range_existence_bitmap.count_ones() == 1 && range_leaf_bitmap != 0)
        {
            // 该 subtree 下只有 1 个 leaf child，或已经到达最低层。
            let only_child_index = Nibble::from(range_existence_bitmap.trailing_zeros() as u8);
            self.child(only_child_index)
                .with_context(|| {
                    format!(
                        "Corrupted internal node: existence_bitmap indicates \
                         the existence of a non-exist child at index {:x}",
                        only_child_index
                    )
                })
                .unwrap()
                .hash
        } else {
            let left_child = self.merkle_hash(
                start,
                width / 2,
                (range_existence_bitmap, range_leaf_bitmap),
            );
            let right_child = self.merkle_hash(
                start + width / 2,
                width / 2,
                (range_existence_bitmap, range_leaf_bitmap),
            );
            SparseMerkleInternalNode::new(left_child, right_child).hash()
        }
    }

    fn gen_node_in_proof<K: crate::Key, R: TreeReader<K>>(
        &self,
        start: u8,
        width: u8,
        (existence_bitmap, leaf_bitmap): (u16, u16),
        (tree_reader, node_key): (&R, &NodeKey),
    ) -> Result<NodeInProof> {
        // 给定位范围 [start, 1 << nibble_height]，返回该范围的值。
        let (range_existence_bitmap, range_leaf_bitmap) =
            Self::range_bitmaps(start, width, (existence_bitmap, leaf_bitmap));
        Ok(if range_existence_bitmap == 0 {
            // 该 subtree 下没有 child。
            NodeInProof::Other(*SPARSE_MERKLE_PLACEHOLDER_HASH)
        } else if width == 1 || (range_existence_bitmap.count_ones() == 1 && range_leaf_bitmap != 0)
        {
            // 该 subtree 下只有 1 个 leaf child，或已经到达最低层。
            let only_child_index = Nibble::from(range_existence_bitmap.trailing_zeros() as u8);
            let only_child = self
                .child(only_child_index)
                .with_context(|| {
                    format!(
                        "Corrupted internal node: existence_bitmap indicates \
                         the existence of a non-exist child at index {:x}",
                        only_child_index
                    )
                })
                .unwrap();
            if matches!(only_child.node_type, NodeType::Leaf) {
                let only_child_node_key =
                    node_key.gen_child_node_key(only_child.version, only_child_index);
                match tree_reader.get_node_with_tag(&only_child_node_key, "get_proof")? {
                    Node::Internal(_) => unreachable!(
                        "Corrupted internal node: in-memory leaf child is internal node on disk"
                    ),
                    Node::Leaf(leaf_node) => {
                        NodeInProof::Leaf(SparseMerkleLeafNode::from(leaf_node))
                    },
                    Node::Null => unreachable!("Child cannot be Null"),
                }
            } else {
                NodeInProof::Other(only_child.hash)
            }
        } else {
            let left_child = self.merkle_hash(
                start,
                width / 2,
                (range_existence_bitmap, range_leaf_bitmap),
            );
            let right_child = self.merkle_hash(
                start + width / 2,
                width / 2,
                (range_existence_bitmap, range_leaf_bitmap),
            );
            NodeInProof::Other(SparseMerkleInternalNode::new(left_child, right_child).hash())
        })
    }

    /// 获取为第 `n` 个 child 生成 proof 所需的 child 及其对应 siblings。
    /// 如果是 existence proof，返回的 child 必须是第 `n` 个 child；否则返回的 child 可能是
    /// 另一个 child。细节见内联说明。用 n = 11（下图中的节点 `b`）调用该函数时，
    /// 每层的范围用一对方括号表示：
    ///
    /// ```text
    ///     4      [f   e   d   c   b   a   9   8   7   6   5   4   3   2   1   0] -> root level
    ///            ---------------------------------------------------------------
    ///     3      [f   e   d   c   b   a   9   8] [7   6   5   4   3   2   1   0] width = 8
    ///                                  chs <--┘                        shs <--┘
    ///     2      [f   e   d   c] [b   a   9   8] [7   6   5   4] [3   2   1   0] width = 4
    ///                  shs <--┘               └--> chs
    ///     1      [f   e] [d   c] [b   a] [9   8] [7   6] [5   4] [3   2] [1   0] width = 2
    ///                          chs <--┘       └--> shs
    ///     0      [f] [e] [d] [c] [b] [a] [9] [8] [7] [6] [5] [4] [3] [2] [1] [0] width = 1
    ///     ^                chs <--┘   └--> shs
    ///     |   MSB|<---------------------- uint 16 ---------------------------->|LSB
    ///  height    chs: `child_half_start`         shs: `sibling_half_start`
    /// ```
    pub fn get_child_with_siblings<K: crate::Key, R: TreeReader<K>>(
        &self,
        node_key: &NodeKey,
        n: Nibble,
        reader: Option<&R>,
        out_siblings: &mut Vec<NodeInProof>,
        root_depth: usize,
        target_depth: usize,
    ) -> Result<Option<NodeKey>> {
        assert!(self.leaf_count > 1);

        let (existence_bitmap, leaf_bitmap) = self.generate_bitmaps();

        // Nibble height 从 3 到 0。
        for h in (0..4).rev() {
            // 获取该高度下每个 subtree 覆盖的 internal node children 数量。
            let width = 1 << h;
            let (child_half_start, sibling_half_start) = get_child_and_sibling_half_start(n, h);
            // 计算以 `r` 的 sibling 为 root 的 subtree root hash。
            let depth = root_depth + 3 - h as usize;
            if depth >= target_depth {
                if let Some(reader) = reader {
                    out_siblings.push(self.gen_node_in_proof(
                        sibling_half_start,
                        width,
                        (existence_bitmap, leaf_bitmap),
                        (reader, node_key),
                    )?);
                } else {
                    out_siblings.push(
                        self.merkle_hash(
                            sibling_half_start,
                            width,
                            (existence_bitmap, leaf_bitmap),
                        )
                        .into(),
                    );
                }
            }
            let (range_existence_bitmap, range_leaf_bitmap) =
                Self::range_bitmaps(child_half_start, width, (existence_bitmap, leaf_bitmap));

            if range_existence_bitmap == 0 {
                // 该范围内没有 child。
                return Ok(None);
            } else if width == 1
                || (range_existence_bitmap.count_ones() == 1 && range_leaf_bitmap != 0)
            {
                // 返回该 subtree 下唯一的 leaf child，或在到达最低层时返回。
                // 即使该 leaf child 不是第 n 个 child，也应返回它而不是 `None`，
                // 因为它的存在能间接证明第 n 个 child 不存在。细节请阅读 proof format。
                let only_child_index = Nibble::from(range_existence_bitmap.trailing_zeros() as u8);
                let only_child_version = self
                    .child(only_child_index)
                    // self invariants 应保证这一点，但目前不易把这些 invariant 表达出来。
                    .with_context(|| {
                        format!(
                            "Corrupted internal node: child_bitmap indicates \
                                 the existence of a non-exist child at index {:x}",
                            only_child_index
                        )
                    })
                    .unwrap()
                    .version;
                return Ok(Some(
                    node_key.gen_child_node_key(only_child_version, only_child_index),
                ));
            }
        }
        unreachable!("Impossible to get here without returning even at the lowest level.")
    }

    #[cfg(test)]
    pub(crate) fn get_child_with_siblings_for_test<K: crate::Key, R: TreeReader<K>>(
        &self,
        node_key: &NodeKey,
        n: Nibble,
        reader: Option<&R>,
    ) -> Result<(Option<NodeKey>, Vec<NodeInProof>)> {
        let mut sibilings = vec![];
        self.get_child_with_siblings(node_key, n, reader, &mut sibilings, 0, 0)
            .map(|n| (n, sibilings))
    }
}

/// 给定 nibble，计算它在 `height` 层的 `child_half_start` 和 `sibling_half_start` 起始位置。
pub(crate) fn get_child_and_sibling_half_start(n: Nibble, height: u8) -> (u8, u8) {
    // 获取第 n 个 child 所属 subtree 的第一个 child 索引；该 subtree 的 root 记为 `r`，
    // 位于 `height` 层。
    // 注意：height 0 时，`child_half_start` 总是等于 `n`。
    let child_half_start = (0xFF << height) & u8::from(n);

    // 获取 root 为 `r` 在 `height` 层 sibling 的 subtree 的第一个 child 索引。
    let sibling_half_start = child_half_start ^ (1 << height);

    (child_half_start, sibling_half_start)
}

/// 表示一个账户。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeafNode<K> {
    // 与该 leaf node 关联的 hashed key。
    account_key: HashValue,
    // value 的 hash。
    value_hash: HashValue,
    // 指向 value 的 key 和 version。
    value_index: (K, Version),
}

impl<K> LeafNode<K>
where
    K: crate::Key,
{
    /// 创建新的 leaf node。
    pub fn new(account_key: HashValue, value_hash: HashValue, value_index: (K, Version)) -> Self {
        Self {
            account_key,
            value_hash,
            value_index,
        }
    }

    /// 获取 account key，即 hashed account address。
    pub fn account_key(&self) -> &HashValue {
        &self.account_key
    }

    /// 获取关联的 value hash。
    pub fn value_hash(&self) -> HashValue {
        self.value_hash
    }

    /// 获取用于定位 value 的 index key。
    pub fn value_index(&self) -> &(K, Version) {
        &self.value_index
    }

    pub fn hash(&self) -> HashValue {
        SparseMerkleLeafNode::new(self.account_key, self.value_hash).hash()
    }
}

impl<K> From<LeafNode<K>> for SparseMerkleLeafNode {
    fn from(leaf_node: LeafNode<K>) -> Self {
        Self::new(leaf_node.account_key, leaf_node.value_hash)
    }
}

#[repr(u8)]
#[derive(FromPrimitive, ToPrimitive)]
enum NodeTag {
    Leaf = 1,
    Internal = 2,
    Null = 3,
}

/// [`JellyfishMerkleTree`](crate::JellyfishMerkleTree) 的具体节点类型。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Node<K> {
    /// [`InternalNode`] 的包装。
    Internal(InternalNode),
    /// [`LeafNode`] 的包装。
    Leaf(LeafNode<K>),
    /// 仅表示空树。
    Null,
}

impl<K> From<InternalNode> for Node<K> {
    fn from(node: InternalNode) -> Self {
        Node::Internal(node)
    }
}

impl From<InternalNode> for Children {
    fn from(node: InternalNode) -> Self {
        node.children
    }
}

impl<K> From<LeafNode<K>> for Node<K> {
    fn from(node: LeafNode<K>) -> Self {
        Node::Leaf(node)
    }
}

impl<K> Node<K>
where
    K: crate::Key,
{
    /// 创建 [`Internal`](Node::Internal) variant。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_internal(children: Children) -> Self {
        Node::Internal(InternalNode::new(children))
    }

    /// 创建 [`Leaf`](Node::Leaf) variant。
    pub fn new_leaf(
        account_key: HashValue,
        value_hash: HashValue,
        value_index: (K, Version),
    ) -> Self {
        Node::Leaf(LeafNode::new(account_key, value_hash, value_index))
    }

    /// 如果节点是 leaf node，则返回 `true`。
    pub fn is_leaf(&self) -> bool {
        matches!(self, Node::Leaf(_))
    }

    /// 返回 `NodeType`。
    pub fn node_type(&self) -> NodeType {
        match self {
            // 返回值会用于构造 internal node 的 `Child`，而 internal node 永远不会有
            // Node::Null 作为 child。
            Self::Leaf(_) => NodeType::Leaf,
            Self::Internal(n) => n.node_type(),
            Self::Null => NodeType::Null,
        }
    }

    /// 如果已知，则返回 leaf count。
    pub fn leaf_count(&self) -> usize {
        match self {
            Node::Leaf(_) => 1,
            Node::Internal(internal_node) => internal_node.leaf_count,
            Node::Null => 0,
        }
    }

    /// 序列化为用于物理存储的 bytes。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![];

        match self {
            Node::Internal(internal_node) => {
                out.push(NodeTag::Internal as u8);
                internal_node.serialize(&mut out)?;
                APTOS_JELLYFISH_INTERNAL_ENCODED_BYTES.inc_by(out.len() as u64);
            },
            Node::Leaf(leaf_node) => {
                out.push(NodeTag::Leaf as u8);
                out.extend(bcs::to_bytes(&leaf_node)?);
                APTOS_JELLYFISH_LEAF_ENCODED_BYTES.inc_by(out.len() as u64);
            },
            Node::Null => {
                out.push(NodeTag::Null as u8);
            },
        }
        Ok(out)
    }

    /// 计算 nodes 的 hash。
    pub fn hash(&self) -> HashValue {
        match self {
            Node::Internal(internal_node) => internal_node.hash(),
            Node::Leaf(leaf_node) => leaf_node.hash(),
            Node::Null => *SPARSE_MERKLE_PLACEHOLDER_HASH,
        }
    }

    /// Recovers from serialized bytes in physical storage.
    pub fn decode(val: &[u8]) -> Result<Node<K>> {
        if val.is_empty() {
            return Err(NodeDecodeError::EmptyInput.into());
        }
        let tag = val[0];
        let node_tag = NodeTag::from_u8(tag);
        match node_tag {
            Some(NodeTag::Internal) => Ok(Node::Internal(InternalNode::deserialize(&val[1..])?)),
            Some(NodeTag::Leaf) => Ok(Node::Leaf(bcs::from_bytes(&val[1..])?)),
            Some(NodeTag::Null) => Ok(Node::Null),
            None => Err(NodeDecodeError::UnknownTag { unknown_tag: tag }.into()),
        }
    }
}

/// 通过 [`Node::decode`] 从物理存储的 byte 序列反序列化 [`Node`] 失败时抛出的错误。
#[derive(Debug, Error, Eq, PartialEq)]
pub enum NodeDecodeError {
    /// 输入为空。
    #[error("Missing tag due to empty input")]
    EmptyInput,

    /// 输入的第一个 byte 不是表示任一 variant 的已知 tag。
    #[error("lead tag byte is unknown: {}", unknown_tag)]
    UnknownTag { unknown_tag: u8 },

    /// internal node 中未发现 children。
    #[error("No children found in internal node")]
    NoChildren,

    /// 设置了多余的 leaf bits。
    #[error(
        "Non-existent leaf bits set, existing: {}, leaves: {}",
        existing,
        leaves
    )]
    ExtraLeaves { existing: u16, leaves: u16 },
}

/// 用更高效的编码序列化 version 的 helper 函数。
/// 这里使用非常简单的编码：如果后续还有更多 bytes，则设置高位。
fn serialize_u64_varint(mut num: u64, binary: &mut Vec<u8>) {
    for _ in 0..8 {
        let low_bits = num as u8 & 0x7F;
        num >>= 7;
        let more = match num {
            0 => 0u8,
            _ => 0x80,
        };
        binary.push(low_bits | more);
        if more == 0 {
            return;
        }
    }
    // 最后一个 byte 按原始值编码；这意味着不会出现非法编码。
    assert_ne!(num, 0);
    assert!(num <= 0xFF);
    binary.push(num as u8);
}

/// 从上述编码反序列化 versions 的 helper 函数。
fn deserialize_u64_varint<T>(reader: &mut T) -> Result<u64>
where
    T: Read,
{
    let mut num = 0u64;
    for i in 0..8 {
        let byte = reader.read_u8()?;
        num |= u64::from(byte & 0x7F) << (i * 7);
        if (byte & 0x80) == 0 {
            return Ok(num);
        }
    }
    // Last byte is encoded as is.
    let byte = reader.read_u8()?;
    num |= u64::from(byte) << 56;
    Ok(num)
}
