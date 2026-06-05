// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 本模块实现由存储层支撑的 [`JellyfishMerkleTree`]。
//!
//! JMT 本身只负责读写逻辑，不直接持久化数据。写路径基于某个已知版本和一批 value 更新，
//! 计算新 root hash，并返回包含新节点和 stale node 索引的 [`TreeUpdateBatch`]；由 AptosDB
//! 在同一提交批次中落盘。读路径通过 [`TreeReader`] 按 `NodeKey` 取节点，并返回 value
//! 或 proof。
//!
//! 逻辑上，JMT 是 256-bit sparse Merkle tree；包含 0 或 1 个叶子的子树会被压缩为空占位符
//! 或单个 leaf，避免在大量稀疏层级上重复哈希。物理结构接近 Patricia Merkle tree，但
//! 没有 extension node；`InternalNode` 每层表示一个 nibble 分叉，最多 16 个 child。
//! 一个标准 JMT 形态如下：
//!
//! ```text
//!                                    .──────────────────────.
//!                            _.─────'                        `──────.
//!                       _.──'                                        `───.
//!                   _.─'                                                  `──.
//!               _.─'                                                          `──.
//!             ,'                                                                  `.
//!          ,─'                                                                      '─.
//!        ,'                                                                            `.
//!      ,'                                                                                `.
//!     ╱                                                                                    ╲
//!    ╱                                                                                      ╲
//!   ╱                                                                                        ╲
//!  ╱                                                                                          ╲
//! ;                                                                                            :
//! ;                                                                                            :
//!;                                                                                              :
//!│                                                                                              │
//!+──────────────────────────────────────────────────────────────────────────────────────────────+
//! .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.  .''.
//!/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \/    \
//!+----++----++----++----++----++----++----++----++----++----++----++----++----++----++----++----+
//! (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (
//!  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )
//! (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (
//!  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )
//! (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (
//!  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )
//! (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (
//!  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )  )
//! (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (  (
//! ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■  ■
//! ■：此树存储的 [`Value`] 类型。
//! ```
//!
//! JMT 由 [`InternalNode`] 和 [`LeafNode`] 组成。`InternalNode` 用 16 个 child 压缩四层
//! 二叉分支；`LeafNode` 保存完整 key 和 value index。删除或覆盖旧节点时，写路径会把
//! 被替换节点加入 stale index，后续由 pruner 在安全版本窗口外删除。
//!
//! [`JellyfishMerkleTree`]: struct.JellyfishMerkleTree.html
//! [`new`]: struct.JellyfishMerkleTree.html#method.new
//! [`put_value_sets`]: struct.JellyfishMerkleTree.html#method.put_value_sets
//! [`put_value_set`]: struct.JellyfishMerkleTree.html#method.put_value_set
//! [`batch_put_value_set_for_shard`]: struct.JellyfishMerkleTree.html#method.batch_put_value_set_for_shard
//! [`get_shard_persisted_versions`]: struct.JellyfishMerkleTree.html#method.get_shard_persisted_versions
//! [`get_with_proof`]: struct.JellyfishMerkleTree.html#method.get_with_proof
//! [`TreeUpdateBatch`]: struct.TreeUpdateBatch.html
//! [`InternalNode`]: node_type/struct.InternalNode.html
//! [`LeafNode`]: node_type/struct.LeafNode.html

pub mod iterator;
#[cfg(test)]
mod jellyfish_merkle_test;
pub mod metrics;
#[cfg(any(test, feature = "fuzzing"))]
pub mod mock_tree_store;
pub mod node_type;
pub mod restore;
#[cfg(any(test, feature = "fuzzing"))]
pub mod test_helper;

use crate::metrics::{APTOS_JELLYFISH_LEAF_COUNT, APTOS_JELLYFISH_LEAF_DELETION_COUNT, COUNTER};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_metrics_core::{IntCounterHelper, IntCounterVecHelper};
use aptos_storage_interface::{db_ensure as ensure, db_other_bail, AptosDbError, Result};
use aptos_types::{
    nibble::{nibble_path::NibblePath, Nibble, ROOT_NIBBLE_HEIGHT},
    proof::{SparseMerkleProof, SparseMerkleProofExt, SparseMerkleRangeProof},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::Version,
};
use arr_macro::arr;
use itertools::{EitherOrBoth, Itertools};
use node_type::{Child, Children, InternalNode, LeafNode, Node, NodeKey, NodeType};
#[cfg(any(test, feature = "fuzzing"))]
use proptest::arbitrary::Arbitrary;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use rayon::prelude::*;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
    marker::PhantomData,
};

const MAX_PARALLELIZABLE_DEPTH: usize = 2;

// 这里假定状态树按 16 个 shard 划分，shard id 对应 root 下第一层 nibble。
const MIN_LEAF_DEPTH: usize = 1;

/// JMT 与底层节点存储之间的读取接口。
pub trait TreeReader<K> {
    /// 按 `NodeKey` 读取节点；节点不存在时返回错误。
    fn get_node(&self, node_key: &NodeKey) -> Result<Node<K>> {
        self.get_node_with_tag(node_key, "unknown")
    }

    /// 按 `NodeKey` 读取节点，并把 `tag` 传给存储层用于观测和错误上下文。
    fn get_node_with_tag(&self, node_key: &NodeKey, tag: &str) -> Result<Node<K>> {
        self.get_node_option(node_key, tag)?
            .ok_or_else(|| AptosDbError::NotFound(format!("Missing node at {:?}.", node_key)))
    }

    /// 按 `NodeKey` 读取节点；节点不存在时返回 `None`。
    fn get_node_option(&self, node_key: &NodeKey, tag: &str) -> Result<Option<Node<K>>>;

    /// 读取某版本的最右叶子。
    ///
    /// 该接口只用于 restore，前提是恢复中的节点都写在同一版本下。
    fn get_rightmost_leaf(&self, version: Version) -> Result<Option<(NodeKey, LeafNode<K>)>>;
}

pub trait TreeWriter<K>: Send + Sync {
    /// 把一个节点批次写入底层存储。
    fn write_node_batch(&self, node_batch: &HashMap<NodeKey, Node<K>>) -> Result<()>;
}

pub trait Key: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    fn key_size(&self) -> usize;
}

/// `Value` 定义可存入 Jellyfish Merkle tree 的数据类型。
pub trait Value: Clone + CryptoHash + Serialize + DeserializeOwned + Send + Sync {
    fn value_size(&self) -> usize;
}

/// `TestKey` defines the types of data that can be stored in a Jellyfish Merkle tree and used in
/// tests.
#[cfg(any(test, feature = "fuzzing"))]
pub trait TestKey:
    Key + Arbitrary + std::fmt::Debug + Eq + Hash + Ord + PartialOrd + PartialEq + 'static
{
}

/// `TestValue` defines the types of data that can be stored in a Jellyfish Merkle tree and used in
/// tests.
#[cfg(any(test, feature = "fuzzing"))]
pub trait TestValue: Value + Arbitrary + std::fmt::Debug + Eq + PartialEq + 'static {}

impl Key for StateKey {
    fn key_size(&self) -> usize {
        self.size()
    }
}

impl Value for StateValue {
    fn value_size(&self) -> usize {
        self.size()
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl TestKey for StateKey {}

/// 将与其他 DB batch 一起原子写入的 JMT 节点批次。
pub type NodeBatch<K> = HashMap<NodeKey, Node<K>>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeStats {
    pub new_nodes: usize,
    pub new_leaves: usize,
    pub stale_nodes: usize,
    pub stale_leaves: usize,
}

/// 表示某个节点从 `stale_since_version` 开始变为 stale。
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct StaleNodeIndex {
    /// 节点被覆盖并开始 stale 的版本。
    pub stale_since_version: Version,
    /// 指向实际 stale 节点的 [`NodeKey`](node_type/struct.NodeKey.html)。
    pub node_key: NodeKey,
}

/// 一次 JMT 更新产生的节点和 pruning 索引。
///
/// 写路径按 shard 组织新增节点和 stale node index；AptosDB 负责把这些内容与 state value、
/// accumulator 等其他 schema 放进同一提交边界。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TreeUpdateBatch<K> {
    pub node_batch: Vec<Vec<(NodeKey, Node<K>)>>,
    pub stale_node_index_batch: Vec<Vec<StaleNodeIndex>>,
}

impl<K> TreeUpdateBatch<K>
where
    K: Key,
{
    pub fn new() -> Self {
        Self {
            node_batch: vec![vec![]],
            stale_node_index_batch: vec![vec![]],
        }
    }

    pub fn combine(&mut self, other: Self) {
        let Self {
            node_batch,
            stale_node_index_batch,
        } = other;

        self.node_batch.extend(node_batch);
        self.stale_node_index_batch.extend(stale_node_index_batch);
    }

    #[cfg(test)]
    pub fn num_stale_node(&self) -> usize {
        self.stale_node_index_batch.iter().map(Vec::len).sum()
    }

    pub fn put_node(&mut self, node_key: NodeKey, node: Node<K>) {
        self.node_batch[0].push((node_key, node))
    }

    pub fn put_stale_node(&mut self, node_key: NodeKey, stale_since_version: Version) {
        self.stale_node_index_batch[0].push(StaleNodeIndex {
            node_key,
            stale_since_version,
        });
    }
}

/// 对已排序 key-value pairs 中所有 keys，在给定 `nibble_idx` 处每个不同 nibble 的索引范围
/// （含边界）进行迭代。
/// 这些 keys 拥有相同的 HashValue 前缀（直到 nibble_idx）。
struct NibbleRangeIterator<'a, K> {
    sorted_kvs: &'a [(HashValue, K)],
    nibble_idx: usize,
    pos: usize,
}

impl<'a, K> NibbleRangeIterator<'a, K> {
    fn new(sorted_kvs: &'a [(HashValue, K)], nibble_idx: usize) -> Self {
        assert!(nibble_idx < ROOT_NIBBLE_HEIGHT);
        NibbleRangeIterator {
            sorted_kvs,
            nibble_idx,
            pos: 0,
        }
    }
}

impl<K> std::iter::Iterator for NibbleRangeIterator<'_, K> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        let left = self.pos;
        if self.pos < self.sorted_kvs.len() {
            let cur_nibble: u8 = self.sorted_kvs[left].0.nibble(self.nibble_idx);
            let (mut i, mut j) = (left, self.sorted_kvs.len() - 1);
            // 查找 cur_nibble 的最后一个索引。
            while i < j {
                let mid = j - (j - i) / 2;
                if self.sorted_kvs[mid].0.nibble(self.nibble_idx) > cur_nibble {
                    j = mid - 1;
                } else {
                    i = mid;
                }
            }
            self.pos = i + 1;
            Some((left, i))
        } else {
            None
        }
    }
}

/// Jellyfish Merkle tree 数据结构。描述见 [`crate`]。
pub struct JellyfishMerkleTree<'a, R, K> {
    reader: &'a R,
    phantom_value: PhantomData<K>,
}

impl<'a, R, K> JellyfishMerkleTree<'a, R, K>
where
    R: 'a + TreeReader<K> + Sync,
    K: Key,
{
    /// 创建由给定 [`TreeReader`](trait.TreeReader.html) 支撑的 `JellyfishMerkleTree`。
    pub fn new(reader: &'a R) -> Self {
        Self {
            reader,
            phantom_value: PhantomData,
        }
    }

    /// 针对每个 value set：
    /// 应用 `value_set` 后，返回一个批次中的新 nodes 和 values。例如，如果事务 `T_i` 之后，
    /// 持久化存储中 tree 的已提交状态如下：
    ///
    /// ```text
    ///              S_i
    ///             /   \
    ///            .     .
    ///           .       .
    ///          /         \
    ///         o           x
    ///        / \
    ///       A   B
    ///        storage（磁盘）
    /// ```
    ///
    /// 其中 `A` 和 `B` 表示两个相邻账户的状态，`x` 是 tree 中从 root 到 A/B 路径的 sibling
    /// subtree。随后，下一个事务 `T_{i+1}` 产生的 `value_set` 修改了 `x` 下 subtree 中存在的
    /// 其他账户 `C` 和 `D`，此时会在内存中构造新的 partial tree，结构如下：
    ///
    /// ```text
    ///                 S_i      |      S_{i+1}
    ///                /   \     |     /       \
    ///               .     .    |    .         .
    ///              .       .   |   .           .
    ///             /         \  |  /             \
    ///            /           x | /               x'
    ///           o<-------------+-               / \
    ///          / \             |               C   D
    ///         A   B            |
    ///           storage（磁盘）|    cache（内存）
    /// ```
    ///
    /// 有了这种设计，可以查询持久化存储中的全局状态，并基于指定 root hash 和 `value_set`
    /// 生成提议的 tree delta。例如，如果要执行另一个事务 `T_{i+1}'`，可以使用 storage 中的
    /// tree `S_i` 并应用事务 `T_{i+1}` 的 `value_set`。之后，如果 storage 提交返回的 batch，
    /// 状态 `S_{i+1}` 就可通过调用
    /// [`get_with_proof`](struct.JellyfishMerkleTree.html#method.get_with_proof) 从 tree 中读取。
    /// batch 内的任何内容在提交前都无法通过 public interfaces 访问。
    ///
    /// 这里假设总共有 16 个 shards。
    pub fn batch_put_value_set_for_shard(
        &self,
        shard_id: u8,
        value_set: Vec<(HashValue, Option<&(HashValue, K)>)>,
        node_hashes: Option<&HashMap<NibblePath, HashValue>>,
        persisted_version: Option<Version>,
        version: Version,
    ) -> Result<(Node<K>, TreeUpdateBatch<K>)> {
        let deduped_and_sorted_kvs = value_set
            .into_iter()
            .inspect(|kv| {
                assert!(kv.0.nibble(0) == shard_id);
            })
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>();

        // 当前假设总共有 16 个 shards，因此 shard root 的 nibble path 正好包含 1 个 nibble，
        // 即 shard id。这里的 `shard_id << 4` 用于把 shard id 放到第一个 byte 的第一个
        // nibble 中。
        let shard_root_nibble_path = NibblePath::new_odd(vec![shard_id << 4]);
        let shard_root_node_key = NodeKey::new(version, shard_root_nibble_path.clone());

        let mut shard_batch = TreeUpdateBatch::new();
        let shard_root_node_opt = if let Some(persisted_version) = persisted_version {
            THREAD_MANAGER.get_io_pool().install(|| {
                self.batch_insert_at(
                    &NodeKey::new(persisted_version, shard_root_nibble_path),
                    version,
                    deduped_and_sorted_kvs.as_slice(),
                    /*depth=*/ 1,
                    &node_hashes,
                    &mut shard_batch,
                )
            })?
        } else {
            batch_update_subtree(
                &shard_root_node_key,
                version,
                deduped_and_sorted_kvs.as_slice(),
                /*depth=*/ 1,
                &node_hashes,
                &mut shard_batch,
            )?
        };

        let shard_root_node = if let Some(shard_root_node) = shard_root_node_opt {
            shard_batch.put_node(shard_root_node_key, shard_root_node.clone());
            shard_root_node
        } else {
            Node::Null
        };

        Ok((shard_root_node, shard_batch))
    }

    /// 这里假设有 16 个 shards，top levels 只包含 root node。
    pub fn put_top_levels_nodes(
        &self,
        shard_root_nodes: Vec<Node<K>>,
        persisted_version: Option<Version>,
        version: Version,
    ) -> Result<(HashValue, usize, TreeUpdateBatch<K>)> {
        ensure!(
            shard_root_nodes.len() == 16,
            "sharded root nodes {} must be 16",
            shard_root_nodes.len()
        );

        let children = Children::from_sorted(shard_root_nodes.iter().enumerate().filter_map(
            |(i, shard_root_node)| {
                let node_type = shard_root_node.node_type();
                match node_type {
                    NodeType::Null => None,
                    _ => Some((
                        Nibble::from(i as u8),
                        Child::new(shard_root_node.hash(), version, node_type),
                    )),
                }
            },
        ));
        let root_node = if children.is_empty() {
            Node::Null
        } else {
            Node::Internal(InternalNode::new(children))
        };
        APTOS_JELLYFISH_LEAF_COUNT.set(root_node.leaf_count() as i64);

        let root_hash = root_node.hash();
        let leaf_count = root_node.leaf_count();

        let mut tree_update_batch = TreeUpdateBatch::new();
        if let Some(persisted_version) = persisted_version {
            tree_update_batch.put_stale_node(NodeKey::new_empty_path(persisted_version), version);
        }
        tree_update_batch.put_node(NodeKey::new_empty_path(version), root_node);

        Ok((root_hash, leaf_count, tree_update_batch))
    }

    /// 返回每个 shard root 的 node versions；如果 shard 为空则返回 None。
    /// 这里假设有 16 个 shards。
    pub fn get_shard_persisted_versions(
        &self,
        root_persisted_version: Option<Version>,
    ) -> Result<[Option<Version>; 16]> {
        let mut shard_persisted_versions = arr![None; 16];
        if let Some(root_persisted_version) = root_persisted_version {
            let root_node_key = NodeKey::new_empty_path(root_persisted_version);
            let root_node = self.reader.get_node_with_tag(&root_node_key, "commit")?;
            match root_node {
                Node::Internal(root_node) => {
                    for shard_id in 0..16 {
                        if let Some(Child { version, .. }) = root_node.child(Nibble::from(shard_id))
                        {
                            shard_persisted_versions[shard_id as usize] = Some(*version);
                        }
                    }
                },
                Node::Null => (), // Possible in hot state since we start from a non-zero version.
                _ => {
                    unreachable!("Assume the db doesn't have exactly 1 state.")
                },
            }
        }

        Ok(shard_persisted_versions)
    }

    fn batch_insert_at(
        &self,
        node_key: &NodeKey,
        version: Version,
        kvs: &[(HashValue, Option<&(HashValue, K)>)],
        depth: usize,
        hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
        batch: &mut TreeUpdateBatch<K>,
    ) -> Result<Option<Node<K>>> {
        let node_opt = self.reader.get_node_option(node_key, "commit")?;

        if node_opt.is_some() {
            batch.put_stale_node(node_key.clone(), version);
        }

        if kvs.is_empty() {
            return Ok(node_opt);
        }

        match node_opt {
            Some(Node::Internal(internal_node)) => {
                // 旧 internal node 有较小概率仍保持不变。
                // 从这个 internal node 遍历所有被 `kvs` 触及的路径。
                let range_iter = NibbleRangeIterator::new(kvs, depth);
                let new_child_nodes_or_deletes: Vec<_> = if depth <= MAX_PARALLELIZABLE_DEPTH {
                    range_iter
                        .collect::<Vec<_>>()
                        .par_iter()
                        .map(|(left, right)| {
                            let mut sub_batch = TreeUpdateBatch::new();
                            Ok((
                                self.insert_at_child(
                                    node_key,
                                    &internal_node,
                                    version,
                                    kvs,
                                    *left,
                                    *right,
                                    depth,
                                    hash_cache,
                                    &mut sub_batch,
                                )?,
                                sub_batch,
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?
                        .into_iter()
                        .map(|(ret, sub_batch)| {
                            batch.combine(sub_batch);
                            ret
                        })
                        .collect()
                } else {
                    range_iter
                        .map(|(left, right)| {
                            self.insert_at_child(
                                node_key,
                                &internal_node,
                                version,
                                kvs,
                                left,
                                right,
                                depth,
                                hash_cache,
                                batch,
                            )
                        })
                        .collect::<Result<_>>()?
                };

                let children: Vec<_> = internal_node
                    .children_sorted()
                    .merge_join_by(new_child_nodes_or_deletes, |(n, _), (m, _)| (*n).cmp(m))
                    .filter(|old_or_new| {
                        !matches!(
                            old_or_new,
                            EitherOrBoth::Right((_, None)) | EitherOrBoth::Both((_, _), (_, None))
                        )
                    })
                    .collect();

                if children.is_empty() {
                    // 所有 children 都已删除。
                    return Ok(None);
                }

                if children.len() == 1 {
                    // 只剩一个 child；它可能是需要上提一层的 leaf node。
                    let only_child = children.first().unwrap();
                    match only_child {
                        EitherOrBoth::Left((nibble, old_child)) => {
                            if old_child.is_leaf() {
                                // 这是旧 leaf。
                                let child_key =
                                    node_key.gen_child_node_key(old_child.version, **nibble);
                                let node = self.reader.get_node_with_tag(&child_key, "commit")?;
                                batch.put_stale_node(child_key, version);
                                return Ok(Some(node));
                            }
                        },
                        EitherOrBoth::Right((_nibble, new_node))
                        | EitherOrBoth::Both((_, _), (_nibble, new_node)) => {
                            let new_node =
                                new_node.as_ref().expect("Deletion already filtered out.");
                            if new_node.is_leaf() {
                                // 这是新 leaf。
                                return Ok(Some(new_node.clone()));
                            }
                        },
                    }
                }

                let children = children.into_iter().map(|old_or_new| {
                    match old_or_new {
                        // 旧 child。
                        EitherOrBoth::Left((nibble, old_child)) => (*nibble, old_child.clone()),
                        // 新增或已更新的 child。
                        EitherOrBoth::Right((nibble, new_node))
                        | EitherOrBoth::Both((_, _), (nibble, new_node)) => {
                            let new_node =
                                new_node.as_ref().expect("Deletion already filtered out.");
                            let child_key = node_key.gen_child_node_key(version, nibble);
                            batch.put_node(child_key, new_node.clone());
                            let child =
                                Child::for_node(node_key, nibble, new_node, hash_cache, version);
                            (nibble, child)
                        },
                    }
                });

                let new_internal_node = InternalNode::new(Children::from_sorted(children));
                Ok(Some(new_internal_node.into()))
            },
            Some(Node::Leaf(leaf_node)) => batch_update_subtree_with_existing_leaf(
                node_key, version, leaf_node, kvs, depth, hash_cache, batch,
            ),
            None => {
                ensure!(
                    depth <= MIN_LEAF_DEPTH,
                    "Null node can only exist at top levels."
                );
                batch_update_subtree(node_key, version, kvs, depth, hash_cache, batch)
            },
            _ => unreachable!(),
        }
    }

    fn insert_at_child(
        &self,
        node_key: &NodeKey,
        internal_node: &InternalNode,
        version: Version,
        kvs: &[(HashValue, Option<&(HashValue, K)>)],
        left: usize,
        right: usize,
        depth: usize,
        hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
        batch: &mut TreeUpdateBatch<K>,
    ) -> Result<(Nibble, Option<Node<K>>)> {
        let child_index = kvs[left].0.get_nibble(depth);
        let child = internal_node.child(child_index);

        let new_child_node_option = match child {
            Some(child) => self.batch_insert_at(
                &node_key.gen_child_node_key(child.version, child_index),
                version,
                &kvs[left..=right],
                depth + 1,
                hash_cache,
                batch,
            )?,
            None => batch_update_subtree(
                &node_key.gen_child_node_key(version, child_index),
                version,
                &kvs[left..=right],
                depth + 1,
                hash_cache,
                batch,
            )?,
        };

        Ok((child_index, new_child_node_option))
    }

    /// This is a convenient function for test only, without providing the node hash
    /// cache and assuming the base version is the immediate previous version.
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn put_value_set_test(
        &self,
        value_set: Vec<(HashValue, Option<&(HashValue, K)>)>,
        version: Version,
    ) -> Result<(HashValue, TreeUpdateBatch<K>)> {
        let mut tree_update_batch = TreeUpdateBatch::new();
        let mut shard_root_nodes = Vec::with_capacity(16);
        for shard_id in 0..16 {
            let value_set_for_shard = value_set
                .iter()
                .filter(|(k, _v)| k.nibble(0) == shard_id)
                .cloned()
                .collect();
            let (shard_root_node, shard_batch) = self.batch_put_value_set_for_shard(
                shard_id,
                value_set_for_shard,
                None,
                version.checked_sub(1),
                version,
            )?;

            tree_update_batch.combine(shard_batch);
            shard_root_nodes.push(shard_root_node);
        }

        let (root_hash, _leaf_count, top_levels_batch) =
            self.put_top_levels_nodes(shard_root_nodes, version.checked_sub(1), version)?;
        tree_update_batch.combine(top_levels_batch);

        Ok((root_hash, tree_update_batch))
    }

    /// 返回 value（如果适用）及其对应的 merkle proof。
    pub fn get_with_proof(
        &self,
        key: HashValue,
        version: Version,
    ) -> Result<(Option<(HashValue, (K, Version))>, SparseMerkleProof)> {
        self.get_with_proof_ext(&key, version, 0)
            .map(|(value, proof_ext)| (value, proof_ext.into()))
    }

    pub fn get_with_proof_ext(
        &self,
        key: &HashValue,
        version: Version,
        target_root_depth: usize,
    ) -> Result<(Option<(HashValue, (K, Version))>, SparseMerkleProofExt)> {
        // 空树只返回不含 sibling hash 的 proof。
        let mut next_node_key = NodeKey::new_empty_path(version);
        let mut out_siblings = Vec::with_capacity(8); // reduces reallocation
        let nibble_path = NibblePath::new_even(key.to_vec());
        let mut nibble_iter = nibble_path.nibbles();

        // 这里有意限制循环次数，避免树结构中潜在的循环图 bug。
        for nibble_depth in 0..=ROOT_NIBBLE_HEIGHT {
            let next_node = self
                .reader
                .get_node_with_tag(&next_node_key, "get_proof")
                .map_err(|err| {
                    if nibble_depth == 0 {
                        AptosDbError::MissingRootError(version)
                    } else {
                        err
                    }
                })?;
            match next_node {
                Node::Internal(internal_node) => {
                    if internal_node.leaf_count() == 1 {
                        // 逻辑上这个节点应是 leaf node；它因 sharding 被下推，
                        // 因此跳过 siblings。
                        let (only_child_nibble, Child { version, .. }) =
                            internal_node.children_sorted().next().unwrap();
                        next_node_key =
                            next_node_key.gen_child_node_key(*version, *only_child_nibble);
                        continue;
                    }
                    let queried_child_index = nibble_iter
                        .next()
                        .ok_or_else(|| AptosDbError::Other("ran out of nibbles".to_string()))?;
                    let child_node_key = internal_node.get_child_with_siblings(
                        &next_node_key,
                        queried_child_index,
                        Some(self.reader),
                        &mut out_siblings,
                        nibble_depth * 4,
                        target_root_depth,
                    )?;
                    next_node_key = match child_node_key {
                        Some(node_key) => node_key,
                        None => {
                            return Ok((
                                None,
                                SparseMerkleProofExt::new_partial(
                                    None,
                                    out_siblings,
                                    target_root_depth,
                                ),
                            ));
                        },
                    };
                },
                Node::Leaf(leaf_node) => {
                    return Ok((
                        if leaf_node.account_key() == key {
                            Some((leaf_node.value_hash(), leaf_node.value_index().clone()))
                        } else {
                            None
                        },
                        SparseMerkleProofExt::new_partial(
                            Some(leaf_node.into()),
                            out_siblings,
                            target_root_depth,
                        ),
                    ));
                },
                Node::Null => {
                    return Ok((None, SparseMerkleProofExt::new(None, vec![])));
                },
            }
        }
        db_other_bail!("Jellyfish Merkle tree has cyclic graph inside.");
    }

    /// 获取证明：直到 `rightmost_key_to_prove` 为止的一组 keys 在 `version` 存在。
    pub fn get_range_proof(
        &self,
        rightmost_key_to_prove: HashValue,
        version: Version,
    ) -> Result<SparseMerkleRangeProof> {
        let (account, proof) = self.get_with_proof(rightmost_key_to_prove, version)?;
        ensure!(account.is_some(), "rightmost_key_to_prove must exist.");

        let siblings = proof
            .siblings()
            .iter()
            .zip(rightmost_key_to_prove.iter_bits())
            .filter_map(|(sibling, bit)| {
                // 只需要保留右侧 siblings。
                if !bit {
                    Some(*sibling)
                } else {
                    None
                }
            })
            .rev()
            .collect();
        Ok(SparseMerkleRangeProof::new(siblings))
    }

    #[cfg(test)]
    pub fn get(&self, key: HashValue, version: Version) -> Result<Option<HashValue>> {
        Ok(self.get_with_proof(key, version)?.0.map(|x| x.0))
    }

    fn get_root_node(&self, version: Version) -> Result<Node<K>> {
        self.get_root_node_option(version)?.ok_or_else(|| {
            AptosDbError::NotFound(format!("Root node not found for version {}.", version))
        })
    }

    fn get_root_node_option(&self, version: Version) -> Result<Option<Node<K>>> {
        let root_node_key = NodeKey::new_empty_path(version);
        self.reader.get_node_option(&root_node_key, "get_root")
    }

    pub fn get_root_hash(&self, version: Version) -> Result<HashValue> {
        self.get_root_node(version).map(|n| n.hash())
    }

    pub fn get_root_hash_option(&self, version: Version) -> Result<Option<HashValue>> {
        Ok(self.get_root_node_option(version)?.map(|n| n.hash()))
    }

    pub fn get_leaf_count(&self, version: Version) -> Result<usize> {
        self.get_root_node(version).map(|n| n.leaf_count())
    }

    pub fn get_all_nodes_referenced(&self, version: Version) -> Result<Vec<NodeKey>> {
        let mut out_keys = vec![];
        self.get_all_nodes_referenced_impl(NodeKey::new_empty_path(version), &mut out_keys)?;
        Ok(out_keys)
    }

    fn get_all_nodes_referenced_impl(
        &self,
        key: NodeKey,
        out_keys: &mut Vec<NodeKey>,
    ) -> Result<()> {
        match self.reader.get_node(&key)? {
            Node::Internal(internal_node) => {
                for (child_nibble, child) in internal_node.children_sorted() {
                    self.get_all_nodes_referenced_impl(
                        key.gen_child_node_key(child.version, *child_nibble),
                        out_keys,
                    )?;
                }
            },
            Node::Leaf(_) | Node::Null => {},
        };

        out_keys.push(key);
        Ok(())
    }
}

/// 如果提供了 cache，就从 cache 取 node hash；否则（仅测试用）现场计算。
fn get_hash<K>(
    node_key: &NodeKey,
    node: &Node<K>,
    hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
) -> HashValue
where
    K: Key,
{
    if let Some(cache) = hash_cache {
        match cache.get(node_key.nibble_path()) {
            Some(hash) => *hash,
            None => {
                COUNTER.inc_with(&["get_hash_miss"]);
                node.hash()
            },
        }
    } else {
        node.hash()
    }
}

fn batch_update_subtree<K>(
    node_key: &NodeKey,
    version: Version,
    kvs: &[(HashValue, Option<&(HashValue, K)>)],
    depth: usize,
    hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
    batch: &mut TreeUpdateBatch<K>,
) -> Result<Option<Node<K>>>
where
    K: Key,
{
    if kvs.len() == 1 {
        if let (key, Some((value_hash, state_key))) = kvs[0] {
            if depth >= MIN_LEAF_DEPTH {
                // 仅当节点位于 shard 中时才创建 leaf node。
                let new_leaf_node = Node::new_leaf(key, *value_hash, (state_key.clone(), version));
                return Ok(Some(new_leaf_node));
            }
        } else {
            // 删除操作返回空树。
            return Ok(None);
        }
    }

    let mut children = vec![];
    for (left, right) in NibbleRangeIterator::new(kvs, depth) {
        let child_index = kvs[left].0.get_nibble(depth);
        let child_node_key = node_key.gen_child_node_key(version, child_index);
        if let Some(new_child_node) = batch_update_subtree(
            &child_node_key,
            version,
            &kvs[left..=right],
            depth + 1,
            hash_cache,
            batch,
        )? {
            children.push((child_index, new_child_node))
        }
    }
    if children.is_empty() {
        Ok(None)
    } else if children.len() == 1 && children[0].1.is_leaf() && depth >= MIN_LEAF_DEPTH {
        let (_, child) = children.pop().expect("Must exist");
        Ok(Some(child))
    } else {
        let new_internal_node = InternalNode::new(Children::from_sorted(children.into_iter().map(
            |(child_index, new_child_node)| {
                let new_child_node_key = node_key.gen_child_node_key(version, child_index);
                let result = (
                    child_index,
                    Child::new(
                        get_hash(&new_child_node_key, &new_child_node, hash_cache),
                        version,
                        new_child_node.node_type(),
                    ),
                );
                batch.put_node(new_child_node_key, new_child_node);
                result
            },
        )));
        Ok(Some(new_internal_node.into()))
    }
}

fn batch_update_subtree_with_existing_leaf<K>(
    node_key: &NodeKey,
    version: Version,
    existing_leaf_node: LeafNode<K>,
    kvs: &[(HashValue, Option<&(HashValue, K)>)],
    depth: usize,
    hash_cache: &Option<&HashMap<NibblePath, HashValue>>,
    batch: &mut TreeUpdateBatch<K>,
) -> Result<Option<Node<K>>>
where
    K: Key,
{
    let existing_leaf_key = existing_leaf_node.account_key();

    if kvs.len() == 1 && &kvs[0].0 == existing_leaf_key {
        if let (key, Some((value_hash, state_key))) = kvs[0] {
            let new_leaf_node = Node::new_leaf(key, *value_hash, (state_key.clone(), version));
            Ok(Some(new_leaf_node))
        } else {
            APTOS_JELLYFISH_LEAF_DELETION_COUNT.inc();
            Ok(None)
        }
    } else {
        let existing_leaf_bucket = existing_leaf_key.get_nibble(depth);
        let mut isolated_existing_leaf = true;
        let mut children = vec![];
        for (left, right) in NibbleRangeIterator::new(kvs, depth) {
            let child_index = kvs[left].0.get_nibble(depth);
            let child_node_key = node_key.gen_child_node_key(version, child_index);
            if let Some(new_child_node) = if existing_leaf_bucket == child_index {
                isolated_existing_leaf = false;
                batch_update_subtree_with_existing_leaf(
                    &child_node_key,
                    version,
                    existing_leaf_node.clone(),
                    &kvs[left..=right],
                    depth + 1,
                    hash_cache,
                    batch,
                )?
            } else {
                batch_update_subtree(
                    &child_node_key,
                    version,
                    &kvs[left..=right],
                    depth + 1,
                    hash_cache,
                    batch,
                )?
            } {
                children.push((child_index, new_child_node));
            }
        }
        if isolated_existing_leaf {
            children.push((existing_leaf_bucket, existing_leaf_node.into()));
            children.sort_by_key(|(n, _)| *n)
        }

        if children.is_empty() {
            Ok(None)
        } else if children.len() == 1 && children[0].1.is_leaf() && depth >= MIN_LEAF_DEPTH {
            let (_, child) = children.pop().expect("Must exist");
            Ok(Some(child))
        } else {
            let children = children.into_iter().map(|(child_index, new_child_node)| {
                let new_child_node_key = node_key.gen_child_node_key(version, child_index);
                let result = (
                    child_index,
                    Child::new(
                        get_hash(&new_child_node_key, &new_child_node, hash_cache),
                        version,
                        new_child_node.node_type(),
                    ),
                );
                batch.put_node(new_child_node_key, new_child_node);
                result
            });
            let new_internal_node = InternalNode::new(Children::from_sorted(children));

            Ok(Some(new_internal_node.into()))
        }
    }
}

trait NibbleExt {
    fn get_nibble(&self, index: usize) -> Nibble;
    fn common_prefix_nibbles_len(&self, other: HashValue) -> usize;
}

impl NibbleExt for HashValue {
    /// 返回第 `index` 个 nibble。
    fn get_nibble(&self, index: usize) -> Nibble {
        Nibble::from(
            if index.is_multiple_of(2) {
                self[index / 2] >> 4
            } else {
                self[index / 2] & 0x0F
            },
        )
    }

    /// 返回 `self` 与 `other` 的公共前缀长度，单位为 nibbles。
    fn common_prefix_nibbles_len(&self, other: HashValue) -> usize {
        self.common_prefix_bits_len(other) / 4
    }
}

#[cfg(test)]
mod test {
    use super::NibbleExt;
    use aptos_crypto::hash::{HashValue, TestOnlyHash};
    use aptos_types::nibble::Nibble;

    #[test]
    fn test_common_prefix_nibbles_len() {
        {
            let hash1 = b"hello".test_only_hash();
            let hash2 = b"HELLO".test_only_hash();
            assert_eq!(hash1[0], 0b0011_0011);
            assert_eq!(hash2[0], 0b1011_1000);
            assert_eq!(hash1.common_prefix_nibbles_len(hash2), 0);
        }
        {
            let hash1 = b"hello".test_only_hash();
            let hash2 = b"world".test_only_hash();
            assert_eq!(hash1[0], 0b0011_0011);
            assert_eq!(hash2[0], 0b0100_0010);
            assert_eq!(hash1.common_prefix_nibbles_len(hash2), 0);
        }
        {
            let hash1 = b"hello".test_only_hash();
            let hash2 = b"100011001000".test_only_hash();
            assert_eq!(hash1[0], 0b0011_0011);
            assert_eq!(hash2[0], 0b0011_0011);
            assert_eq!(hash1[1], 0b0011_1000);
            assert_eq!(hash2[1], 0b0010_0010);
            assert_eq!(hash1.common_prefix_nibbles_len(hash2), 2);
        }
        {
            let hash1 = b"hello".test_only_hash();
            let hash2 = b"hello".test_only_hash();
            assert_eq!(
                hash1.common_prefix_nibbles_len(hash2),
                HashValue::LENGTH * 2
            );
        }
    }

    #[test]
    fn test_get_nibble() {
        let hash = b"hello".test_only_hash();
        assert_eq!(hash.get_nibble(0), Nibble::from(3));
        assert_eq!(hash.get_nibble(1), Nibble::from(3));
        assert_eq!(hash.get_nibble(2), Nibble::from(3));
        assert_eq!(hash.get_nibble(3), Nibble::from(8));
        assert_eq!(hash.get_nibble(62), Nibble::from(9));
        assert_eq!(hash.get_nibble(63), Nibble::from(2));
    }
}
