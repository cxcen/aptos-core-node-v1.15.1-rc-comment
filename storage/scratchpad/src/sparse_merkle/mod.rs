// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块实现执行器使用的内存 Sparse Merkle Tree。
//!
//! 它只保存未提交交易修改过的一小部分状态，并把其余路径表示为已知 hash 的 unknown
//! subtree。执行交易 `T_i` 时，如果基于已提交状态修改账户 A，会得到如下结构：
//! ```text
//!              S_i
//!             /   \
//!            o     y
//!           / \
//!          x   A
//! ```
//! 其中 A 是账户的新状态，x/y 是从 root 到 A 路径上的 sibling。
//!
//! 每个 `SparseMerkleTree` 构造后不可变。下一笔交易 `T_{i+1}` 如果修改位于 y 子树下的 B，
//! 会生成一个新 generation，并复用旧 generation 中未变化的节点：
//! ```text
//!                 S_i        S_{i+1}
//!                /   \      /       \
//!               /     y   /          \
//!              / _______/             \
//!             //                       \
//!            o                          y'
//!           / \                        / \
//!          x   A                      z   B
//! ```
//!
//! 这种结构让执行器查询全局状态时同时看到未提交输出：使用 `S_i` 可读到 A 的新值，未命中
//! 内存节点时再回到底层 storage。使用 `S_{i+1}` 则能同时看到 A 和 B 的更新。
//!
//! 每个 generation 通过 `Arc<Inner>` 持有 root 和子 generation 链。新 generation 的 root
//! 递归强引用本 generation 创建的节点，对旧 generation 节点只保留 weak handle 和 hash。
//! 因此：依赖链上的 base tree 会保活尚需查询的节点；持久化后可把 root/base 降级为 weak，
//! 允许后台 dropper 释放大子树；缓存仍可短期强引用已持久化节点以减少 DB 读取。
//!
//! 该结构有两个用途。第一，为基于 leader 的共识执行构建交易树：
//! ```text
//! 已提交 -> T5 -> T6  -> T7
//!              └---> T6' -> T7'
//!                    └----> T7"
//! ```
//! T5 执行后，其修改子树会成为 T6 的 base，保证后续交易能看到前序未提交输出。
//!
//! 第二，执行完 `T_i` 后可直接计算 `S_i` root hash，用于验证执行下一笔交易时读取的 proof。

// See https://play.rust-lang.org/?version=stable&mode=debug&edition=2018&gist=e9c4c53eb80b30d09112fcfb07d481e7
#![allow(clippy::let_and_return)]
// See https://play.rust-lang.org/?version=stable&mode=debug&edition=2018&gist=795cd4f459f1d4a0005a99650726834b
#![allow(clippy::while_let_loop)]

pub mod dropper;
mod metrics;
mod node;
#[cfg(test)]
mod sparse_merkle_test;
#[cfg(any(test, feature = "bench", feature = "fuzzing"))]
pub mod test_utils;
mod updater;
pub mod utils;

use crate::sparse_merkle::{
    dropper::SUBTREE_DROPPER,
    metrics::{GENERATION, TIMER},
    node::{NodeInner, SubTree},
    updater::SubTreeUpdater,
    utils::get_state_shard_id,
};
use aptos_crypto::{hash::SPARSE_MERKLE_PLACEHOLDER_HASH, HashValue};
use aptos_infallible::Mutex;
use aptos_metrics_core::{IntGaugeVecHelper, TimerHelper};
use aptos_types::{
    nibble::{nibble_path::NibblePath, Nibble},
    proof::SparseMerkleProofExt,
    state_store::state_key::StateKey,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use thiserror::Error;

type NodePosition = bitvec::vec::BitVec<u8, bitvec::order::Msb0>;
const BITS_IN_NIBBLE: usize = 4;
const BITS_IN_BYTE: usize = 8;

/// sparse merkle tree 的内部共享状态。
///
/// `SparseMerkleTree` clone 只复制 `Arc<Inner>`；只要后续 generation 或 frozen view 仍引用
/// 这个 `Inner`，其 root 和 child generation 链就不会被释放。
#[derive(Debug)]
struct Inner {
    root: Option<SubTree>,
    children: Mutex<Vec<Arc<Inner>>>,
    family: HashValue,
    generation: u64,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // root 递归释放最慢，交给后台线程异步 drop，避免阻塞当前执行线程。
        SUBTREE_DROPPER.schedule_drop(self.root.take());

        let mut stack = self.drain_children_for_drop();
        while let Some(descendant) = stack.pop() {
            if Arc::strong_count(&descendant) == 1 {
                // 当前 `Arc` 是唯一强引用；释放它会递归 drop 后代。先抽干后代 children，
                // 打断长链，降低递归析构导致栈溢出的风险。
                stack.extend(descendant.drain_children_for_drop());
            }
        }

        // dummy/empty tree 不记录 generation 指标，避免噪声。
        if self.generation > 0 {
            self.log_generation("drop");
        }
    }
}

impl Inner {
    fn new(root: SubTree) -> Arc<Self> {
        let family = HashValue::random();
        let me = Arc::new(Self {
            root: Some(root),
            children: Mutex::new(Vec::new()),
            family,
            generation: 0,
        });

        me
    }

    fn root(&self) -> &SubTree {
        // root 只会在 Drop 中被 take 掉，正常生命周期内必须存在。
        self.root.as_ref().expect("Root must exist.")
    }

    fn spawn(self: &Arc<Self>, child_root: SubTree) -> Arc<Self> {
        let child = Arc::new(Self {
            root: Some(child_root),
            children: Mutex::new(Vec::new()),
            family: self.family,
            generation: self.generation + 1,
        });
        self.children.lock().push(child.clone());

        child
    }

    fn drain_children_for_drop(&self) -> Vec<Arc<Self>> {
        self.children.lock().drain(..).collect()
    }

    fn log_generation(&self, name: &'static str) {
        GENERATION.set_with(&[name], self.generation as i64);
    }
}

/// 内存 sparse Merkle tree。
#[derive(Clone, Debug)]
pub struct SparseMerkleTree {
    inner: Arc<Inner>,
}

impl SparseMerkleTree {
    /// 用一个 root hash 构造 sparse Merkle tree。
    ///
    /// 重启后 scratchpad 与 storage 状态一致时，内存中只需要保存 root hash；非空 root 会被
    /// 表示为 unknown subtree，后续读取再通过 proof 展开。
    pub fn new(root_hash: HashValue) -> Self {
        let root = if root_hash != *SPARSE_MERKLE_PLACEHOLDER_HASH {
            SubTree::new_unknown(root_hash)
        } else {
            SubTree::new_empty()
        };

        Self {
            inner: Inner::new(root),
        }
    }

    #[cfg(test)]
    fn new_test(root_hash: HashValue) -> Self {
        Self::new(root_hash)
    }

    pub fn new_empty() -> Self {
        Self {
            inner: Inner::new(SubTree::new_empty()),
        }
    }

    pub fn has_same_root_hash(&self, other: &Self) -> bool {
        self.root_hash() == other.root_hash()
    }

    pub fn freeze(&self, base_smt: &SparseMerkleTree) -> FrozenSparseMerkleTree {
        assert!(base_smt.is_family(self));

        self.log_generation("freeze");
        base_smt.log_generation("oldest");

        FrozenSparseMerkleTree {
            base_smt: base_smt.clone(),
            base_generation: base_smt.generation(),
            smt: self.clone(),
        }
    }

    pub fn log_generation(&self, name: &'static str) {
        self.inner.log_generation(name)
    }

    #[cfg(test)]
    fn new_with_root(root: SubTree) -> Self {
        Self {
            inner: Inner::new(root),
        }
    }

    fn root_weak(&self) -> SubTree {
        self.inner.root().weak()
    }

    /// 返回当前 tree root hash。
    pub fn root_hash(&self) -> HashValue {
        self.inner.root().hash()
    }

    fn generation(&self) -> u64 {
        self.inner.generation
    }

    pub fn is_the_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn is_family(&self, other: &Self) -> bool {
        self.inner.family == other.inner.family
    }

    pub fn is_descendant_of(&self, other: &Self) -> bool {
        self.is_family(other) && self.generation() >= other.generation()
    }

    /// 比较旧/新 SMT，返回两者之间新创建的节点 hash。
    ///
    /// 当前实现假定总共有 16 个 shard，`shard_id` 对应 key hash 的第一个 nibble。
    pub fn new_node_hashes_since(
        &self,
        since_smt: &Self,
        shard_id: u8,
    ) -> HashMap<NibblePath, HashValue> {
        let _timer = TIMER.timer_with(&["new_node_hashes_since"]);

        assert!(since_smt.is_family(self));

        let mut node_hashes = HashMap::new();
        let mut subtree = self.root_weak();
        let mut pos = NodePosition::with_capacity(HashValue::LENGTH_IN_BITS);
        let since_generation = since_smt.generation() + 1;
        // 先检查顶层 4 个 bit：如果遇到目标 shard 内的 leaf，可直接收集并返回；
        // 否则到达第 5 层后，当前子树及其后代都属于目标 shard。
        for i in (0..4).rev() {
            if let Some(node) = subtree.get_node_if_in_mem(since_generation) {
                match node.inner() {
                    NodeInner::Internal(internal_node) => {
                        subtree = match (shard_id >> i) & 1 {
                            0 => {
                                pos.push(false);
                                internal_node.left.weak()
                            },
                            1 => {
                                pos.push(true);
                                internal_node.right.weak()
                            },
                            _ => {
                                unreachable!()
                            },
                        }
                    },
                    NodeInner::Leaf(leaf_node) => {
                        if get_state_shard_id(leaf_node.key()) == shard_id {
                            let mut nibble_path = NibblePath::new_even(vec![]);
                            nibble_path.push(Nibble::from(shard_id));
                            node_hashes.insert(nibble_path, subtree.hash());
                        }
                        return node_hashes;
                    },
                }
            } else {
                return node_hashes;
            }
        }
        Self::new_node_hashes_since_impl(
            subtree,
            since_smt.generation() + 1,
            &mut pos,
            &mut node_hashes,
        );
        node_hashes
    }

    /// 递归收集 JMT partial node 更新所需的新增节点 hash。
    fn new_node_hashes_since_impl(
        subtree: SubTree,
        since_generation: u64,
        pos: &mut NodePosition,
        node_hashes: &mut HashMap<NibblePath, HashValue>,
    ) {
        if let Some(node) = subtree.get_node_if_in_mem(since_generation) {
            let is_nibble = if let Some(path) = Self::maybe_to_nibble_path(pos) {
                node_hashes.insert(path, subtree.hash());
                true
            } else {
                false
            };
            match node.inner() {
                NodeInner::Internal(internal_node) => {
                    let depth = pos.len();
                    pos.push(false);
                    Self::new_node_hashes_since_impl(
                        internal_node.left.weak(),
                        since_generation,
                        pos,
                        node_hashes,
                    );
                    *pos.get_mut(depth).unwrap() = true;
                    Self::new_node_hashes_since_impl(
                        internal_node.right.weak(),
                        since_generation,
                        pos,
                        node_hashes,
                    );
                    pos.pop();
                },
                NodeInner::Leaf(leaf_node) => {
                    let mut path = NibblePath::new_even(leaf_node.key().to_vec());
                    if !is_nibble {
                        path.truncate(pos.len() / BITS_IN_NIBBLE + 1);
                        node_hashes.insert(path, subtree.hash());
                    }
                },
            }
        }
    }

    fn maybe_to_nibble_path(pos: &NodePosition) -> Option<NibblePath> {
        assert!(pos.len() <= HashValue::LENGTH_IN_BITS);

        if pos.len().is_multiple_of(BITS_IN_NIBBLE) {
            let mut bytes = pos.clone().into_vec();
            if pos.len().is_multiple_of(BITS_IN_BYTE) {
                Some(NibblePath::new_even(bytes))
            } else {
                // `BitVec` 未使用 bit 未初始化；置 0 以保证 odd nibble path 编码稳定。
                if let Some(b) = bytes.last_mut() {
                    *b &= 0xF0
                }

                Some(NibblePath::new_odd(bytes))
            }
        } else {
            None
        }
    }
}

/// In tests and benchmark, reference to ancestors are manually managed
#[cfg(any(feature = "fuzzing", feature = "bench", test))]
impl SparseMerkleTree {
    pub fn freeze_self_and_update(
        &self,
        updates: Vec<(HashValue, Option<HashValue>)>,
        proof_reader: &impl ProofRead,
    ) -> Result<Self, UpdateError> {
        self.clone()
            .freeze(self)
            .batch_update(updates.iter(), proof_reader)
            .map(FrozenSparseMerkleTree::unfreeze)
    }

    pub fn freeze_self_and_get(&self, key: HashValue) -> StateStoreStatus {
        self.clone().freeze(self).get(key)
    }
}

impl Default for SparseMerkleTree {
    fn default() -> Self {
        SparseMerkleTree::new_empty()
    }
}

/// `AccountStatus` 描述从这个 SparseMerkleTree 查询账户的结果。
#[derive(Debug, Eq, PartialEq)]
pub enum StateStoreStatus {
    /// 条目存在于树中，因此可以直接给出其值。
    ExistsInScratchPad(HashValue),

    /// 条目既不存在于树中，也不存在于 DB 中。
    /// 搜索到达空节点，或到达属于其他账户的叶子节点时会出现这种情况。
    DoesNotExist,

    /// 从根到叶子地址的路径上，树节点只存在到 `depth`，剩余部分需要查询 DB。
    UnknownSubtreeRoot { hash: HashValue, depth: usize },
}

/// 这里本可使用 `AsRef<HashValue>`，但 `HashValue` 已经实现 `AsRef<[u8; 32]>`
/// 和 `Deref<[u8; 32]>`；如果再添加 `AsRef<HashValue>`，调用点需要大量调整。
pub trait HashValueRef {
    fn hash_ref(&self) -> &HashValue;
}

impl HashValueRef for HashValue {
    fn hash_ref(&self) -> &HashValue {
        self
    }
}

impl HashValueRef for &HashValue {
    fn hash_ref(&self) -> &HashValue {
        self
    }
}

impl HashValueRef for &StateKey {
    fn hash_ref(&self) -> &HashValue {
        self.crypto_hash_ref()
    }
}

/// 在整个生命周期内，in-mem nodes 不会被 drop，因为结构体内部持有 oldest SMT 的引用。
#[derive(Clone, Debug)]
pub struct FrozenSparseMerkleTree {
    pub base_smt: SparseMerkleTree,
    pub base_generation: u64,
    pub smt: SparseMerkleTree,
}

impl FrozenSparseMerkleTree {
    fn spawn(&self, child_root: SubTree) -> Self {
        let smt = SparseMerkleTree {
            inner: self.smt.inner.spawn(child_root),
        };
        smt.log_generation("spawn");

        Self {
            base_smt: self.base_smt.clone(),
            base_generation: self.base_generation,
            smt,
        }
    }

    pub fn unfreeze(self) -> SparseMerkleTree {
        self.smt
    }

    pub fn root_hash(&self) -> HashValue {
        self.smt.root_hash()
    }

    /// 应用 `updates` 构造新的 Sparse Merkle Tree；这些更新视为同时发生。
    /// 由于 tree 不可变，已有 tree 保持不变，并且可能与返回的新 tree 共享部分节点。
    pub fn batch_update<'a>(
        &self,
        updates: impl Iterator<Item = &'a (impl HashValueRef + 'a, Option<impl HashValueRef + 'a>)>,
        proof_reader: &impl ProofRead,
    ) -> Result<Self, UpdateError> {
        // 使用 btree map 展平、去重并排序 updates；不同 versions 的 updates 可能命中同一
        // address，这种情况下后者总是覆盖前者。
        let kvs = updates
            .map(|(k, v)| (k.hash_ref(), v.as_ref().map(|v| v.hash_ref())))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>();

        self.batch_update_sorted_uniq(&kvs, proof_reader)
    }

    pub fn batch_update_sorted_uniq<'a, K, V>(
        &self,
        sorted_unique_updates: &'a [(K, Option<V>)],
        proof_reader: &impl ProofRead,
    ) -> Result<Self, UpdateError>
    where
        K: 'a + HashValueRef + Sync,
        V: 'a + HashValueRef + Sync,
    {
        if sorted_unique_updates.is_empty() {
            Ok(self.clone())
        } else {
            let current_root = self.smt.root_weak();
            let root = SubTreeUpdater::update(
                current_root,
                sorted_unique_updates,
                proof_reader,
                self.smt.inner.generation + 1,
            )?;
            Ok(self.spawn(root))
        }
    }

    /// Queries a `key` in this `SparseMerkleTree`.
    #[cfg(any(feature = "fuzzing", feature = "bench", test))]
    fn get(&self, key: HashValue) -> StateStoreStatus {
        let mut subtree = self.smt.root_weak();
        let mut bits = key.iter_bits();
        let mut next_depth = 0;

        loop {
            next_depth += 1;
            match subtree {
                SubTree::Empty => return StateStoreStatus::DoesNotExist,
                SubTree::NonEmpty { hash, root: _ } => {
                    match subtree.get_node_if_in_mem(self.base_generation) {
                        None => {
                            return StateStoreStatus::UnknownSubtreeRoot {
                                hash,
                                depth: next_depth - 1,
                            }
                        },
                        Some(node) => match node.inner() {
                            NodeInner::Internal(internal_node) => {
                                subtree = if bits.next().expect("Tree is too deep.") {
                                    internal_node.right.weak()
                                } else {
                                    internal_node.left.weak()
                                };
                                continue;
                            }, // end NodeInner::Internal
                            NodeInner::Leaf(leaf_node) => {
                                return if *leaf_node.key() == key {
                                    StateStoreStatus::ExistsInScratchPad(*leaf_node.value_hash())
                                } else {
                                    StateStoreStatus::DoesNotExist
                                };
                            }, // end NodeInner::Leaf
                        }, // end Some(node) got from mem
                    }
                }, // end SubTree::NonEmpty
            }
        } // end loop
    }
}

/// 实现 `ProofRead` 的类型可以为持久化存储中的 keys 提供 proof。
pub trait ProofRead: Sync {
    /// 获取持久化存储中该 key 的已验证 proof。
    fn get_proof(&self, key: &HashValue, root_depth: usize) -> Option<SparseMerkleProofExt>;
}

impl ProofRead for () {
    fn get_proof(&self, _key: &HashValue, _root_depth: usize) -> Option<SparseMerkleProofExt> {
        unimplemented!()
    }
}

/// `update` 可能返回的全部错误。
#[derive(Debug, Error, Eq, PartialEq)]
pub enum UpdateError {
    /// update 试图插入一个树中不存在的 key，因此操作需要 proof 获取更多树结构信息，
    /// 但调用方未提供 proof。
    #[error("Missing Proof")]
    MissingProof,
    /// 在 `depth` 遇到一个持久化 subtree，并请求 proof 辅助查找 subtree 细节；
    /// 但返回的 proof 表明该 subtree 为空。
    #[error(
        "Short proof: key: {}, num_siblings: {}, depth: {}",
        key,
        num_siblings,
        depth
    )]
    ShortProof {
        key: HashValue,
        num_siblings: usize,
        depth: usize,
    },
}
