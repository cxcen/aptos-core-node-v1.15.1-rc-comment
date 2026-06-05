// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    sparse_merkle::{
        node::{InternalNode, Node, NodeHandle, NodeInner},
        utils::{partition, swap_if},
        HashValueRef, UpdateError,
    },
    ProofRead,
};
use aptos_crypto::{hash::SPARSE_MERKLE_PLACEHOLDER_HASH, HashValue};
use aptos_types::proof::{definition::NodeInProof, SparseMerkleLeafNode, SparseMerkleProofExt};
use aptos_vm::AptosVM;
use once_cell::sync::Lazy;
use std::cmp::Ordering;

static POOL: Lazy<rayon::ThreadPool> = Lazy::new(|| {
    rayon::ThreadPoolBuilder::new()
        .num_threads(AptosVM::get_num_proof_reading_threads())
        .thread_name(|index| format!("smt_update_{}", index))
        .build()
        .unwrap()
});

type Result<T> = std::result::Result<T, UpdateError>;

type InMemSubTree = super::node::SubTree;
type InMemInternal = InternalNode;

/// 更新过程中对子树的内存态描述。
///
/// 它比 `SubTree` 多保存了可直接递归使用的节点类型信息；当节点已降级为 weak 或只来自
/// proof hash 时，会先表示为 `Unknown`，等真正需要下探时再通过 proof 展开。
#[derive(Clone)]
enum InMemSubTreeInfo {
    /// 已在内存中的 internal node。
    Internal {
        subtree: InMemSubTree,
        node: InMemInternal,
    },
    /// 已在内存中的 leaf，同时缓存 leaf key 便于比较。
    Leaf {
        subtree: InMemSubTree,
        key: HashValue,
    },
    /// 只有 root hash、没有内存节点的非空子树。
    Unknown { subtree: InMemSubTree },
    /// 空子树。
    Empty,
}

impl InMemSubTreeInfo {
    fn create_leaf_with_update(update: (HashValue, HashValue), generation: u64) -> Self {
        let subtree = InMemSubTree::new_leaf(update.0, update.1, generation);
        Self::Leaf {
            key: update.0,
            subtree,
        }
    }

    fn create_leaf_with_proof(leaf: &SparseMerkleLeafNode, generation: u64) -> Self {
        let subtree = InMemSubTree::new_leaf(*leaf.key(), *leaf.value_hash(), generation);
        Self::Leaf {
            key: *leaf.key(),
            subtree,
        }
    }

    fn create_internal(left: Self, right: Self, generation: u64) -> Self {
        let node = InternalNode {
            left: left.into_subtree(),
            right: right.into_subtree(),
        };
        let subtree = InMemSubTree::NonEmpty {
            hash: node.calc_hash(),
            root: NodeHandle::new_shared(Node::new_internal_from_node(node.clone(), generation)),
        };

        Self::Internal { subtree, node }
    }

    fn create_unknown(hash: HashValue) -> Self {
        Self::Unknown {
            subtree: InMemSubTree::new_unknown(hash),
        }
    }

    fn into_subtree(self) -> InMemSubTree {
        match self {
            Self::Leaf { subtree, .. } => subtree,
            Self::Internal { subtree, .. } => subtree,
            Self::Unknown { subtree } => subtree,
            Self::Empty => InMemSubTree::Empty,
        }
    }

    fn combine(left: Self, right: Self, generation: u64) -> Self {
        // 如果合并后子树中只有一个 leaf，保持 leaf 上卷；否则创建新的 internal node。
        match (&left, &right) {
            (Self::Empty, Self::Empty) => Self::Empty,
            (Self::Leaf { .. }, Self::Empty) => left,
            (Self::Empty, Self::Leaf { .. }) => right,
            _ => InMemSubTreeInfo::create_internal(left, right, generation),
        }
    }
}

#[derive(Clone)]
enum PersistedSubTreeInfo {
    /// proof 路径上的 internal 位置，需要继续沿查询 key 展开。
    ProofPathInternal { proof: SparseMerkleProofExt },
    /// proof 中的 sibling hash；它代表已持久化但当前更新不需要展开的子树。
    ProofSibling { hash: HashValue },
    /// proof 底部的 leaf。
    Leaf { leaf: SparseMerkleLeafNode },
}

/// 子树信息来源：内存 scratchpad 或底层 storage proof。
#[derive(Clone)]
enum SubTreeInfo {
    InMem(InMemSubTreeInfo),
    Persisted(PersistedSubTreeInfo),
}

impl SubTreeInfo {
    fn new_empty() -> Self {
        Self::InMem(InMemSubTreeInfo::Empty)
    }

    fn new_proof_leaf(leaf: SparseMerkleLeafNode) -> Self {
        Self::Persisted(PersistedSubTreeInfo::Leaf { leaf })
    }

    fn new_proof_sibling(node_in_proof: &NodeInProof) -> Self {
        match node_in_proof {
            NodeInProof::Leaf(leaf) => Self::new_proof_leaf(*leaf),
            NodeInProof::Other(hash) => {
                if *hash == *SPARSE_MERKLE_PLACEHOLDER_HASH {
                    Self::InMem(InMemSubTreeInfo::Empty)
                } else {
                    Self::Persisted(PersistedSubTreeInfo::ProofSibling { hash: *hash })
                }
            },
        }
    }

    fn new_on_proof_path(proof: SparseMerkleProofExt, depth: usize) -> Self {
        match proof.bottom_depth().cmp(&depth) {
            Ordering::Greater => Self::Persisted(PersistedSubTreeInfo::ProofPathInternal { proof }),
            Ordering::Equal => match proof.leaf() {
                Some(leaf) => Self::new_proof_leaf(leaf),
                None => Self::new_empty(),
            },
            _ => unreachable!(),
        }
    }

    fn from_persisted(
        a_descendant_key: &HashValue,
        depth: usize,
        proof_reader: &impl ProofRead,
    ) -> Result<Self> {
        // unknown subtree 必须通过某个后代 key 的 proof 展开；proof 深度不足说明调用方没有
        // 提供足够的 storage 边界信息。
        let proof = proof_reader
            .get_proof(a_descendant_key, depth)
            .ok_or(UpdateError::MissingProof)?;
        if depth > proof.bottom_depth() {
            return Err(UpdateError::ShortProof {
                key: *a_descendant_key,
                num_siblings: proof.bottom_depth(),
                depth,
            });
        }
        Ok(Self::new_on_proof_path(proof, depth))
    }

    fn from_in_mem(subtree: &InMemSubTree, generation: u64) -> Self {
        match &subtree {
            InMemSubTree::Empty => SubTreeInfo::new_empty(),
            InMemSubTree::NonEmpty { root, .. } => match root.get_if_in_mem() {
                Some(arc_node) => match arc_node.inner() {
                    NodeInner::Internal(internal_node) => {
                        SubTreeInfo::InMem(InMemSubTreeInfo::Internal {
                            node: internal_node.clone(),
                            subtree: subtree.weak(),
                        })
                    },
                    NodeInner::Leaf(leaf_node) => {
                        // 将 leaf 重新创建在新 generation。严格来说只有 leaf 因 split 下移或
                        // 删除上移时才需要重建；未移动时 weak subtree 也足够。这里统一重建，
                        // 使后续位置变化和持久化后 proof 回填逻辑更简单。
                        let node =
                            Node::new_leaf(*leaf_node.key(), *leaf_node.value_hash(), generation);
                        let subtree = InMemSubTree::NonEmpty {
                            hash: subtree.hash(),
                            root: NodeHandle::new_shared(node),
                        };

                        SubTreeInfo::InMem(InMemSubTreeInfo::Leaf {
                            key: *leaf_node.key(),
                            subtree,
                        })
                    },
                },
                None => SubTreeInfo::InMem(InMemSubTreeInfo::Unknown {
                    subtree: subtree.weak(),
                }),
            },
        }
    }

    fn is_unknown(&self) -> bool {
        matches!(self, Self::InMem(InMemSubTreeInfo::Unknown { .. }))
            || matches!(
                self,
                Self::Persisted(PersistedSubTreeInfo::ProofSibling { .. })
            )
    }

    fn into_children(
        self,
        a_descendent_key: &HashValue,
        depth: usize,
        proof_reader: &impl ProofRead,
        generation: u64,
    ) -> Result<(Self, Self)> {
        let myself = if self.is_unknown() {
            // 下探 unknown subtree 前，必须用 proof 把当前 depth 的左右 child 边界恢复出来。
            SubTreeInfo::from_persisted(a_descendent_key, depth, proof_reader)?
        } else {
            self
        };

        Ok(match &myself {
            SubTreeInfo::InMem(info) => match info {
                InMemSubTreeInfo::Empty => (Self::new_empty(), Self::new_empty()),
                InMemSubTreeInfo::Leaf { key, .. } => {
                    let key = *key;
                    swap_if(myself, SubTreeInfo::new_empty(), key.bit(depth))
                },
                InMemSubTreeInfo::Internal { node, .. } => (
                    // 即使某侧没有 update，也仍把内存节点解析成左右子树；这样递归终止时可
                    // 直接 materialize，避免在空更新路径上再做延迟分支。
                    SubTreeInfo::from_in_mem(&node.left, generation),
                    SubTreeInfo::from_in_mem(&node.right, generation),
                ),
                InMemSubTreeInfo::Unknown { .. } => unreachable!(),
            },
            SubTreeInfo::Persisted(info) => match info {
                PersistedSubTreeInfo::Leaf { leaf } => {
                    let is_right = leaf.key().bit(depth);
                    swap_if(myself, SubTreeInfo::new_empty(), is_right)
                },
                PersistedSubTreeInfo::ProofPathInternal { proof } => {
                    let sibling_child =
                        SubTreeInfo::new_proof_sibling(proof.sibling_at_depth(depth + 1).unwrap());
                    let on_path_child =
                        SubTreeInfo::new_on_proof_path(myself.expect_into_proof(), depth + 1);
                    swap_if(on_path_child, sibling_child, a_descendent_key.bit(depth))
                },
                PersistedSubTreeInfo::ProofSibling { .. } => unreachable!(),
            },
        })
    }

    fn materialize(self, generation: u64) -> InMemSubTreeInfo {
        match self {
            Self::InMem(info) => info,
            Self::Persisted(info) => match info {
                PersistedSubTreeInfo::Leaf { leaf } => {
                    InMemSubTreeInfo::create_leaf_with_proof(&leaf, generation)
                },
                PersistedSubTreeInfo::ProofSibling { hash } => {
                    InMemSubTreeInfo::create_unknown(hash)
                },
                PersistedSubTreeInfo::ProofPathInternal { .. } => {
                    unreachable!()
                },
            },
        }
    }

    fn expect_into_proof(self) -> SparseMerkleProofExt {
        match self {
            SubTreeInfo::Persisted(PersistedSubTreeInfo::ProofPathInternal { proof }) => proof,
            _ => unreachable!("Known variant."),
        }
    }
}

pub struct SubTreeUpdater<'a, K, V> {
    /// 当前递归深度，单位是 bit。
    depth: usize,
    /// 当前子树的信息，可能来自内存，也可能来自 proof。
    info: SubTreeInfo,
    /// 已按 key hash 排序、且都属于当前子树的更新。
    updates: &'a [(K, Option<V>)],
    /// 新生成节点所属 generation。
    generation: u64,
}

impl<'a, K, V> SubTreeUpdater<'a, K, V>
where
    K: 'a + HashValueRef + Sync,
    V: 'a + HashValueRef + Sync,
{
    pub(crate) fn update(
        root: InMemSubTree,
        updates: &'a [(K, Option<V>)],
        proof_reader: &'a impl ProofRead,
        generation: u64,
    ) -> Result<InMemSubTree> {
        // update 入口不持久化节点，只生成新的内存 subtree；调用方负责把 tree freeze/prune。
        let updater = Self {
            depth: 0,
            info: SubTreeInfo::from_in_mem(&root, generation),
            updates,
            generation,
        };
        Ok(updater.run(proof_reader)?.into_subtree())
    }

    fn run(self, proof_reader: &impl ProofRead) -> Result<InMemSubTreeInfo> {
        // 限制可能派发到其他线程的总深度，避免在稀疏路径上产生过多 Rayon 任务。
        const MAX_PARALLELIZABLE_DEPTH: usize = 8;
        // 更新数量太小时 Rayon 开销大于收益。
        const MIN_PARALLELIZABLE_SIZE: usize = 2;

        let generation = self.generation;
        let depth = self.depth;
        match self.maybe_end_recursion()? {
            MaybeEndRecursion::End(ended) => Ok(ended),
            MaybeEndRecursion::Continue(myself) => {
                let (left, right) = myself.into_children(proof_reader)?;
                let (left_ret, right_ret) = if depth <= MAX_PARALLELIZABLE_DEPTH
                    && left.updates.len() >= MIN_PARALLELIZABLE_SIZE
                    && right.updates.len() >= MIN_PARALLELIZABLE_SIZE
                {
                    POOL.join(|| left.run(proof_reader), || right.run(proof_reader))
                } else {
                    (left.run(proof_reader), right.run(proof_reader))
                };

                Ok(InMemSubTreeInfo::combine(left_ret?, right_ret?, generation))
            },
        }
    }

    fn maybe_end_recursion(self) -> Result<MaybeEndRecursion<InMemSubTreeInfo, Self>> {
        // 递归终止条件：
        // - 没有 update：保留原子树；
        // - 单个 update 命中空/leaf：直接插入、替换或删除；
        // - 其他情况继续向左右子树分裂。
        Ok(match self.updates.len() {
            0 => MaybeEndRecursion::End(self.info.materialize(self.generation)),
            1 => {
                let (key_to_update, update) = &self.updates[0];
                match &self.info {
                    SubTreeInfo::InMem(in_mem_info) => match in_mem_info {
                        InMemSubTreeInfo::Empty => match update {
                            Some(value) => {
                                MaybeEndRecursion::End(InMemSubTreeInfo::create_leaf_with_update(
                                    (*key_to_update.hash_ref(), *value.hash_ref()),
                                    self.generation,
                                ))
                            },
                            None => MaybeEndRecursion::End(self.info.materialize(self.generation)),
                        },
                        InMemSubTreeInfo::Leaf { key, .. } => match update {
                            Some(value) => MaybeEndRecursion::or(
                                key == key_to_update.hash_ref(),
                                InMemSubTreeInfo::create_leaf_with_update(
                                    (*key_to_update.hash_ref(), *value.hash_ref()),
                                    self.generation,
                                ),
                                self,
                            ),
                            None => {
                                if key == key_to_update.hash_ref() {
                                    MaybeEndRecursion::End(InMemSubTreeInfo::Empty)
                                } else {
                                    MaybeEndRecursion::End(self.info.materialize(self.generation))
                                }
                            },
                        },
                        _ => MaybeEndRecursion::Continue(self),
                    },
                    SubTreeInfo::Persisted(PersistedSubTreeInfo::Leaf { leaf }) => match update {
                        Some(value) => MaybeEndRecursion::or(
                            leaf.key() == key_to_update.hash_ref(),
                            InMemSubTreeInfo::create_leaf_with_update(
                                (*key_to_update.hash_ref(), *value.hash_ref()),
                                self.generation,
                            ),
                            self,
                        ),
                        None => {
                            if leaf.key() == key_to_update.hash_ref() {
                                MaybeEndRecursion::End(InMemSubTreeInfo::Empty)
                            } else {
                                MaybeEndRecursion::End(self.info.materialize(self.generation))
                            }
                        },
                    },
                    _ => MaybeEndRecursion::Continue(self),
                }
            },
            _ => MaybeEndRecursion::Continue(self),
        })
    }

    fn into_children(self, proof_reader: &impl ProofRead) -> Result<(Self, Self)> {
        // updates 已排序，partition 返回当前 bit 上左/右子树的稳定切分点。
        let pivot = partition(self.updates, self.depth);
        let (left_updates, right_updates) = self.updates.split_at(pivot);
        let generation = self.generation;
        let (left_info, right_info) = self.info.into_children(
            self.updates[0].0.hash_ref(),
            self.depth,
            proof_reader,
            generation,
        )?;

        Ok((
            Self {
                depth: self.depth + 1,
                info: left_info,
                updates: left_updates,
                generation,
            },
            Self {
                depth: self.depth + 1,
                info: right_info,
                updates: right_updates,
                generation,
            },
        ))
    }
}

pub(crate) enum MaybeEndRecursion<A, B> {
    End(A),
    Continue(B),
}

impl<A, B> MaybeEndRecursion<A, B> {
    pub fn or(cond: bool, a: A, b: B) -> Self {
        if cond {
            MaybeEndRecursion::End(a)
        } else {
            MaybeEndRecursion::Continue(b)
        }
    }
}
