// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 scratchpad 维护的 sparse Merkle tree 节点结构。
//!
//! `SubTree::Empty` 表示空子树，hash 等于 sparse Merkle 默认占位 hash。
//! `SubTree::NonEmpty` 表示至少含一个 leaf 的子树，始终携带 root hash；其 root handle 可能
//! 是强引用，也可能是 weak/unknown。
//!
//! 对于非空子树，能否拿到 root node 取决于该节点是否仍在内存中。已经持久化并被 prune 的
//! 子树会只留下 hash 和 weak handle；查询命中这种 unknown subtree 时需要回到底层 storage
//! 读取 proof 或节点。
//!
//! root node 只有两种：`InternalNode` 表示二叉分支，`LeafNode` 表示一个 state key hash 和
//! value hash。leaf 可以来自真实更新，也可以来自 non-inclusion proof。
//!

use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_types::proof::{SparseMerkleInternalNode, SparseMerkleLeafNode};
use std::sync::{Arc, Weak};

#[derive(Clone, Debug)]
pub(crate) struct InternalNode {
    pub left: SubTree,
    pub right: SubTree,
}

impl InternalNode {
    pub fn calc_hash(&self) -> HashValue {
        SparseMerkleInternalNode::new(self.left.hash(), self.right.hash()).hash()
    }
}

type LeafNode = SparseMerkleLeafNode;

#[derive(Debug)]
pub(crate) enum NodeInner {
    Internal(InternalNode),
    Leaf(LeafNode),
}

#[derive(Debug)]
pub(crate) struct Node {
    generation: u64,
    inner: NodeInner,
}

impl Node {
    pub fn calc_hash(&self) -> HashValue {
        match &self.inner {
            NodeInner::Internal(internal_node) => internal_node.calc_hash(),
            NodeInner::Leaf(leaf_node) => leaf_node.calc_hash(),
        }
    }
}

impl Node {
    pub fn new_leaf(key: HashValue, value: HashValue, generation: u64) -> Self {
        Self {
            generation,
            inner: NodeInner::Leaf(LeafNode::new(key, value)),
        }
    }

    #[cfg(test)]
    pub fn new_internal(left: SubTree, right: SubTree, generation: u64) -> Self {
        Self {
            generation,
            inner: NodeInner::Internal(InternalNode { left, right }),
        }
    }

    pub fn new_internal_from_node(node: InternalNode, generation: u64) -> Self {
        Self {
            generation,
            inner: NodeInner::Internal(node),
        }
    }

    pub fn inner(&self) -> &NodeInner {
        &self.inner
    }
}

#[derive(Debug)]
pub enum Ref<R> {
    /// 强引用：节点仍由当前 scratchpad generation 或缓存保活。
    Shared(Arc<R>),
    /// 弱引用：节点可能已经持久化并释放，升级失败时只能依赖保存的 subtree hash。
    Weak(Weak<R>),
}

impl<R> Ref<R> {
    pub fn new_unknown() -> Self {
        Self::Weak(Weak::new())
    }

    pub fn new_shared(referee: R) -> Self {
        Self::Shared(Arc::new(referee))
    }

    pub fn weak(&self) -> Self {
        // 把强引用降级为 weak，用于冻结或 prune 后只保留 hash 边界。
        Self::Weak(match self {
            Self::Shared(arc) => Arc::downgrade(arc),
            Self::Weak(weak) => weak.clone(),
        })
    }

    pub fn get_if_in_mem(&self) -> Option<Arc<R>> {
        // 只在节点仍被强引用保活时返回；否则调用方必须从 storage/proof 重建。
        match self {
            Self::Shared(arc) => Some(arc.clone()),
            Self::Weak(weak) => weak.upgrade(),
        }
    }
}

impl<R> Clone for Ref<R> {
    fn clone(&self) -> Self {
        match self {
            Self::Shared(arc) => Self::Shared(arc.clone()),
            Self::Weak(weak) => Self::Weak(weak.clone()),
        }
    }
}

pub(crate) type NodeHandle = Ref<Node>;

#[derive(Clone, Debug)]
pub(crate) enum SubTree {
    /// 空子树，hash 固定为 sparse Merkle placeholder。
    Empty,
    /// 非空子树，hash 总是可用，root handle 可能已经降级为 weak。
    NonEmpty { hash: HashValue, root: NodeHandle },
}

impl SubTree {
    pub fn new_empty() -> Self {
        Self::Empty
    }

    pub fn new_unknown(hash: HashValue) -> Self {
        // 已知 hash 但 root node 不在内存中，通常代表已持久化的基础状态子树。
        Self::NonEmpty {
            hash,
            root: NodeHandle::new_unknown(),
        }
    }

    pub fn new_leaf(key: HashValue, value: HashValue, generation: u64) -> Self {
        let leaf = Node::new_leaf(key, value, generation);

        Self::NonEmpty {
            hash: leaf.calc_hash(),
            root: NodeHandle::new_shared(leaf),
        }
    }

    #[cfg(test)]
    pub fn new_internal(left: Self, right: Self, generation: u64) -> Self {
        let internal = Node::new_internal(left, right, generation);

        Self::NonEmpty {
            hash: internal.calc_hash(),
            root: NodeHandle::new_shared(internal),
        }
    }

    pub fn hash(&self) -> HashValue {
        match self {
            Self::Empty => *SPARSE_MERKLE_PLACEHOLDER_HASH,
            Self::NonEmpty { hash, .. } => *hash,
        }
    }

    pub fn weak(&self) -> Self {
        // 保留 subtree hash，同时把 root handle 降级，允许旧 generation 节点被释放。
        match self {
            Self::Empty => Self::Empty,
            Self::NonEmpty { hash, root } => Self::NonEmpty {
                hash: *hash,
                root: root.weak(),
            },
        }
    }

    pub fn get_node_if_in_mem(&self, min_generation: u64) -> Option<Arc<Node>> {
        // 只返回仍在内存且 generation 足够新的节点，避免把已持久化的旧基础节点误当新增节点。
        match self {
            Self::Empty => None,
            Self::NonEmpty { root, .. } => root.get_if_in_mem().and_then(|n| {
                if n.generation >= min_generation {
                    Some(n)
                } else {
                    None
                }
            }),
        }
    }

    #[cfg(test)]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::NonEmpty {
            root: NodeHandle::Weak(_),
            ..
        })
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        matches!(self, SubTree::Empty)
    }
}
