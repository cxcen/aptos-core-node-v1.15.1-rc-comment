// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块实现 `JellyfishMerkleIterator`。
//!
//! 迭代器绑定一个 JMT 版本和起始 key，通过 DFS 遍历该版本的树，产出第一个
//! `account_key >= starting_key` 的叶子以及其后的所有叶子。遍历顺序来自 nibble path 的
//! 从左到右顺序，因此调用方可以把它当作按 key hash 递增的有序扫描。这里不会跨版本读
//! 节点；每次下探都使用父节点 child 中记录的版本生成下一层 `NodeKey`。

#[cfg(test)]
mod iterator_test;

use crate::{
    node_type::{Child, InternalNode, Node, NodeKey},
    TreeReader,
};
use aptos_crypto::HashValue;
use aptos_storage_interface::{db_ensure as ensure, db_other_bail, AptosDbError, Result};
use aptos_types::{
    nibble::{nibble_path::NibblePath, Nibble, ROOT_NIBBLE_HEIGHT},
    transaction::Version,
};
use std::{marker::PhantomData, sync::Arc};

/// 迭代过程中一个 internal node 的访问状态。
///
/// `parent_stack` 中每个元素都表示 DFS 路径上的一层。`next_child_to_visit` 指向下一条
/// 需要访问的 child；当该 child 完成后，`cleanup_stack` 会推进到右侧下一个存在的 child，
/// 或弹出已经遍历完的祖先。
#[derive(Debug)]
struct NodeVisitInfo {
    /// 该 internal node 在存储中的 `NodeKey`。
    node_key: NodeKey,

    /// 已从存储读取出的 internal node 内容。
    node: InternalNode,

    /// 现有 child 的 bitmap，由 `self.node.generate_bitmaps().0` 生成后缓存。
    children_bitmap: u16,

    /// 始终只有一个 1-bit，表示下一次访问的 child index。
    ///
    /// 更低位代表更靠左的 child；它左侧的 child 已完成，当前位置及右侧 child 尚未访问。
    next_child_to_visit: u16,
}

impl NodeVisitInfo {
    /// 为一个 internal node 创建访问状态，并把下一访问位置设为最左侧存在的 child。
    fn new(node_key: NodeKey, node: InternalNode) -> Self {
        let (children_bitmap, _) = node.generate_bitmaps();
        assert!(children_bitmap != 0);
        Self {
            node_key,
            node,
            children_bitmap,
            next_child_to_visit: 1 << children_bitmap.trailing_zeros(),
        }
    }

    /// 从指定 nibble 开始创建访问状态。
    ///
    /// 如果该 nibble 对应 child 不存在，则推进到右侧第一个存在的 child，用于从
    /// `starting_key` 的搜索路径切入有序遍历。
    fn new_next_child_to_visit(
        node_key: NodeKey,
        node: InternalNode,
        next_child_to_visit: Nibble,
    ) -> Self {
        let (children_bitmap, _) = node.generate_bitmaps();
        let mut next_child_to_visit = 1 << u8::from(next_child_to_visit);
        assert!(children_bitmap >= next_child_to_visit);
        while next_child_to_visit & children_bitmap == 0 {
            next_child_to_visit <<= 1;
        }
        Self {
            node_key,
            node,
            children_bitmap,
            next_child_to_visit,
        }
    }

    /// 下一访问 child 是否已经是该 internal node 的最右侧 child。
    fn is_rightmost(&self) -> bool {
        assert!(self.next_child_to_visit.leading_zeros() >= self.children_bitmap.leading_zeros());
        self.next_child_to_visit.leading_zeros() == self.children_bitmap.leading_zeros()
    }

    /// 将 `next_child_to_visit` 推进到右侧下一个存在的 child。
    fn advance(&mut self) {
        assert!(!self.is_rightmost(), "Advancing past rightmost child.");
        self.next_child_to_visit <<= 1;
        while self.next_child_to_visit & self.children_bitmap == 0 {
            self.next_child_to_visit <<= 1;
        }
    }
}

/// JMT 有序叶子迭代器。
pub struct JellyfishMerkleIterator<R, K> {
    /// 根据 `NodeKey` 读取节点的底层存储。
    reader: Arc<R>,

    /// 本次迭代绑定的 JMT 版本。
    version: Version,

    /// DFS 父节点栈，保存从 root 到当前扫描位置的未完成祖先。
    parent_stack: Vec<NodeVisitInfo>,

    /// 迭代是否结束。
    ///
    /// 多叶子树通常可由 `parent_stack` 是否为空判断；单叶子树没有父栈，需要额外标记避免
    /// 重复返回 root leaf。
    done: bool,

    phantom_value: PhantomData<K>,
}

impl<R, K> JellyfishMerkleIterator<R, K>
where
    R: TreeReader<K>,
    K: crate::Key,
{
    /// 创建按 key hash 扫描的迭代器。
    ///
    /// 构造阶段会沿 `starting_key` 的 nibble path 下探，把栈定位到第一个
    /// `leaf_key >= starting_key` 的位置；因此第一次 `next` 就会返回扫描边界内的最小叶子。
    pub fn new(reader: Arc<R>, version: Version, starting_key: HashValue) -> Result<Self> {
        let mut parent_stack = vec![];
        let mut done = false;

        let mut current_node_key = NodeKey::new_empty_path(version);
        let nibble_path = NibblePath::new_even(starting_key.to_vec());
        let mut nibble_iter = nibble_path.nibbles();

        while let Node::Internal(internal_node) = reader.get_node(&current_node_key)? {
            let child_index = nibble_iter.next().expect("Should have enough nibbles.");
            match internal_node.child(child_index) {
                Some(child) => {
                    // child 存在时继续沿 starting_key 路径下探，并把当前 internal node 入栈。
                    parent_stack.push(NodeVisitInfo::new_next_child_to_visit(
                        current_node_key.clone(),
                        internal_node.clone(),
                        child_index,
                    ));
                    current_node_key =
                        current_node_key.gen_child_node_key(child.version, child_index);
                },
                None => {
                    let (bitmap, _) = internal_node.generate_bitmaps();
                    if u32::from(u8::from(child_index)) < 15 - bitmap.leading_zeros() {
                        // 当前 child 不存在但右侧还有 child，说明扫描应从右侧第一个存在 child 开始。
                        parent_stack.push(NodeVisitInfo::new_next_child_to_visit(
                            current_node_key,
                            internal_node,
                            child_index,
                        ));
                    } else {
                        // 当前 node 及其右侧都无可访问 child，回退到祖先继续寻找右侧分支。
                        Self::cleanup_stack(&mut parent_stack);
                    }
                    return Ok(Self {
                        reader,
                        version,
                        parent_stack,
                        done,
                        phantom_value: PhantomData,
                    });
                },
            }
        }

        match reader.get_node(&current_node_key)? {
            Node::Internal(_) => unreachable!("Should have reached the bottom of the tree."),
            Node::Leaf(leaf_node) => {
                if leaf_node.account_key() < &starting_key {
                    Self::cleanup_stack(&mut parent_stack);
                    if parent_stack.is_empty() {
                        done = true;
                    }
                }
            },
            Node::Null => {
                done = true;
            },
        }

        Ok(Self {
            reader,
            version,
            parent_stack,
            done,
            phantom_value: PhantomData,
        })
    }

    fn cleanup_stack(parent_stack: &mut Vec<NodeVisitInfo>) {
        while let Some(info) = parent_stack.last_mut() {
            if info.is_rightmost() {
                parent_stack.pop();
            } else {
                info.advance();
                break;
            }
        }
    }

    /// 创建按叶子序号扫描的迭代器。
    ///
    /// `start_idx` 是按 key hash 顺序排列后的 0-based 叶子下标。该路径依赖 internal node
    /// 维护的 `leaf_count`，因此只适用于 leaf count 完整的树版本。
    pub fn new_by_index(reader: Arc<R>, version: Version, start_idx: usize) -> Result<Self> {
        let mut parent_stack = vec![];

        let mut current_node_key = NodeKey::new_empty_path(version);
        let mut current_node = reader.get_node(&current_node_key)?;
        if start_idx >= current_node.leaf_count() {
            return Ok(Self {
                reader,
                version,
                parent_stack,
                done: true,
                phantom_value: PhantomData,
            });
        }

        let mut leaves_skipped = 0;
        for _ in 0..=ROOT_NIBBLE_HEIGHT {
            match current_node {
                Node::Leaf(_) => {
                    ensure!(
                        leaves_skipped == start_idx,
                        "Bug: The leaf should be the exact one we are looking for.",
                    );
                    return Ok(Self {
                        reader,
                        version,
                        parent_stack,
                        done: false,
                        phantom_value: PhantomData,
                    });
                },
                Node::Internal(internal_node) => {
                    let (nibble, child) =
                        Self::skip_leaves(&internal_node, &mut leaves_skipped, start_idx)?;
                    let next_node_key = current_node_key.gen_child_node_key(child.version, nibble);
                    parent_stack.push(NodeVisitInfo::new_next_child_to_visit(
                        current_node_key,
                        internal_node,
                        nibble,
                    ));
                    current_node_key = next_node_key;
                },
                Node::Null => unreachable!("Null node has leaf count 0 so here is unreachable"),
            };
            current_node = reader.get_node(&current_node_key)?;
        }

        db_other_bail!("Bug: potential infinite loop.");
    }

    fn skip_leaves<'a>(
        internal_node: &'a InternalNode,
        leaves_skipped: &mut usize,
        target_leaf_idx: usize,
    ) -> Result<(Nibble, &'a Child)> {
        for (nibble, child) in internal_node.children_sorted() {
            let child_leaf_count = child.leaf_count();
            // 叶子下标是 0-based；要抵达第 N 个叶子，需要先跳过 N 个较小叶子。
            if *leaves_skipped + child_leaf_count <= target_leaf_idx {
                *leaves_skipped += child_leaf_count;
            } else {
                return Ok((*nibble, child));
            }
        }

        db_other_bail!("Bug: Internal node has less leaves than expected.");
    }
}

impl<R, K> Iterator for JellyfishMerkleIterator<R, K>
where
    R: TreeReader<K>,
    K: crate::Key,
{
    type Item = Result<(HashValue, (K, Version))>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        if self.parent_stack.is_empty() {
            let root_node_key = NodeKey::new_empty_path(self.version);
            match self.reader.get_node(&root_node_key) {
                Ok(Node::Leaf(leaf_node)) => {
                    // 单叶子树没有父栈；构造阶段已确认该 leaf 在扫描边界内，返回后立即标记结束。
                    self.done = true;
                    return Some(Ok((
                        *leaf_node.account_key(),
                        leaf_node.value_index().clone(),
                    )));
                },
                Ok(Node::Internal(_)) => {
                    // 起始 key 大于树中所有 key，或已经越过最后一个 key。
                    return None;
                },
                Ok(Node::Null) => {
                    unreachable!("When tree is empty, done should be already set to true")
                },
                Err(err) => return Some(Err(err)),
            }
        }

        loop {
            let last_visited_node_info = self
                .parent_stack
                .last()
                .expect("We have checked that self.parent_stack is not empty.");
            let child_index =
                Nibble::from(last_visited_node_info.next_child_to_visit.trailing_zeros() as u8);
            let node_key = last_visited_node_info.node_key.gen_child_node_key(
                last_visited_node_info
                    .node
                    .child(child_index)
                    .expect("Child should exist.")
                    .version,
                child_index,
            );
            match self.reader.get_node(&node_key) {
                Ok(Node::Internal(internal_node)) => {
                    let visit_info = NodeVisitInfo::new(node_key, internal_node);
                    self.parent_stack.push(visit_info);
                },
                Ok(Node::Leaf(leaf_node)) => {
                    let ret = (*leaf_node.account_key(), leaf_node.value_index().clone());
                    Self::cleanup_stack(&mut self.parent_stack);
                    return Some(Ok(ret));
                },
                Ok(Node::Null) => {
                    unreachable!("When tree is empty, done should be already set to true")
                },
                Err(err) => return Some(Err(err)),
            }
        }
    }
}
