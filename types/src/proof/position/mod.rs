// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 二叉树节点位置抽象。
//!
//! `Position` 唯一标识一个节点位置。本实现用节点的中序遍历序号表示 `Position`，定位节点和
//! 在节点之间跳转都通过中序位置计算完成，而这些计算可用位运算高效实现。
//!
//! 例如：
//! ```text
//!      3
//!     /  \
//!    /    \
//!   1      5 <-[Node index, a.k.a, Position]
//!  / \    / \
//! 0   2  4   6
//!
//! 0   1  2   3 <[Leaf index]
//! ```
//! 说明 1：中序遍历编号从 0 开始。
//! 说明 2：树层级从 leaf 层开始计数，leaf 层为 0。
//! 说明 3：leaf index 从最左 leaf 开始计数，起点为 0。

use crate::proof::definition::{LeafCount, MAX_ACCUMULATOR_LEAVES, MAX_ACCUMULATOR_PROOF_DEPTH};
use anyhow::{ensure, Result};
use std::fmt;

#[cfg(test)]
mod position_test;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Position(u64);
// 不变量：`Position.0 < u64::MAX - 1`。

#[derive(Debug, Eq, PartialEq)]
pub enum NodeDirection {
    Left,
    Right,
}

impl Position {
    /// 返回节点所在层级；leaf 为 0，leaf 上一层为 1，依此类推。
    pub fn level(self) -> u32 {
        (!self.0).trailing_zeros()
    }

    pub fn is_leaf(self) -> bool {
        self.0 & 1 == 0
    }

    /// 返回节点在当前层从左数的位置，即同层左侧有多少节点。
    #[cfg(test)]
    fn pos_counting_from_left(self) -> u64 {
        self.0 >> (self.level() + 1)
    }

    /// 根据层级和该层从 0 开始计数的位置构造 `Position`。
    pub fn from_level_and_pos(level: u32, pos: u64) -> Self {
        assert!(level < 64);
        assert!(1u64 << level > 0); // bitwise and integer operations don't mix.
        let level_one_bits = (1u64 << level) - 1;
        let shifted_pos = if level == 63 { 0 } else { pos << (level + 1) };
        Position(shifted_pos | level_one_bits)
    }

    pub fn from_inorder_index(index: u64) -> Self {
        Position(index)
    }

    pub fn to_inorder_index(self) -> u64 {
        self.0
    }

    pub fn from_postorder_index(index: u64) -> Result<Self> {
        ensure!(
            index < !0u64,
            "node index {} is invalid (equal to 2^64 - 1)",
            index
        );
        Ok(Position(postorder_to_inorder(index)))
    }

    pub fn to_postorder_index(self) -> u64 {
        inorder_to_postorder(self.to_inorder_index())
    }

    /// 返回该节点的父节点。
    pub fn parent(self) -> Self {
        assert!(self.0 < u64::MAX - 1); // invariant
        Self(
            (self.0 | isolate_rightmost_zero_bit(self.0))
                & !(isolate_rightmost_zero_bit(self.0) << 1),
        )
    }

    /// 返回该节点的左子节点；若当前节点是 leaf 会溢出。
    pub fn left_child(self) -> Self {
        assert!(!self.is_leaf());
        Self::child(self, NodeDirection::Left)
    }

    /// 返回该节点的右子节点；若当前节点是 leaf 会溢出。
    pub fn right_child(self) -> Self {
        assert!(!self.is_leaf());
        Self::child(self, NodeDirection::Right)
    }

    fn child(self, dir: NodeDirection) -> Self {
        assert!(!self.is_leaf());
        assert!(self.0 < u64::MAX - 1); // invariant

        let direction_bit = match dir {
            NodeDirection::Left => 0,
            NodeDirection::Right => isolate_rightmost_zero_bit(self.0),
        };
        Self((self.0 | direction_bit) & !(isolate_rightmost_zero_bit(self.0) >> 1))
    }

    /// 判断该位置是否是父节点的左子节点。
    ///
    /// 观察：去掉最右侧连续的 1 后，左子节点位形态为 `xxx00(11..)`，右子节点为 `xxx10(11..)`。
    pub fn is_left_child(self) -> bool {
        assert!(self.0 < u64::MAX - 1); // invariant
        self.0 & (isolate_rightmost_zero_bit(self.0) << 1) == 0
    }

    pub fn is_right_child(self) -> bool {
        !self.is_left_child()
    }

    // `get_left_node_count_from_position` 的反向操作。
    pub fn from_leaf_index(leaf_index: u64) -> Self {
        Self::from_level_and_pos(0, leaf_index)
    }

    /// 返回该节点的 sibling 位置。
    ///
    /// 观察：去掉最右侧公共位后，两个 sibling 会互相翻转下一个最右侧位。寻找公共位时，先移除
    /// 表示层级的最右侧连续 1，再移除其后的 0。
    pub fn sibling(self) -> Self {
        assert!(self.0 < u64::MAX - 1); // invariant
        Self(self.0 ^ (isolate_rightmost_zero_bit(self.0) << 1))
    }

    // 给定 leaf index，计算包含该 leaf 的最小 root 位置。
    /// 计算包含该 leaf 的最小 root index。
    ///
    /// 观察：root 位置由数量等于高度的连续 1 组成。
    ///
    /// 例如：
    /// ```text
    ///     0010010(node)
    ///     0011111(smearing)
    ///     -------
    ///     0001111(root)
    /// ```
    pub fn root_from_leaf_index(leaf_index: u64) -> Self {
        let leaf = Self::from_leaf_index(leaf_index);
        Self(smear_ones_for_u64(leaf.0) >> 1)
    }

    pub fn root_from_leaf_count(leaf_count: LeafCount) -> Self {
        assert!(leaf_count > 0);
        Self::root_from_leaf_index(leaf_count - 1)
    }

    pub fn root_level_from_leaf_count(leaf_count: LeafCount) -> u32 {
        assert!(leaf_count > 0);
        let index = leaf_count - 1;
        MAX_ACCUMULATOR_PROOF_DEPTH as u32 + 1 - index.leading_zeros()
    }

    /// 查找该节点子树中的最右子节点。
    ///
    /// 返回值是 `Position`，在 level 0 时可能就是自身。
    pub fn right_most_child(self) -> Self {
        let level = self.level();
        Self(self.0 + (1_u64 << level) - 1)
    }

    /// 查找该节点子树中的最左子节点。
    ///
    /// 在 level 0 时可能就是自身。
    pub fn left_most_child(self) -> Self {
        // 关闭最右侧 x 位，其中 x 为节点 level。
        let level = self.level();
        Self(turn_off_right_most_n_bits(self.0, level))
    }
}

// 通用位操作辅助函数。

/// 从最高有效位开始把后续所有位涂抹为 1。
fn smear_ones_for_u64(v: u64) -> u64 {
    let mut n = v;
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
    n |= n >> 32;
    n
}

/// 关闭最右侧 n 位。
///
/// 例如：
/// ```text
///     00010010101
///     -----------
///     00010010100 n=1
///     00010010000 n=3
/// ```
fn turn_off_right_most_n_bits(v: u64, n: u32) -> u64 {
    debug_assert!(n < 64);
    (v >> n) << n
}

/// 找到最右侧 0-bit，清除其它位，并在结果中把该位设为 1。
///
/// 例如：
///
/// ```text
///     01110111  (x)
///     --------
///     10001000  (~x)
/// &   01111000  (x+1)
///     --------
///     00001000
/// ```
/// http://www.catonmat.net/blog/low-level-bit-hacks-you-absolutely-must-know/
fn isolate_rightmost_zero_bit(v: u64) -> u64 {
    !v & v.overflowing_add(1).0
}

// 以下 position 实现逻辑上独立，并依赖 freezable 概念；后续可考虑移动到其它模块。
impl Position {
    // 给定最右 leaf 的 index，判断某位置是否是不包含 placeholder 节点的完美子树根。
    //
    // 先找到最右子节点。任意节点的最右子节点都位于 leaf 层，可能是真实 leaf，也可能是 placeholder。
    // 如果最右子节点是真实 leaf，则该节点 freezable；如果它大于 max_leaf_node，则是 placeholder，
    // 不可 freeze。
    pub fn is_freezable(self, leaf_index: u64) -> bool {
        let leaf = Self::from_leaf_index(leaf_index);
        let right_most_child = self.right_most_child();
        right_most_child.0 <= leaf.0
    }

    // 给定最右 leaf 的 index，判断某位置此刻是否应包含 placeholder 节点。
    // 节点满足以下两个条件时是 placeholder：
    // 1. 节点的中序遍历序号大于 max_leaf_node 的序号；
    // 2. 节点没有左子节点或右子节点。
    pub fn is_placeholder(self, leaf_index: u64) -> bool {
        let leaf = Self::from_leaf_index(leaf_index);
        if self.0 <= leaf.0 {
            return false;
        }
        if self.left_most_child().0 <= leaf.0 {
            return false;
        }
        true
    }

    /// 基于当前位置创建 `AncestorIterator`。
    pub fn iter_ancestor(self) -> AncestorIterator {
        AncestorIterator { position: self }
    }

    /// 基于当前位置创建 `AncestorSiblingIterator`。
    pub fn iter_ancestor_sibling(self) -> AncestorSiblingIterator {
        AncestorSiblingIterator { position: self }
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Pos({})", self.to_inorder_index())
    }
}

/// `AncestorSiblingIterator` 每次生成当前 sibling 位置，然后移动到父节点位置。
#[derive(Debug)]
pub struct AncestorSiblingIterator {
    position: Position,
}

impl Iterator for AncestorSiblingIterator {
    type Item = Position;

    fn next(&mut self) -> Option<Position> {
        let current_sibling_position = self.position.sibling();
        self.position = self.position.parent();
        Some(current_sibling_position)
    }
}

/// `AncestorIterator` 每次生成当前位置，然后移动到父节点位置。
#[derive(Debug)]
pub struct AncestorIterator {
    position: Position,
}

impl Iterator for AncestorIterator {
    type Item = Position;

    fn next(&mut self) -> Option<Position> {
        let current_position = self.position;
        self.position = self.position.parent();
        Some(current_position)
    }
}

/// 从左到右遍历 leaf，并按组成 full subtree 的分组产出这些子树的 root position。
///
/// `num_leaves` 中每个 1-bit 对应一个 full subtree。例如下方 5=0b101 个 leaf 的树中，
/// 两个 1-bit 分别对应 Fzn2 和 L4。
///
/// ```text
///            Non-fzn
///           /       \
///          /         \
///         /           \
///       Fzn2         Non-fzn
///      /   \           /   \
///     /     \         /     \
///    Fzn1    Fzn3  Non-fzn  [Placeholder]
///   /  \    /  \    /    \
///  L0  L1  L2  L3 L4   [Placeholder]
/// ```
pub struct FrozenSubTreeIterator {
    bitmap: u64,
    seen_leaves: u64,
    // 不变量：`seen_leaves < u64::MAX - bitmap`。
}

impl FrozenSubTreeIterator {
    pub fn new(num_leaves: LeafCount) -> Self {
        Self {
            bitmap: num_leaves,
            seen_leaves: 0,
        }
    }
}

impl Iterator for FrozenSubTreeIterator {
    type Item = Position;

    fn next(&mut self) -> Option<Position> {
        assert!(self.seen_leaves < u64::MAX - self.bitmap); // invariant

        if self.bitmap == 0 {
            return None;
        }

        // 找到剩余最大的 full subtree。
        // bitmap 的 MSB 表示它。例如 0b1010=10 个 leaf 的树，最大且最左的 full subtree 有
        // 0b1000=8 个 leaf：把 MSB 后所有位涂为 1 得到 0b1111，右移一次得到 0b0111，再加 1
        // 得到 0b1000=8。同时可观察到 full subtree root 的中序编号比最左 leaf 大
        // (num_leaves - 1)，也比最右 leaf 小 (num_leaves - 1)。
        let root_offset = smear_ones_for_u64(self.bitmap) >> 1;
        assert!(root_offset < self.bitmap); // relate bit logic to integer logic
        let num_leaves = root_offset + 1;
        let leftmost_leaf = Position::from_leaf_index(self.seen_leaves);
        let root = Position::from_inorder_index(leftmost_leaf.to_inorder_index() + root_offset);

        // 标记这部分已消费。
        self.bitmap &= !num_leaves;
        self.seen_leaves += num_leaves;

        Some(root)
    }
}

/// 给定大小为 `current_num_leaves` 的 accumulator，产出扩展到 `new_num_leaves` 时所需子树的位置。
///
/// 详见 [`crate::proof::accumulator::InMemoryAccumulator::append_subtrees`]。
pub struct FrozenSubtreeSiblingIterator {
    current_num_leaves: LeafCount,
    remaining_new_leaves: LeafCount,
}

impl FrozenSubtreeSiblingIterator {
    /// 根据当前 accumulator 大小和目标 accumulator 大小构造 `FrozenSubtreeSiblingIterator`。
    pub fn new(current_num_leaves: LeafCount, new_num_leaves: LeafCount) -> Self {
        assert!(
            new_num_leaves <= MAX_ACCUMULATOR_LEAVES,
            "An accumulator can have at most 2^{} leaves. Provided num_leaves: {}.",
            MAX_ACCUMULATOR_PROOF_DEPTH,
            new_num_leaves,
        );
        assert!(
            current_num_leaves <= new_num_leaves,
            "Number of leaves needs to be increasing: current_num_leaves: {}, new_num_leaves: {}",
            current_num_leaves,
            new_num_leaves
        );

        Self {
            current_num_leaves,
            remaining_new_leaves: new_num_leaves - current_num_leaves,
        }
    }

    /// 返回下一批能组成完整子树的 leaf 数。
    ///
    /// 例如剩余 5 个 leaf（..0101）时，下一批应取 `2 ^ (63 - 61 leading zeros) = 4` 个 leaf。
    fn next_new_leaf_batch(&self) -> LeafCount {
        let zeros = self.remaining_new_leaves.leading_zeros();
        1 << (MAX_ACCUMULATOR_PROOF_DEPTH - zeros as usize)
    }
}

impl Iterator for FrozenSubtreeSiblingIterator {
    type Item = Position;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_new_leaves == 0 {
            return None;
        }

        // 计算下一个子树大小。如果存在最右 frozen subtree，可以把它与相同大小的新子树合并，
        // 或在右侧追加更小子树。若 `self.current_num_leaves` 为 0 且没有最右 frozen subtree，
        // 则追加尽可能大的子树。
        let next_subtree_leaves = if self.current_num_leaves > 0 {
            let rightmost_frozen_subtree_leaves = 1 << self.current_num_leaves.trailing_zeros();
            if self.remaining_new_leaves >= rightmost_frozen_subtree_leaves {
                rightmost_frozen_subtree_leaves
            } else {
                self.next_new_leaf_batch()
            }
        } else {
            self.next_new_leaf_batch()
        };

        // 已知下一个子树大小后，计算该子树最左和最右 leaf；子树 root 是二者中点。
        let first_leaf_index = self.current_num_leaves;
        let last_leaf_index = first_leaf_index + next_subtree_leaves - 1;
        self.current_num_leaves += next_subtree_leaves;
        self.remaining_new_leaves -= next_subtree_leaves;

        Some(Position::from_inorder_index(
            first_leaf_index + last_leaf_index,
        ))
    }
}

fn children_of_node(node: u64) -> u64 {
    (isolate_rightmost_zero_bit(node) << 1) - 2
}

/// 在后序遍历中，计算遍历到 `node` 前已经经过多少节点，不包含 `node` 的子节点。
fn nodes_to_left_of(node: u64) -> u64 {
    // 若 node = 0b0100111，则 ones_up_to_level = 0b111。
    let ones_up_to_level = isolate_rightmost_zero_bit(node) - 1;
    // 清除由 level 产生的所有 1。
    let unset_level_zeros = node ^ ones_up_to_level;

    // 剩余位中，每次路径向右走都会留下一个 1。
    // 例如 node=5=0b101，unset_level_zeros=0b100，其中位置 2 的 1 表示 5 是 level 1
    // 上的右子节点；在这一层，左侧有 2^2 - 1 个子节点。
    //
    // 因此从 unset_level_zeros 中减去 1-bit 数量，用于抵消“level n 的右子节点左侧有
    // 2^n - 1 个子节点”这一事实。
    unset_level_zeros - u64::from(unset_level_zeros.count_ones())
}

/// 给定完美二叉树中序遍历编号 `node`，返回它在后序遍历中的访问顺序。
///
/// 例如考虑以下中序编号树：
///
/// ```text
///      3
///     /  \
///    /    \
///   1      5
///  / \    / \
/// 0   2  4   6
/// ```
///
/// 后序遍历编号为：
/// ```text
///      6
///     /  \
///    /    \
///   2      5
///  / \    / \
/// 0   1  3   4
/// ```
///
/// post_order_index(1) == 2
/// post_order_index(4) == 3
pub fn inorder_to_postorder(node: u64) -> u64 {
    let children = children_of_node(node);
    let left_nodes = nodes_to_left_of(node);

    children + left_nodes
}

pub fn postorder_to_inorder(mut node: u64) -> u64 {
    // 高度为 `n` 的满二叉树节点数是 `2^n - 1`。
    let mut full_binary_size = !0u64;
    let mut bitmap = 0u64;
    for i in (0..64).rev() {
        if node >= full_binary_size {
            node -= full_binary_size;
            bitmap |= 1 << i;
        }
        full_binary_size >>= 1;
    }
    let level = node as u32;
    let pos = bitmap >> level;
    Position::from_level_and_pos(level, pos).to_inorder_index()
}
