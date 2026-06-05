// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    proof::{AccumulatorConsistencyProof, MerkleTreeInternalNode, TransactionAccumulatorSummary},
    transaction::Version,
};
use aptos_crypto::hash::{
    CryptoHash, HashValue, TransactionAccumulatorHasher, ACCUMULATOR_PLACEHOLDER_HASH,
};
use std::{cell::RefCell, collections::HashMap};

type Children = (HashValue, Option<HashValue>);

/// 不可变 transaction accumulator。
///
/// 这不是 summary，因为它保存所有叶子节点并缓存内部节点，可方便地计算
/// `0..=self.version()` 范围内任意版本的 root hash、consistency proof 等。
///
/// 该 mock 故意避开现有 storage 实现和 `Position` API，使测试能从另一套尽量不同的实现
/// 交叉验证正确性。这里主要使用带内部 cache 的朴素递归算法。
///
/// 注意：仅用于测试代码；遇到异常会直接 panic，不适合作为生产 accumulator 实现。
#[derive(Clone, Debug)]
pub struct MockTransactionAccumulator {
    /// 叶子节点列表。
    leaves: Vec<HashValue>,
    /// 从子节点对映射到父节点的 cache。
    c2p: RefCell<HashMap<Children, HashValue>>,
    /// 从父节点映射到子节点对的 cache。
    p2c: RefCell<HashMap<HashValue, Children>>,
}

impl MockTransactionAccumulator {
    /// 基于叶子节点哈希列表创建完整 transaction accumulator。
    pub fn from_leaves(leaves: Vec<HashValue>) -> Self {
        assert!(!leaves.is_empty());
        Self {
            leaves,
            c2p: RefCell::new(HashMap::new()),
            p2c: RefCell::new(HashMap::new()),
        }
    }

    /// 使用给定 version 生成 mock 叶子哈希，并创建 accumulator。
    pub fn with_version(version: Version) -> Self {
        Self::from_leaves(mock_txn_hashes(version))
    }

    pub fn version(&self) -> Version {
        self.leaves.len() as u64 - 1
    }

    fn hash_internal_inner(pair: Children) -> HashValue {
        let (left, maybe_right) = pair;
        let right = maybe_right.unwrap_or(*ACCUMULATOR_PLACEHOLDER_HASH);
        MerkleTreeInternalNode::<TransactionAccumulatorHasher>::new(left, right).hash()
    }

    /// 根据一对子节点计算父节点哈希，并同时更新内部 cache。
    fn hash_internal(&self, pair: Children) -> HashValue {
        let parent = *self
            .c2p
            .borrow_mut()
            .entry(pair)
            .or_insert_with(|| Self::hash_internal_inner(pair));
        self.p2c.borrow_mut().insert(parent, pair);
        parent
    }

    /// 获取特定 version 的 accumulator root hash。
    ///
    /// 注意：该方法会顺带填充 parent<->child cache。
    pub fn get_root_hash(&self, version: Version) -> HashValue {
        assert!(version <= self.version());
        let leaves_view = &self.leaves[0..=version as usize];

        let mut level = leaves_view.to_vec();
        while level.len() != 1 {
            let siblings_iter = level.chunks(2);
            level = siblings_iter
                .map(|pair| self.hash_internal((pair[0], pair.get(1).copied())))
                .collect();
        }

        level.into_iter().next().unwrap()
    }

    fn children(&self, parent: HashValue) -> Option<Children> {
        // 断言：parent 位于内部节点集合中。
        self.p2c.borrow().get(&parent).copied()
    }

    fn height(&self, subtree_root: HashValue) -> u64 {
        // 断言：subtree_root 位于内部节点集合中。
        match self.children(subtree_root) {
            // 叶子没有子节点。
            None => 0,
            Some((left, _)) => self.height(left) + 1,
        }
    }

    /// 如果节点是完整的，则它是冻结的。
    ///
    /// 节点完整的条件是：它是叶子，或两个子节点都完整。由于这是 accumulator，
    /// 右子树完整也意味着左子树完整。
    fn is_frozen(&self, subtree_root: HashValue) -> bool {
        // 断言：subtree_root 位于内部节点集合中。
        match self.children(subtree_root) {
            // 叶子节点 ==> 冻结。
            None => true,
            // 右子树完整 ==> 左子树也完整 ==> 冻结。
            Some((_, Some(right))) => self.is_frozen(right),
            // 非完整 ==> 非冻结。
            Some((_, None)) => false,
        }
    }

    /// f(n) := if n.is_frozen => [n]
    ///         else           => f(n.left) || f(n.right)
    fn frozen_subtrees(&self, subtree_root: HashValue) -> Vec<HashValue> {
        // 断言：subtree_root 位于内部节点集合中。
        if self.is_frozen(subtree_root) {
            vec![subtree_root]
        } else {
            let (left, maybe_right) = self.children(subtree_root).unwrap();
            let mut left_subtrees = self.frozen_subtrees(left);
            let right_subtrees = maybe_right
                .map(|right| self.frozen_subtrees(right))
                .unwrap_or_default();
            left_subtrees.extend(right_subtrees);
            left_subtrees
        }
    }

    pub fn get_accumulator_summary(&self, version: Version) -> TransactionAccumulatorSummary {
        assert!(version <= self.version());

        let genesis_consistency_proof = self.get_consistency_proof(None, version);
        TransactionAccumulatorSummary::try_from_genesis_proof(genesis_consistency_proof, version)
            .unwrap()
    }

    pub fn get_consistency_proof(
        &self,
        start_version: Option<Version>,
        end_version: Version,
    ) -> AccumulatorConsistencyProof {
        assert!(start_version <= Some(end_version));
        assert!(end_version <= self.version());

        let maybe_old_root = start_version.map(|v| self.get_root_hash(v));
        let new_root = self.get_root_hash(end_version);

        let height_diff = maybe_old_root
            .map(|old_root| self.height(new_root) - self.height(old_root))
            .unwrap_or(0);

        let subtrees = self.frozen_subtree_diff(maybe_old_root, new_root, height_diff);
        AccumulatorConsistencyProof::new(subtrees)
    }

    /// 给定旧版本和新版本的子树 root，找出把旧子树的冻结子树扩展到新子树冻结子树所需的
    /// 冻结子树兄弟节点。
    ///
    /// 该方法是递归的，通常从旧 accumulator 和新 accumulator 的 root hash 开始。新
    /// accumulator root 的高度可能更高；向左递归 `height_diff` 次后，旧/新子树 root
    /// 会跟踪到相同位置。当二者跟踪同一位置时，`height_diff == 0`。
    ///
    /// 旧子树参数是 [`Option`]；为 [`None`] 时，表示旧 accumulator 在该位置没有子树。
    ///
    /// ```not_rust
    /// // 基础情形：
    /// // 该位置在旧子树中不存在
    /// f(None, new, _) := frozen_subtrees(new)
    /// // 节点在两个 accumulator 中都 frozen
    /// f(Some(same), same, 0) := []
    ///
    /// // 归纳步骤：
    /// // 相同位置
    /// f(Some(old), new, 0)
    ///     := f(Some(old.left), new.left, 0) || new.maybe_right.map(|new_right| f(old.maybe_right, new_right, 0))
    /// // new.height > old.height ==> old 位于 new 的左后代中
    /// f(Some(old), new, dh > 0)
    ///     := f(Some(old), new.left, dh - 1) || f(None, new.right, _)
    /// ```
    fn frozen_subtree_diff(
        &self,
        maybe_old_subtree: Option<HashValue>,
        new_subtree: HashValue,
        height_diff: u64,
    ) -> Vec<HashValue> {
        // 断言：Some(old_subtree) 和 new_subtree 都在内部节点集合中。

        let old_subtree = match maybe_old_subtree {
            Some(old_subtree) => old_subtree,
            // 如果当前位于与旧 accumulator 不相交的子树，只需要该子树的 frozen subtrees。
            None => return self.frozen_subtrees(new_subtree),
        };

        if height_diff == 0 {
            // 旧子树和新子树位于相同位置。

            if old_subtree == new_subtree {
                // 相同子树在两个 accumulator 中都 frozen，此处不需要任何 proof 元素。
                vec![]
            } else {
                // 该子树在旧/新 accumulator 中不同。

                let (old_left, maybe_old_right) = self
                    .children(old_subtree)
                    .expect("cannot have two different leaf nodes");
                let (new_left, maybe_new_right) = self
                    .children(new_subtree)
                    .expect("cannot have two different leaf nodes");

                // 分别向左、向右递归。
                let mut left_subtrees = self.frozen_subtree_diff(Some(old_left), new_left, 0);
                let right_subtrees = maybe_new_right
                    .map(|new_right| self.frozen_subtree_diff(maybe_old_right, new_right, 0))
                    .unwrap_or_default();
                left_subtrees.extend(right_subtrees);
                left_subtrees
            }
        } else {
            // 新子树仍在旧子树上方；旧子树位于新子树的某个左后代中。

            let (left, maybe_right) = self
                .children(new_subtree)
                .expect("non-zero height_diff implies new_subtree is an internal node, which must have children");
            let right = maybe_right
                .expect("non-zero height_diff implies new subtree must have a right child");
            // 向左递归。
            let mut left_subtrees =
                self.frozen_subtree_diff(Some(old_subtree), left, height_diff - 1);
            // 这等价于 frozen_subtrees(new.right)，因为右子树总是不相交。
            let right_subtrees = self.frozen_subtree_diff(None, right, 0);
            left_subtrees.extend(right_subtrees);
            left_subtrees
        }
    }
}

fn mock_txn_hashes(version: Version) -> Vec<HashValue> {
    (0..=version).map(HashValue::from_u64).collect::<Vec<_>>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{block_info::BlockInfo, ledger_info::LedgerInfo};
    use proptest::prelude::*;

    fn mock_ledger_info(version: Version, root_hash: HashValue) -> LedgerInfo {
        LedgerInfo::new(
            BlockInfo::new(0, 0, HashValue::zero(), root_hash, version, 0, None),
            HashValue::zero(),
        )
    }

    #[test]
    fn test_mock_accumulator() {
        let end = 255;

        // A
        let accumulator = MockTransactionAccumulator::with_version(end);
        assert_eq!(accumulator.version(), end);

        let end_li = mock_ledger_info(end, accumulator.get_root_hash(end));

        // 检查 { m1, m2 : 0 <= m1 <= m2 <= end } 下 accumulator A 和 B 具有相同 root hash。
        // |------------------------------------------->|        A: accumulator
        // |--------------->|------------>|------------>|        B: B_{None,m1}.extend(B_{m1,m2}).extend(B_{m2,end})
        // 0               m1            m2            end
        //    B_{None,m1}      B_{m1,m2}     B_{m2,end}    B_{i,j}: accumulator.consistency_proof(i, j)
        proptest!(|((m1, m2) in (0..=end).prop_flat_map(|m1| (Just(m1), m1..=end)))| {
            // B_{None,m1}
            let accumulator_summary = accumulator.get_accumulator_summary(m1);
            assert_eq!(accumulator_summary.version(), m1);
            assert_eq!(accumulator_summary.root_hash(), accumulator.get_root_hash(m1));

            // B_{m1,m2}
            let mid1_to_mid2 = accumulator.get_consistency_proof(Some(m1), m2);
            let mid2_li = mock_ledger_info(m2, accumulator.get_root_hash(m2));

            // B_{None,m1}.extend(B_{m1,m2})
            let accumulator_summary = accumulator_summary
                .try_extend_with_proof(&mid1_to_mid2, &mid2_li)
                .unwrap();

            // B_{m2,end}
            let mid2_to_end = accumulator.get_consistency_proof(Some(m2), end);

            // B_{None,m1}.extend(B_{m1,m2}).extend(B_{m2,end})
            accumulator_summary.try_extend_with_proof(&mid2_to_end, &end_li).unwrap();
        });
    }
}
