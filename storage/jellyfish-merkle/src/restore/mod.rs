// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块实现按小批 state chunk 恢复 `JellyfishMerkleTree` 的流程。
//!
//! restore 要求输入 state key hash 严格递增，并用 range proof 与期望 root hash 验证已经
//! 接收的前缀。恢复过程中只把已经“冻结”的左侧子树写入存储，最右侧路径保留在
//! `partial_nodes` 中等待后续 chunk。崩溃重启时可通过同版本最右叶子重建这些 partial
//! node，继续从上次边界恢复。

use crate::{
    node_type::{
        get_child_and_sibling_half_start, Child, Children, InternalNode, LeafNode, Node, NodeKey,
        NodeType,
    },
    NibbleExt, TreeReader, TreeWriter, ROOT_NIBBLE_HEIGHT,
};
use aptos_crypto::{
    hash::{CryptoHash, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_logger::info;
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::{
    nibble::{
        nibble_path::{NibbleIterator, NibblePath},
        ExpectNibble, Nibble,
    },
    proof::{SparseMerkleInternalNode, SparseMerkleLeafNode, SparseMerkleRangeProof},
    transaction::Version,
};
use itertools::Itertools;
use once_cell::sync::Lazy;
use std::{
    cmp::Eq,
    collections::HashMap,
    sync::{
        mpsc::{channel, Receiver},
        Arc,
    },
};

static IO_POOL: Lazy<rayon::ThreadPool> = Lazy::new(|| {
    rayon::ThreadPoolBuilder::new()
        .num_threads(32)
        .thread_name(|index| format!("jmt_batch_{}", index))
        .build()
        .unwrap()
});

#[derive(Clone, Debug, Eq, PartialEq)]
enum ChildInfo<K> {
    /// internal child；如果该子树已经冻结则记录 hash，否则为 `None`。
    ///
    /// restore 只有在看到同一前缀下所有 key 后，才能确定 internal node 的最终 hash。
    Internal {
        hash: Option<HashValue>,
        leaf_count: Option<usize>,
    },

    /// leaf child，包含完整 key hash 和 value index。
    Leaf(LeafNode<K>),
}

impl<K> ChildInfo<K>
where
    K: crate::Key + CryptoHash,
{
    /// 转为可写入 internal node 的 child，要求 internal child 的 hash 和 leaf_count 已确定。
    fn into_child(self, version: Version) -> Child {
        match self {
            Self::Internal { hash, leaf_count } => Child::new(
                hash.expect("Must have been initialized."),
                version,
                NodeType::Internal {
                    leaf_count: leaf_count.expect("Must be complete already."),
                },
            ),
            Self::Leaf(node) => Child::new(node.hash(), version, NodeType::Leaf),
        }
    }
}

#[derive(Clone, Debug)]
struct InternalInfo<K> {
    /// 该 partial internal node 的 `NodeKey`。
    node_key: NodeKey,

    /// 已知 child 集合；某个 nibble 出现后，对应位置会设为 `Some`。
    children: [Option<ChildInfo<K>>; 16],
}

impl<K> InternalInfo<K>
where
    K: crate::Key + CryptoHash,
{
    /// 创建没有任何 child 的 partial internal node。
    fn new_empty(node_key: NodeKey) -> Self {
        Self {
            node_key,
            children: Default::default(),
        }
    }

    fn set_child(&mut self, index: usize, child_info: ChildInfo<K>) {
        self.children[index] = Some(child_info);
    }

    /// 转为完整 `InternalNode`，前提是所有 child 都已冻结并填好 hash/leaf_count。
    fn into_internal_node(mut self, version: Version) -> (NodeKey, InternalNode) {
        let mut children = Vec::with_capacity(self.children.len());

        // Calling `into_iter` on an array is equivalent to calling `iter`:
        // https://github.com/rust-lang/rust/issues/25725. So we use `iter_mut` and `take`.
        for (index, child_info_option) in self.children.iter_mut().enumerate() {
            if let Some(child_info) = child_info_option.take() {
                children.push((index.expect_nibble(), child_info.into_child(version)));
            }
        }

        (
            self.node_key,
            InternalNode::new(Children::from_sorted(children)),
        )
    }
}

pub struct JellyfishMerkleRestore<K> {
    /// 写入恢复节点的底层存储。
    store: Arc<dyn TreeWriter<K>>,

    /// 正在恢复的目标版本；本次 restore 写入的所有节点都使用该版本。
    version: Version,

    /// 尚未冻结的最右路径 partial node。
    ///
    /// `partial_nodes[i-1]` 是 `partial_nodes[i]` 的父节点。由于输入 key 从左到右递增，
    /// 父节点中除最右已知 child 外的左侧 child 都可以冻结并写入 `frozen_nodes`。
    ///
    /// At any point in time, the structure looks like the following:
    ///
    /// ```text
    /// +----+----+----+----+----+----+----+----+
    /// |    |    |    |    |    |    |    | C  |  partial_nodes[0]
    /// +----+----+----+----+----+----+----+----+
    ///   |         |              |
    ///   |         |              |
    ///   |         |              |
    ///   v         v              v
    /// Frozen    Frozen     +----+----+----+----+----+----+----+----+
    ///                      |    |    |    | B  |    |    | A  |    |  partial_nodes[1]
    ///                      +----+----+----+----+----+----+----+----+
    ///                             |         |
    ///                             |         |
    ///                             |         |
    ///                             v         v
    ///                            Frozen    Previously inserted state
    /// ```
    ///
    /// We insert the states from left to right. So if the next state appears at position `A`,
    /// it will cause the leaf at position `B` to be frozen. If it appears at position `B`, it
    /// might cause a few internal nodes to be created additionally. If it appears at position `C`,
    /// it will also cause `partial_nodes[1]` to be added to `frozen_nodes` as an internal node and
    /// be removed from `partial_nodes`.
    partial_nodes: Vec<InternalInfo<K>>,

    /// 已完整恢复、可写入存储的节点集合。
    frozen_nodes: HashMap<NodeKey, Node<K>>,

    /// 最近加入的 leaf，用于保证 chunk 之间 key 严格递增，并参与 proof 验证。
    previous_leaf: Option<LeafNode<K>>,

    /// 最近一次启动后已接收的 key 数量。
    num_keys_received: u64,

    /// restore 完成时期望得到的 root hash。
    expected_root_hash: HashValue,

    /// restore 已完成；后续 chunk 都会被视为重叠输入并忽略。
    finished: bool,

    async_commit: bool,
    async_commit_result: Option<Receiver<Result<()>>>,
}

impl<K> JellyfishMerkleRestore<K>
where
    K: crate::Key + CryptoHash + 'static,
{
    pub fn new<D: 'static + TreeReader<K> + TreeWriter<K>>(
        store: Arc<D>,
        version: Version,
        expected_root_hash: HashValue,
        async_commit: bool,
    ) -> Result<Self> {
        let tree_reader = Arc::clone(&store);
        let (finished, partial_nodes, previous_leaf) = if let Some(root_node) =
            tree_reader.get_node_option(&NodeKey::new_empty_path(version), "restore")?
        {
            info!("Previous restore is complete, checking root hash.");
            ensure!(
                root_node.hash() == expected_root_hash,
                "Previous completed restore has root hash {}, expecting {}",
                root_node.hash(),
                expected_root_hash,
            );
            (true, vec![], None)
        } else if let Some((node_key, leaf_node)) = tree_reader.get_rightmost_leaf(version)? {
            // 上次 restore 中途崩溃时，通过最右叶子恢复崩溃前的 partial node 边界。
            (
                false,
                Self::recover_partial_nodes(tree_reader.as_ref(), version, node_key)?,
                Some(leaf_node),
            )
        } else {
            (
                false,
                vec![InternalInfo::new_empty(NodeKey::new_empty_path(version))],
                None,
            )
        };

        Ok(Self {
            store,
            version,
            partial_nodes,
            frozen_nodes: HashMap::new(),
            previous_leaf,
            num_keys_received: 0,
            expected_root_hash,
            finished,
            async_commit,
            async_commit_result: None,
        })
    }

    pub fn new_overwrite<D: 'static + TreeWriter<K>>(
        store: Arc<D>,
        version: Version,
        expected_root_hash: HashValue,
    ) -> Result<Self> {
        Ok(Self {
            store,
            version,
            partial_nodes: vec![InternalInfo::new_empty(NodeKey::new_empty_path(version))],
            frozen_nodes: HashMap::new(),
            previous_leaf: None,
            num_keys_received: 0,
            expected_root_hash,
            finished: false,
            async_commit: false,
            async_commit_result: None,
        })
    }

    pub fn previous_key_hash(&self) -> Option<HashValue> {
        if self.finished {
            // Hack: prevent any chunk to be added.
            Some(HashValue::new([0xFF; HashValue::LENGTH]))
        } else {
            self.previous_leaf.as_ref().map(|leaf| *leaf.account_key())
        }
    }

    /// 从存储中恢复 partial node。
    ///
    /// restore 只会写入已经冻结的左侧子树；最右叶子的祖先中，尚未落盘的部分就是需要重建的
    /// partial node。
    fn recover_partial_nodes(
        store: &dyn TreeReader<K>,
        version: Version,
        rightmost_leaf_node_key: NodeKey,
    ) -> Result<Vec<InternalInfo<K>>> {
        ensure!(
            !rightmost_leaf_node_key.nibble_path().is_empty(),
            "Root node would not be written until entire restoration process has completed \
             successfully.",
        );

        // 从最右叶子的父节点向上查找；已存在于存储的节点说明已经冻结，不属于 partial。
        let mut node_key = rightmost_leaf_node_key.gen_parent_node_key();
        while store.get_node_option(&node_key, "restore")?.is_some() {
            node_key = node_key.gen_parent_node_key();
        }

        // 从底向上重建 partial node，并扫描每个可能 child 位置恢复已冻结 child。
        let mut partial_nodes = vec![];
        // 第一轮没有更低层 partial child，因此用 `None` 区分底层节点。
        let mut previous_child_index = None;

        loop {
            let mut internal_info = InternalInfo::new_empty(node_key.clone());

            for i in 0..previous_child_index.unwrap_or(16) {
                let child_node_key = node_key.gen_child_node_key(version, (i as u8).into());
                if let Some(node) = store.get_node_option(&child_node_key, "restore")? {
                    let child_info = match node {
                        Node::Internal(internal_node) => ChildInfo::Internal {
                            hash: Some(internal_node.hash()),
                            leaf_count: Some(internal_node.leaf_count()),
                        },
                        Node::Leaf(leaf_node) => ChildInfo::Leaf(leaf_node),
                        Node::Null => unreachable!("Child cannot be Null"),
                    };
                    internal_info.set_child(i, child_info);
                }
            }

            // 非底层 partial node 在 `previous_child_index` 处还有一个未冻结 child，
            // 其 hash/leaf_count 只有后续冻结时才能确定。
            if let Some(index) = previous_child_index {
                internal_info.set_child(index, ChildInfo::Internal {
                    hash: None,
                    leaf_count: None,
                });
            }

            partial_nodes.push(internal_info);
            if node_key.nibble_path().is_empty() {
                break;
            }
            previous_child_index = node_key.nibble_path().last().map(|x| u8::from(x) as usize);
            node_key = node_key.gen_parent_node_key();
        }

        partial_nodes.reverse();
        Ok(partial_nodes)
    }

    /// 恢复一个 state chunk。
    ///
    /// 先用 range proof 和期望 root hash 校验 chunk，再把冻结节点写入存储。chunk 无效时返回
    /// 错误，并且不会提交本 chunk 生成的冻结节点。
    pub fn add_chunk_impl(
        &mut self,
        chunk: Vec<(&K, HashValue)>,
        proof: SparseMerkleRangeProof,
    ) -> Result<()> {
        self.verify_chunk(chunk, proof)?;
        self.commit_chunk()
    }

    /// 校验一个 chunk 并把冻结节点暂存在内存中。
    ///
    /// 调用方随后必须调用 [`Self::commit_chunk`] 写入。若这里返回错误，内存状态可能已经
    /// 部分推进，应该放弃本次 restore，而不是继续追加 chunk。
    pub fn verify_chunk(
        &mut self,
        mut chunk: Vec<(&K, HashValue)>,
        proof: SparseMerkleRangeProof,
    ) -> Result<()> {
        if self.finished {
            info!("State snapshot restore already finished, ignoring entire chunk.");
            return Ok(());
        }

        if let Some(prev_leaf) = &self.previous_leaf {
            let skip_until = chunk
                .iter()
                .find_position(|(key, _hash)| key.hash() > *prev_leaf.account_key());
            chunk = match skip_until {
                None => {
                    info!("Skipping entire chunk.");
                    return Ok(());
                },
                Some((0, _)) => chunk,
                Some((num_to_skip, next_leaf)) => {
                    info!(
                        num_to_skip = num_to_skip,
                        next_leaf = next_leaf,
                        "Skipping leaves."
                    );
                    chunk.split_off(num_to_skip)
                },
            }
        };
        if chunk.is_empty() {
            return Ok(());
        }

        for (key, value_hash) in chunk {
            let hashed_key = key.hash();
            if let Some(ref prev_leaf) = self.previous_leaf {
                ensure!(
                    &hashed_key > prev_leaf.account_key(),
                    "State keys must come in increasing order.",
                )
            }
            self.previous_leaf.replace(LeafNode::new(
                hashed_key,
                value_hash,
                (key.clone(), self.version),
            ));
            self.add_one(key, value_hash);
            self.num_keys_received += 1;
        }

        // 校验目前已添加的内容是否都正确。
        self.verify(proof)?;
        Ok(())
    }

    /// 写入 [`Self::verify_chunk`] 暂存的冻结节点。
    ///
    /// 异步提交模式下，会先等待上一批写入完成，再把当前批次交给后台线程池。
    pub fn commit_chunk(&mut self) -> Result<()> {
        if self.finished || self.frozen_nodes.is_empty() {
            return Ok(());
        }

        if self.async_commit {
            self.wait_for_async_commit()?;
            let (tx, rx) = channel();
            self.async_commit_result = Some(rx);

            let mut frozen_nodes = HashMap::new();
            std::mem::swap(&mut frozen_nodes, &mut self.frozen_nodes);
            let store = self.store.clone();

            IO_POOL.spawn(move || {
                let res = store.write_node_batch(&frozen_nodes);
                tx.send(res).unwrap();
            });
        } else {
            self.store.write_node_batch(&self.frozen_nodes)?;
            self.frozen_nodes.clear();
        }

        Ok(())
    }

    /// 将一个 state 插入当前 partial path。
    fn add_one(&mut self, new_key: &K, new_value_hash: HashValue) {
        let new_hashed_key = new_key.hash();
        let nibble_path = NibblePath::new_even(new_hashed_key.to_vec());
        let mut nibbles = nibble_path.nibbles();

        for i in 0..ROOT_NIBBLE_HEIGHT {
            let child_index = u8::from(nibbles.next().expect("This nibble must exist.")) as usize;

            assert!(i < self.partial_nodes.len());
            match self.partial_nodes[i].children[child_index] {
                Some(ref child_info) => {
                    // 如果该位置存在 internal node，则继续处理下一个 nibble。
                    // 这里处理 leaf 情况。
                    if let ChildInfo::Leaf(node) = child_info {
                        assert_eq!(
                            i,
                            self.partial_nodes.len() - 1,
                            "If we see a leaf, there will be no more partial internal nodes on \
                             lower level, since they would have been frozen.",
                        );

                        let existing_leaf = node.clone();
                        self.insert_at_leaf(
                            child_index,
                            existing_leaf,
                            new_key,
                            new_value_hash,
                            nibbles,
                        );
                        break;
                    }
                },
                None => {
                    // 这表示即将在该位置放入一个 leaf；其左侧的所有 descendants 现在都被冻结。
                    self.freeze(i + 1);

                    // 将该位置标记为 leaf child。
                    self.partial_nodes[i].set_child(
                        child_index,
                        ChildInfo::Leaf(LeafNode::new(
                            new_hashed_key,
                            new_value_hash,
                            (new_key.clone(), self.version),
                        )),
                    );

                    // We do not add this leaf node to self.frozen_nodes because we don't know its
                    // node key yet. We will know its node key when the next state comes.
                    break;
                },
            }
        }
    }

    /// Inserts a new state at the position of the existing leaf node. We may need to create
    /// multiple internal nodes depending on the length of the common prefix of the existing key
    /// and the new key.
    fn insert_at_leaf(
        &mut self,
        child_index: usize,
        existing_leaf: LeafNode<K>,
        new_key: &K,
        new_value_hash: HashValue,
        mut remaining_nibbles: NibbleIterator,
    ) {
        let num_existing_partial_nodes = self.partial_nodes.len();

        // 该位置的节点变成 internal node。由于未来可能继续在这里插入更多节点，
        // 现在还不知道它的 hash。
        self.partial_nodes[num_existing_partial_nodes - 1].set_child(
            child_index,
            ChildInfo::Internal {
                hash: None,
                leaf_count: None,
            },
        );

        // 接下来从上到下构造新的 internal nodes。除最底层节点外，
        // 这些 internal node 目前都只有一个 internal node child。
        let new_hashed_key = CryptoHash::hash(new_key);
        let common_prefix_len = existing_leaf
            .account_key()
            .common_prefix_nibbles_len(new_hashed_key);
        for _ in num_existing_partial_nodes..common_prefix_len {
            let visited_nibbles = remaining_nibbles.visited_nibbles().collect();
            let next_nibble = remaining_nibbles.next().expect("This nibble must exist.");
            let new_node_key = NodeKey::new(self.version, visited_nibbles);

            let mut internal_info = InternalInfo::new_empty(new_node_key);
            internal_info.set_child(u8::from(next_nibble) as usize, ChildInfo::Internal {
                hash: None,
                leaf_count: None,
            });
            self.partial_nodes.push(internal_info);
        }

        // 最后一个 internal node 会有两个 leaf node children。
        let visited_nibbles = remaining_nibbles.visited_nibbles().collect();
        let new_node_key = NodeKey::new(self.version, visited_nibbles);
        let mut internal_info = InternalInfo::new_empty(new_node_key);

        // 接下来把已有 leaf 作为该 internal node 的 child。
        let existing_child_index = existing_leaf.account_key().get_nibble(common_prefix_len);
        internal_info.set_child(
            u8::from(existing_child_index) as usize,
            ChildInfo::Leaf(existing_leaf),
        );

        // Do not set the new child for now. We always call `freeze` first, then set the new child
        // later, because this way it's easier in `freeze` to find the correct leaf to freeze --
        // it's always the rightmost leaf on the lowest level.
        self.partial_nodes.push(internal_info);
        self.freeze(self.partial_nodes.len());

        // Now we set the new child.
        let new_child_index = new_hashed_key.get_nibble(common_prefix_len);
        assert!(
            new_child_index > existing_child_index,
            "New leaf must be on the right.",
        );
        self.partial_nodes
            .last_mut()
            .expect("This node must exist.")
            .set_child(
                u8::from(new_child_index) as usize,
                ChildInfo::Leaf(LeafNode::new(
                    new_hashed_key,
                    new_value_hash,
                    (new_key.clone(), self.version),
                )),
            );
    }

    /// Puts the nodes that will not be changed later in `self.frozen_nodes`.
    fn freeze(&mut self, num_remaining_partial_nodes: usize) {
        self.freeze_previous_leaf();
        self.freeze_internal_nodes(num_remaining_partial_nodes);
    }

    /// 冻结先前添加的 leaf node。
    /// 它应始终是最低层最右侧的 leaf node，由上一次 `add_one` 调用插入。
    fn freeze_previous_leaf(&mut self) {
        // 如果这是第一个 key，则没有先前 leaf 需要冻结。
        if self.num_keys_received == 0 {
            return;
        }

        let last_node = self
            .partial_nodes
            .last()
            .expect("Must have at least one partial node.");
        let rightmost_child_index = last_node
            .children
            .iter()
            .rposition(|x| x.is_some())
            .expect("Must have at least one child.");

        match last_node.children[rightmost_child_index] {
            Some(ChildInfo::Leaf(ref node)) => {
                let child_node_key = last_node
                    .node_key
                    .gen_child_node_key(self.version, (rightmost_child_index as u8).into());
                self.frozen_nodes
                    .insert(child_node_key, node.clone().into());
            },
            _ => panic!("Must have at least one child and must not have further internal nodes."),
        }
    }

    /// 冻结额外的 internal nodes。
    /// 只保留 `num_remaining_nodes` 个 partial internal nodes，更低层的节点会被冻结。
    fn freeze_internal_nodes(&mut self, num_remaining_nodes: usize) {
        while self.partial_nodes.len() > num_remaining_nodes {
            let last_node = self.partial_nodes.pop().expect("This node must exist.");
            let (node_key, internal_node) = last_node.into_internal_node(self.version);
            // 在把该节点移入 `frozen_nodes` 前保留它的 hash，以便后续更新其 parent。
            let node_hash = internal_node.hash();
            let node_leaf_count = internal_node.leaf_count();
            self.frozen_nodes.insert(node_key, internal_node.into());

            // 既然已经计算出上面 internal node 的 hash，也更新它的 parent，除非它是 root node。
            if let Some(parent_node) = self.partial_nodes.last_mut() {
                // 该 internal node 目前必须是其 parent 最右侧的 child。
                let rightmost_child_index = parent_node
                    .children
                    .iter()
                    .rposition(|x| x.is_some())
                    .expect("Must have at least one child.");

                match parent_node.children[rightmost_child_index] {
                    Some(ChildInfo::Internal {
                        ref mut hash,
                        ref mut leaf_count,
                    }) => {
                        assert_eq!(hash.replace(node_hash), None);
                        assert_eq!(leaf_count.replace(node_leaf_count), None);
                    },
                    _ => panic!(
                        "Must have at least one child and the rightmost child must not be a leaf."
                    ),
                }
            }
        }
    }

    /// 校验目前已添加的所有状态（从最左侧状态到 `self.previous_leaf`）是否正确。
    /// 换言之，应能组合所有已有状态和 `proof` 构造出 `self.expected_root_hash`。
    #[allow(clippy::collapsible_if)]
    fn verify(&self, proof: SparseMerkleRangeProof) -> Result<()> {
        let previous_leaf = self
            .previous_leaf
            .as_ref()
            .expect("The previous leaf must exist.");

        let previous_key = previous_leaf.account_key();
        // 如果拥有从 root 到 `previous_key` 路径上的所有 siblings，就应能计算 root hash。
        // 右侧 siblings 已经在 proof 中；这里计算左侧 siblings，它们表示所有已添加过的状态。
        let mut left_siblings = vec![];

        // 下面的过程可能在左侧加入一些额外 placeholder siblings，但判断循环何时停止并不简单。
        // 因此先加入这些 siblings，再在下一步移除它们。
        let mut num_visited_right_siblings = 0;
        for (i, bit) in previous_key.iter_bits().enumerate() {
            if bit {
                // 该节点是右 child，左侧应存在一个 sibling。
                let sibling = if i >= self.partial_nodes.len() * 4 {
                    *SPARSE_MERKLE_PLACEHOLDER_HASH
                } else {
                    Self::compute_left_sibling(
                        &self.partial_nodes[i / 4],
                        previous_key.get_nibble(i / 4),
                        (3 - i % 4) as u8,
                    )
                };
                left_siblings.push(sibling);
            } else {
                // 该节点是左 child，右侧应存在一个 sibling。
                num_visited_right_siblings += 1;
            }
        }
        ensure!(
            num_visited_right_siblings >= proof.right_siblings().len(),
            "Too many right siblings in the proof.",
        );

        // 现在移除底部额外的 placeholder siblings。
        // 如果最后一个 sibling 既是 placeholder，又位于左侧，就持续移除。
        for bit in previous_key.iter_bits().rev() {
            if bit {
                if *left_siblings.last().expect("This sibling must exist.")
                    == *SPARSE_MERKLE_PLACEHOLDER_HASH
                {
                    left_siblings.pop();
                } else {
                    break;
                }
            } else if num_visited_right_siblings > proof.right_siblings().len() {
                num_visited_right_siblings -= 1;
            } else {
                break;
            }
        }

        // left siblings 必须使用与 proof 中 right siblings 相同的顺序。
        left_siblings.reverse();

        // 已经拥有全部 siblings，现在校验 proof。
        proof
            .verify(
                self.expected_root_hash,
                SparseMerkleLeafNode::new(*previous_key, previous_leaf.value_hash()),
                left_siblings,
            )
            .map_err(Into::into)
    }

    /// 计算第 `n` 个 child 左侧的 sibling。
    fn compute_left_sibling(partial_node: &InternalInfo<K>, n: Nibble, height: u8) -> HashValue {
        assert!(height < 4);
        let width = 1usize << height;
        let start = get_child_and_sibling_half_start(n, height).1 as usize;
        Self::compute_left_sibling_impl(&partial_node.children[start..start + width]).0
    }

    /// 返回 subtree 指定部分的 hash，以及该部分是否为 leaf node。
    fn compute_left_sibling_impl(children: &[Option<ChildInfo<K>>]) -> (HashValue, bool) {
        assert!(!children.is_empty());

        let num_children = children.len();
        assert!(num_children.is_power_of_two());

        if num_children == 1 {
            match &children[0] {
                Some(ChildInfo::Internal { hash, .. }) => {
                    (*hash.as_ref().expect("The hash must be known."), false)
                },
                Some(ChildInfo::Leaf(node)) => (node.hash(), true),
                None => (*SPARSE_MERKLE_PLACEHOLDER_HASH, true),
            }
        } else {
            let (left_hash, left_is_leaf) =
                Self::compute_left_sibling_impl(&children[..num_children / 2]);
            let (right_hash, right_is_leaf) =
                Self::compute_left_sibling_impl(&children[num_children / 2..]);

            if left_hash == *SPARSE_MERKLE_PLACEHOLDER_HASH && right_is_leaf {
                (right_hash, true)
            } else if left_is_leaf && right_hash == *SPARSE_MERKLE_PLACEHOLDER_HASH {
                (left_hash, true)
            } else {
                (
                    SparseMerkleInternalNode::new(left_hash, right_hash).hash(),
                    false,
                )
            }
        }
    }

    pub fn wait_for_async_commit(&mut self) -> Result<()> {
        if let Some(rx) = self.async_commit_result.take() {
            rx.recv()??;
        }
        Ok(())
    }

    /// Finishes the restoration process. This tells the code that there is no more state,
    /// otherwise we can not freeze the rightmost leaf and its ancestors.
    pub fn finish_impl(mut self) -> Result<()> {
        self.wait_for_async_commit()?;
        // Deal with the special case when the entire tree has a single leaf or null node.
        if self.partial_nodes.len() == 1 {
            let mut num_children = 0;
            let mut leaf = None;
            for i in 0..16 {
                if let Some(ref child_info) = self.partial_nodes[0].children[i] {
                    num_children += 1;
                    if let ChildInfo::Leaf(node) = child_info {
                        leaf = Some(node.clone());
                    }
                }
            }

            match num_children {
                0 => {
                    let node_key = NodeKey::new_empty_path(self.version);
                    assert!(self.frozen_nodes.is_empty());
                    self.frozen_nodes.insert(node_key, Node::Null);
                    self.store.write_node_batch(&self.frozen_nodes)?;
                    return Ok(());
                },
                1 => {
                    if let Some(node) = leaf {
                        let node_key = NodeKey::new_empty_path(self.version);
                        assert!(self.frozen_nodes.is_empty());
                        self.frozen_nodes.insert(node_key, node.into());
                        self.store.write_node_batch(&self.frozen_nodes)?;
                        return Ok(());
                    }
                },
                _ => (),
            }
        }

        self.freeze(0);
        self.store.write_node_batch(&self.frozen_nodes)?;
        Ok(())
    }
}

impl<K> Drop for JellyfishMerkleRestore<K> {
    fn drop(&mut self) {
        if let Some(rx) = self.async_commit_result.take() {
            rx.recv().unwrap().unwrap();
        }
    }
}
