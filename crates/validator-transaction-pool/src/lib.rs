// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_channels::aptos_channel;
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_infallible::Mutex;
use aptos_types::validator_txn::{Topic, ValidatorTransaction};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{Debug, Formatter},
    sync::Arc,
    time::Instant,
};

pub enum TransactionFilter {
    PendingTxnHashSet(HashSet<HashValue>),
}

impl TransactionFilter {
    pub fn no_op() -> Self {
        Self::PendingTxnHashSet(HashSet::new())
    }
}

impl TransactionFilter {
    pub fn empty() -> Self {
        Self::PendingTxnHashSet(HashSet::new())
    }

    pub fn should_exclude(&self, txn: &ValidatorTransaction) -> bool {
        match self {
            TransactionFilter::PendingTxnHashSet(set) => set.contains(&txn.hash()),
        }
    }
}

impl Default for TransactionFilter {
    fn default() -> Self {
        Self::PendingTxnHashSet(HashSet::new())
    }
}

#[derive(Clone)]
pub struct VTxnPoolState {
    inner: Arc<Mutex<PoolStateInner>>,
}

impl Default for VTxnPoolState {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolStateInner::default())),
        }
    }
}
impl VTxnPoolState {
    /// 向工具层 validator transaction pool 追加一笔交易。
    ///
    /// 返回的 `TxnGuard` 持有删除权限，调用方可以通过丢弃 guard 在 epoch 切换或
    /// 上游状态失效时清理交易。这个结构只服务 validator transaction 的轻量排队，
    /// 不是生产 mempool 的替代实现，也不承担 gossip、准入或重放保护。
    pub fn put(
        &self,
        topic: Topic,
        txn: Arc<ValidatorTransaction>,
        pull_notification_tx: Option<aptos_channel::Sender<(), Arc<ValidatorTransaction>>>,
    ) -> TxnGuard {
        let mut pool = self.inner.lock();
        let seq_num = pool.next_seq_num;
        pool.next_seq_num += 1;

        pool.txn_queue.insert(seq_num, PoolItem {
            topic: topic.clone(),
            txn,
            pull_notification_tx,
        });

        if let Some(old_seq_num) = pool.seq_nums_by_topic.insert(topic.clone(), seq_num) {
            pool.txn_queue.remove(&old_seq_num);
        }

        TxnGuard {
            pool: self.inner.clone(),
            seq_num,
        }
    }

    pub fn pull(
        &self,
        deadline: Instant,
        max_items: u64,
        max_bytes: u64,
        filter: TransactionFilter,
    ) -> Vec<ValidatorTransaction> {
        self.inner
            .lock()
            .pull(deadline, max_items, max_bytes, filter)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_txn_guard(&self) -> TxnGuard {
        TxnGuard {
            pool: self.inner.clone(),
            seq_num: u64::MAX,
        }
    }
}

struct PoolItem {
    topic: Topic,
    txn: Arc<ValidatorTransaction>,
    pull_notification_tx: Option<aptos_channel::Sender<(), Arc<ValidatorTransaction>>>,
}

/// `PoolStateInner` 的内部不变量。
///
/// 当且仅当 `(seq_num=i, topic=T)` 同时存在于 `txn_queue` 和
/// `seq_nums_by_topic` 中时，该交易才被视为仍在池内；同一 `Topic` 只保留最新一笔。
#[derive(Default)]
pub struct PoolStateInner {
    /// 每次 `put` 时递增，交易使用递增前的值作为本地入队顺序号。
    next_seq_num: u64,

    /// 维护 `Topic -> seq_num` 索引。
    ///
    /// 池内每个 `Topic` 只允许一笔交易；同主题新交易进入时通过该索引找到旧交易并移除。
    seq_nums_by_topic: HashMap<Topic, u64>,

    /// 按本地顺序号排序的交易队列，顺序号近似表示进入该轻量池的时间。
    txn_queue: BTreeMap<u64, PoolItem>,
}

/// `PoolState::put(txn, ...)` 返回的生命周期 guard。
///
/// 如果 guard 被丢弃且交易尚未被替换，交易会从池中删除。调用方可用它在 epoch 边界
/// 或组件关闭时批量清空本地 validator transaction pool。
#[derive(Clone)]
pub struct TxnGuard {
    pool: Arc<Mutex<PoolStateInner>>,
    seq_num: u64,
}

impl Debug for TxnGuard {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxnGuard")
            .field("seq_num", &self.seq_num)
            .finish()
    }
}

impl PoolStateInner {
    fn try_delete(&mut self, seq_num: u64) {
        if let Some(item) = self.txn_queue.remove(&seq_num) {
            let seq_num_another = self.seq_nums_by_topic.remove(&item.topic);
            assert_eq!(Some(seq_num), seq_num_another);
        }
    }

    pub fn pull(
        &mut self,
        deadline: Instant,
        mut max_items: u64,
        mut max_bytes: u64,
        filter: TransactionFilter,
    ) -> Vec<ValidatorTransaction> {
        let mut ret = vec![];
        let mut seq_num_lower_bound = 0;

        // 在每轮末尾检查 deadline，确保即便当前 proposal 延迟很小，也至少给
        // validator transaction 一次按 quota 被选中的机会。
        while max_items >= 1 && max_bytes >= 1 {
            // 找到第一笔未被过滤且仍满足 item/bytes quota 的交易顺序号。
            if let Some(seq_num) = self
                .txn_queue
                .range(seq_num_lower_bound..)
                .filter(|(_, item)| {
                    item.txn.size_in_bytes() as u64 <= max_bytes
                        && !filter.should_exclude(&item.txn)
                })
                .map(|(seq_num, _)| *seq_num)
                .next()
            {
                // 扣减 quota，并在调用方请求时发送 pull notification。
                let PoolItem {
                    txn,
                    pull_notification_tx,
                    ..
                } = self.txn_queue.get(&seq_num).unwrap();
                if let Some(tx) = pull_notification_tx {
                    let _ = tx.push((), txn.clone());
                }
                max_items -= 1;
                max_bytes -= txn.size_in_bytes() as u64;
                seq_num_lower_bound = seq_num + 1;
                ret.push(txn.as_ref().clone());

                if Instant::now() >= deadline {
                    break;
                }
            } else {
                break;
            }
        }

        ret
    }
}

impl Drop for TxnGuard {
    fn drop(&mut self) {
        self.pool.lock().try_delete(self.seq_num);
    }
}

#[cfg(test)]
mod tests;
