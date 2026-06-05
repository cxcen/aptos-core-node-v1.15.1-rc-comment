// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::IntCounterVec;
use std::{
    collections::{HashMap, VecDeque},
    fmt::{Debug, Formatter, Result},
    hash::Hash,
    num::NonZeroUsize,
};

/// 每成功 dequeue `POPS_PER_GC` 次后，清理一次空的 per-key queue。
const POPS_PER_GC: u32 = 50;

/// `QueueStyle` 用于配置 `PerKeyQueue` 中每个 key 的有界子队列。
///
/// 因为每个 key 的队列容量固定，`QueueStyle` 同时决定队列满时的淘汰策略和 pop 时的读取
/// 顺序：
/// - `FIFO`：保留最早入队的消息；队列满时丢弃新消息，读取时从队首取出。
/// - `LIFO`：保留最近入队的消息；队列满时丢弃最旧消息，读取时从队尾取出。
/// - `KLAST`：保留最近的 K 条消息；队列满时丢弃最旧消息，但读取保留消息时仍按 FIFO。
#[derive(Clone, Copy, Debug, Default)]
pub enum QueueStyle {
    #[default]
    FIFO,
    LIFO,
    KLAST,
}

/// `PerKeyQueue` 为每个 key 维护一个独立的有界消息队列。
///
/// `push` 会把消息加入对应 key 的子队列，并在子队列从空变为非空时把 key 放入
/// `round_robin_queue`。`pop` 每次从 round-robin 队列取一个 key，再按 [`QueueStyle`]
/// 从该 key 的子队列取消息；如果该 key 仍有待处理消息，则重新排到 round-robin 队尾。
///
/// 因此 key 之间是 round-robin 公平调度，key 内部顺序由 `FIFO`、`LIFO` 或 `KLAST`
/// 决定。所有队列都为空时返回 `None`。
pub(crate) struct PerKeyQueue<K: Eq + Hash + Clone, T> {
    /// 每个 key 内部消息队列的入队、出队和淘汰策略。
    queue_style: QueueStyle,
    /// 从 key 到该 key 待处理消息队列的映射。调用方通常会用 `AccountAddress` 或 peer id
    /// 作为 key。
    per_key_queue: HashMap<K, VecDeque<T>>,
    /// 仍有 pending 消息的 key 队列，用于在 key 之间执行 round-robin 调度。
    round_robin_queue: VecDeque<K>,
    /// 每个 key 最多保留的消息数。
    max_queue_size: NonZeroUsize,
    /// 上次 GC 后成功 dequeue 的消息数。
    num_popped_since_gc: u32,
    /// 可选计数器，用于记录 `enqueued`、`dequeued` 和 `dropped` 消息数。
    counters: Option<&'static IntCounterVec>,
}

impl<K: Eq + Hash + Clone, T> Debug for PerKeyQueue<K, T> {
    fn fmt(&self, f: &mut Formatter) -> Result {
        f.debug_struct("PerKeyQueue")
            .field("queue_style", &self.queue_style)
            .field("max_queue_size", &self.max_queue_size)
            .field("num_popped_since_gc", &self.num_popped_since_gc)
            .finish()
    }
}

impl<K: Eq + Hash + Clone, T> PerKeyQueue<K, T> {
    /// 使用指定 [`QueueStyle`] 和 per-key 容量创建 `PerKeyQueue`。
    pub(crate) fn new(
        queue_style: QueueStyle,
        max_queue_size_per_key: NonZeroUsize,
        counters: Option<&'static IntCounterVec>,
    ) -> Self {
        Self {
            queue_style,
            max_queue_size: max_queue_size_per_key,
            per_key_queue: HashMap::new(),
            round_robin_queue: VecDeque::new(),
            num_popped_since_gc: 0,
            counters,
        }
    }

    /// 从指定 key 的子队列中取出一条消息，并返回取出后该子队列是否为空。
    fn pop_from_key_queue(&mut self, key: &K) -> (Option<T>, bool) {
        if let Some(q) = self.per_key_queue.get_mut(key) {
            // 按 QueueStyle 从该 key 的队列中取出下一条消息。
            let retval = match self.queue_style {
                QueueStyle::FIFO | QueueStyle::KLAST => q.pop_front(),
                QueueStyle::LIFO => q.pop_back(),
            };
            (retval, q.is_empty())
        } else {
            (None, true)
        }
    }

    /// 将消息放入对应 key 的子队列。
    ///
    /// 如果该 key 之前没有 pending 消息，会把 key 加入 round-robin 队列。队列满时按
    /// [`QueueStyle`] 淘汰消息：`FIFO` 会拒绝新消息，`LIFO` 和 `KLAST` 会丢弃最旧消息并
    /// 接受新消息。返回 `Some(T)` 表示新消息或既有消息被丢弃，`None` 表示没有丢弃。
    pub(crate) fn push(&mut self, key: K, message: T) -> Option<T> {
        if let Some(c) = self.counters.as_ref() {
            c.with_label_values(&["enqueued"]).inc();
        }

        let key_message_queue = self
            .per_key_queue
            .entry(key.clone())
            // 新 key 只分配很小的初始队列。过去这里会一次性预留
            // `max_queue_size_per_key` 个槽位；当存在大量短暂 peer 时，这会快速放大内存。
            // 例如容量为 1024 的队列，仅处理某个短暂 peer 的一次 rpc 就可能为该 key 分配
            // 约 96 b * 1024，即约 64 KiB。
            .or_insert_with(|| VecDeque::with_capacity(1));

        // 如果该 key 之前没有 pending 消息，把它加入 round-robin 调度队列。
        if key_message_queue.is_empty() {
            self.round_robin_queue.push_back(key);
        }

        // 将消息推入该 key 的实际消息队列；满队列时按 QueueStyle 执行淘汰。
        if key_message_queue.len() >= self.max_queue_size.get() {
            if let Some(c) = self.counters.as_ref() {
                c.with_label_values(&["dropped"]).inc();
            }
            match self.queue_style {
                // FIFO 保留旧消息，因此丢弃本次新消息。
                QueueStyle::FIFO => Some(message),
                // LIFO 和 KLAST 都保留最近 K 条，因此丢弃最旧消息并接受新消息。
                QueueStyle::LIFO | QueueStyle::KLAST => {
                    let oldest = key_message_queue.pop_front();
                    key_message_queue.push_back(message);
                    oldest
                },
            }
        } else {
            key_message_queue.push_back(message);
            None
        }
    }

    /// 按 key 间 round-robin 和 key 内 [`QueueStyle`] 取出下一条消息。
    ///
    /// 如果被选中的 key 取出后仍有消息，则重新排到 round-robin 队尾；如果已为空，则暂时
    /// 不再调度该 key。
    pub(crate) fn pop(&mut self) -> Option<T> {
        let key = match self.round_robin_queue.pop_front() {
            Some(v) => v,
            _ => {
                return None;
            },
        };

        let (message, is_q_empty) = self.pop_from_key_queue(&key);
        if !is_q_empty {
            self.round_robin_queue.push_back(key);
        }

        if message.is_some() {
            if let Some(c) = self.counters.as_ref() {
                c.with_label_values(&["dequeued"]).inc();
            }

            // 每成功 dequeue `POPS_PER_GC` 次后，清理一次空的 per-key queue。
            //
            // 如果没有这段逻辑，aptos-channel 不会从 PerKeyQueue 中移除 key。对于 validator
            // network 这种 peer 集合有界且很少变化的场景，这通常没问题；但 public client
            // 服务会出现大量且频繁的连接 churn，空队列会累积。
            //
            // 周期性移除空队列，可以避免在 public-facing vfn 等存在大量短暂 peer 的场景中
            // 形成等效内存泄漏。
            //
            // 该 GC 策略仍可继续精细化；目前在基础 stress test / micro bench 中表现足够稳定。
            //
            // 相关 stress test 可参考：common/channel/src/bin/many_keys_stress_test.rs
            //
            // 更多背景见：https://github.com/aptos-labs/aptos-core/issues/5543
            self.num_popped_since_gc += 1;
            if self.num_popped_since_gc >= POPS_PER_GC {
                self.num_popped_since_gc = 0;
                self.remove_empty_queues();
            }
        }

        message
    }

    /// 回收所有当前为空的 per-key queue。
    fn remove_empty_queues(&mut self) {
        self.per_key_queue.retain(|_key, queue| !queue.is_empty());
    }

    /// 清空全部 pending 消息，并移除上一轮遗留的 per-key metadata。
    pub(crate) fn clear(&mut self) {
        self.per_key_queue.clear();
        self.round_robin_queue.clear();
    }
}
