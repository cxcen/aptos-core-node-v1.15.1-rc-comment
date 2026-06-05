// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件定义 state store 的 buffered state。
//!
//! 它持有最近执行出的状态链路，并按 checkpoint、buffer 大小或同步提交要求把快照发送给后台
//! committer。这里的“已提交”是指执行流水线已经把状态交给 storage，JMT/state KV 的物理落盘
//! 仍由后台线程按顺序完成。

use crate::{
    metrics::{LATEST_CHECKPOINT_VERSION, OTHER_TIMERS_SECONDS},
    state_store::{
        persisted_state::PersistedState,
        state_snapshot_committer::{SnapshotToCommit, StateSnapshotCommitter},
        StateDb,
    },
};
use aptos_infallible::Mutex;
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::{
    state_store::{
        empty_hot_state_updates,
        state_with_summary::{LedgerStateWithSummary, StateWithSummary},
        HotStateShardUpdates, HotStateUpdates,
    },
    Result,
};
use aptos_types::{state_store::NUM_STATE_SHARDS, transaction::Version};
use itertools::Itertools;
use std::{
    sync::{
        mpsc,
        mpsc::{Sender, SyncSender},
        Arc, MutexGuard,
    },
    thread::JoinHandle,
};

pub(crate) const ASYNC_COMMIT_CHANNEL_BUFFER_SIZE: u64 = 1;
pub(crate) const TARGET_SNAPSHOT_INTERVAL_IN_VERSION: u64 = 100_000;

/// 管理最近一段 state checkpoint，并把状态更新按批异步提交到 state store。
///
/// writer 调用 `update()` 后会立即发布最新内存状态供后续执行读取；只有当达到 checkpoint、
/// `target_items`、版本间隔或 `sync_commit` 要求时，才把快照交给 `StateSnapshotCommitter`
/// 计算 JMT 批次并落盘。`sync_commit` 会发送同步屏障，确保此前发送的快照已完成持久化。
#[derive(Debug)]
pub struct BufferedState {
    /// 当前执行状态以及最新 checkpoint；通过 `Arc<Mutex<_>>` 与外部 state view 共享。
    current_state: Arc<Mutex<LedgerStateWithSummary>>,
    /// 最近一次发送给持久化线程的 checkpoint；发送成功不代表已经落盘。
    last_snapshot: StateWithSummary,
    /// 向后台线程异步发送 checkpoint 持久化请求的通道。
    state_commit_sender: SyncSender<CommitMessage<SnapshotToCommit>>,
    /// 缓冲区内状态项数量的估算值，用来触发快照 flush。
    estimated_items: usize,
    /// 两次快照提交之间允许累计的目标状态项数量。
    target_items: usize,
    /// 覆盖 `[last_snapshot, current_state.last_checkpoint()]` 的 hot state 更新。
    /// 每次 flush snapshot 时会被取出并交给 committer。
    pending_hot_state_updates: [HotStateShardUpdates; NUM_STATE_SHARDS],
    /// 覆盖 `(current_state.last_checkpoint(), current_state.latest()]` 的 hot state 更新。
    /// 当前 checkpoint 之后的更新不能随本次快照落盘；等后续 chunk 推进 checkpoint 后再并入
    /// `pending_hot_state_updates`。
    post_checkpoint_hot_state_updates: [HotStateShardUpdates; NUM_STATE_SHARDS],
    join_handle: Option<JoinHandle<()>>,
}

pub(crate) enum CommitMessage<T> {
    Data(T),
    Sync(Sender<()>),
    Exit,
}

impl BufferedState {
    pub(crate) fn new_at_snapshot(
        state_db: &Arc<StateDb>,
        last_snapshot: StateWithSummary,
        target_items: usize,
        out_current_state: Arc<Mutex<LedgerStateWithSummary>>,
        out_persisted_state: PersistedState,
    ) -> Self {
        let (state_commit_sender, state_commit_receiver) =
            mpsc::sync_channel(ASYNC_COMMIT_CHANNEL_BUFFER_SIZE as usize);
        let arc_state_db = Arc::clone(state_db);
        *out_current_state.lock() =
            LedgerStateWithSummary::new_at_checkpoint(last_snapshot.clone());
        out_persisted_state.hack_reset(last_snapshot.clone());

        let persisted_state_clone = out_persisted_state.clone();
        let last_snapshot_clone = last_snapshot.clone();
        // 创建后台线程接收 state commit 请求；调用方只持有发送端，drop 时通过 `Exit` 做有序退出。
        let join_handle = std::thread::Builder::new()
            .name("state-committer".to_string())
            .spawn(move || {
                let committer = StateSnapshotCommitter::new(
                    arc_state_db,
                    state_commit_receiver,
                    last_snapshot_clone,
                    persisted_state_clone,
                );
                committer.run();
            })
            .expect("Failed to spawn state committer thread.");
        Self::report_last_checkpoint_version(last_snapshot.version());
        Self {
            current_state: out_current_state.clone(),
            last_snapshot,
            state_commit_sender,
            estimated_items: 0,
            target_items,
            pending_hot_state_updates: empty_hot_state_updates(),
            post_checkpoint_hot_state_updates: empty_hot_state_updates(),
            // 异步 state commit 线程的 join handle，用于 drop 时先 drain 再退出。
            join_handle: Some(join_handle),
        }
    }

    /// 按 shard 把 `incoming` 合并进 `target`，保持 hot/cold 更新与 state snapshot 的版本区间一致。
    fn merge_hot_state_updates(
        target: &mut [HotStateShardUpdates; NUM_STATE_SHARDS],
        incoming: [HotStateShardUpdates; NUM_STATE_SHARDS],
    ) {
        for (t, i) in target.iter_mut().zip_eq(incoming.into_iter()) {
            t.merge(i);
        }
    }

    /// 根据 checkpoint、buffer 大小和 `sync_commit` 判断是否需要发送快照提交。
    ///
    /// 发送 `Data` 只表示快照进入后台队列；当 `sync_commit` 为 true 时，会额外发送 `Sync`
    /// 屏障并等待返回，确保调用返回前此前排队的 JMT/state KV 提交已经完成。
    fn maybe_commit(&mut self, checkpoint: Option<StateWithSummary>, sync_commit: bool) {
        if let Some(checkpoint) = checkpoint {
            if !checkpoint.is_the_same(&self.last_snapshot)
                && (sync_commit
                    || self.estimated_items >= self.target_items
                    || self.buffered_versions() >= TARGET_SNAPSHOT_INTERVAL_IN_VERSION)
            {
                self.enqueue_commit(checkpoint);
            }
        }

        if sync_commit {
            self.drain_commits();
        }
    }

    fn current_state_locked(&self) -> MutexGuard<'_, LedgerStateWithSummary> {
        self.current_state.lock()
    }

    fn buffered_versions(&self) -> u64 {
        self.current_state_locked().next_version() - self.last_snapshot.next_version()
    }

    fn enqueue_commit(&mut self, checkpoint: StateWithSummary) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["buffered_state___enqueue_commit"]);

        let hot_state_updates = std::mem::replace(
            &mut self.pending_hot_state_updates,
            empty_hot_state_updates(),
        );
        self.state_commit_sender
            .send(CommitMessage::Data(SnapshotToCommit {
                snapshot: checkpoint.clone(),
                hot_state_updates,
            }))
            .unwrap();
        // 注意：如果 latest state 不是最新 checkpoint，那么 checkpoint 之后的 items 不会计入下一次
        // commit 的估算值。目前这里直接清零；如果以后需要更精确的背压，可改为统计这段 items。
        self.estimated_items = 0;
        self.last_snapshot = checkpoint;
    }

    fn drain_commits(&mut self) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["buffered_state___drain_commits"]);

        let (commit_sync_sender, commit_sync_receiver) = mpsc::channel();
        self.state_commit_sender
            .send(CommitMessage::Sync(commit_sync_sender))
            .unwrap();
        commit_sync_receiver.recv().unwrap();
    }

    pub(crate) fn sync_commit(&mut self) {
        let checkpoint = self.current_state_locked().last_checkpoint().clone();
        self.maybe_commit(Some(checkpoint), true /* sync_commit */);
    }

    fn report_last_checkpoint_version(version: Option<Version>) {
        LATEST_CHECKPOINT_VERSION.set(version.map_or(-1, |v| v as i64));
    }

    /// 用执行输出更新 buffered state，并在需要时触发快照提交。
    ///
    /// `new_state` 必须是当前状态的后继，以保证 ledger/state store 版本连续。pre-checkpoint 的
    /// hot state 更新会随 snapshot 一起提交；post-checkpoint 的更新暂存到下一次 checkpoint，
    /// 避免把版本晚于 root hash 的 hot state 提前落盘。
    pub fn update(
        &mut self,
        new_state: LedgerStateWithSummary,
        hot_state_updates: HotStateUpdates,
        estimated_new_items: usize,
        sync_commit: bool,
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["buffered_state___update"]);

        let old_state = self.current_state_locked().clone();
        assert!(new_state.is_descendant_of(&old_state));

        self.estimated_items += estimated_new_items;
        let version = new_state.last_checkpoint().version();

        let last_checkpoint = new_state.last_checkpoint().clone();
        // 只有出现新 checkpoint 才提交 state；这让测试更简单，也让 buffer 大小估算更贴近实际
        // 可落盘的快照范围。
        let checkpoint_to_commit_opt =
            (old_state.next_version() < last_checkpoint.next_version()).then_some(last_checkpoint);
        *self.current_state_locked() = new_state;

        // 当新 checkpoint 越过此前 chunk 的 post-checkpoint 更新时，这些更新已经位于新
        // checkpoint 之前，可以参与下一次 snapshot flush，先并入 pending。
        if checkpoint_to_commit_opt.is_some() {
            let prev_post_checkpoint = std::mem::replace(
                &mut self.post_checkpoint_hot_state_updates,
                empty_hot_state_updates(),
            );
            Self::merge_hot_state_updates(
                &mut self.pending_hot_state_updates,
                prev_post_checkpoint,
            );
        }
        // 先合并本 chunk 中 checkpoint 及以前的部分，再判断是否 flush。
        if let Some(shards) = hot_state_updates.for_last_checkpoint {
            Self::merge_hot_state_updates(&mut self.pending_hot_state_updates, shards);
        }
        self.maybe_commit(checkpoint_to_commit_opt, sync_commit);
        // 本 chunk 中 checkpoint 之后的部分写入 `post_checkpoint`，不能随当前 checkpoint flush，
        // 因为这些版本晚于本次 snapshot/root hash。
        if let Some(shards) = hot_state_updates.for_latest {
            Self::merge_hot_state_updates(&mut self.post_checkpoint_hot_state_updates, shards);
        }
        Self::report_last_checkpoint_version(version);
        Ok(())
    }

    pub(crate) fn quit(&mut self) {
        if let Some(handle) = self.join_handle.take() {
            self.sync_commit();
            self.state_commit_sender.send(CommitMessage::Exit).unwrap();
            handle
                .join()
                .expect("snapshot commit thread should join peacefully.");
        }
    }

    /// 供 restore 工具在重建进度后强制对齐最近 snapshot；调用方负责保证没有并发 commit。
    pub(crate) fn force_last_snapshot(&mut self, snapshot: StateWithSummary) {
        self.last_snapshot = snapshot
    }
}

impl Drop for BufferedState {
    fn drop(&mut self) {
        self.quit()
    }
}
