// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pruner::db_pruner::DBPruner;
use aptos_logger::{
    error,
    prelude::{sample, SampleRate},
};
use aptos_types::transaction::Version;
use std::{
    sync::{
        mpsc::{self, Receiver, SyncSender, TryRecvError},
        Arc,
    },
    thread::{sleep, JoinHandle},
    time::Duration,
};

/// 后台裁剪 worker。
///
/// `PrunerWorker` 持有一个 `Arc<dyn DBPruner>` 和一条容量为 1 的同步唤醒 channel。提交路径只
/// 负责推进目标版本并尝试发送 `()`；如果 channel 已满，说明 worker 已经处于活跃或即将被唤醒
/// 状态，它会在下一次 `is_pruning_pending()` 检查时看到新的目标。drop 时通过关闭 sender 请求
/// 线程退出，不承诺清空所有 backlog。
pub struct PrunerWorker {
    // worker 名称，用于线程名、panic 和日志上下文。
    worker_name: String,
    /// 运行 pruner 的后台线程；`Option` 仅用于 drop 时取出并 join。
    worker_thread: Option<JoinHandle<()>>,
    /// 实际执行裁剪并持久化 progress 的数据库级 pruner。
    pruner: Arc<dyn DBPruner>,
    /// 发送 `()` 会唤醒 worker；丢弃 sender 表示关闭，receiver 观察到断开后退出循环。
    wake_sender: Option<SyncSender<()>>,
}

impl PrunerWorker {
    pub(crate) fn new(pruner: Arc<dyn DBPruner>, batch_size: usize, name: &str) -> Self {
        let (wake_sender, wake_receiver) = mpsc::sync_channel(1);
        let pruner_clone = Arc::clone(&pruner);

        let worker_thread = std::thread::Builder::new()
            .name(format!("{name}_pruner"))
            .spawn(move || Self::work(pruner_clone, batch_size, wake_receiver))
            .expect("Creating pruner thread should succeed.");

        Self {
            worker_name: name.into(),
            worker_thread: Some(worker_thread),
            pruner,
            wake_sender: Some(wake_sender),
        }
    }

    pub fn set_target_db_version(&self, target_db_version: Version) {
        if target_db_version > self.pruner.target_version() {
            self.pruner.set_target_version(target_db_version);
            // 尝试唤醒 worker。若容量为 1 的 channel 已满，表示已有唤醒信号挂起或 worker 正在
            // 工作；无需阻塞提交路径，worker 下一次检查 pending 状态时会读取到新目标。
            if let Some(ref sender) = self.wake_sender {
                let _ = sender.try_send(());
            }
        }
    }

    #[cfg(test)]
    pub fn is_pruning_pending(&self) -> bool {
        self.pruner.is_pruning_pending()
    }

    fn work(pruner: Arc<dyn DBPruner>, batch_size: usize, wake_receiver: Receiver<()>) {
        loop {
            // 每轮开始先检查 sender 是否已被 drop；关闭路径优先于继续处理 backlog。
            if matches!(wake_receiver.try_recv(), Err(TryRecvError::Disconnected)) {
                break;
            }
            if let Err(err) = pruner.prune(batch_size) {
                sample!(
                    SampleRate::Duration(Duration::from_secs(1)),
                    error!(error = ?err, "Pruner has error.")
                );
                sleep(Duration::from_millis(100));
                continue;
            }
            if !pruner.is_pruning_pending() {
                // 无待处理工作时阻塞等待下一次唤醒；如果 channel 关闭，则退出线程。
                if wake_receiver.recv().is_err() {
                    break;
                }
            }
        }
    }
}

impl Drop for PrunerWorker {
    fn drop(&mut self) {
        // 关闭 channel 作为退出信号，然后 join 后台线程，确保 `PrunerWorker` drop 后不再有线程
        // 持有对应 pruner。未完成的裁剪范围会在下次启动时通过持久化 progress 继续。
        self.wake_sender.take();
        self.worker_thread
            .take()
            .unwrap_or_else(|| panic!("Pruner worker ({}) thread must exist.", self.worker_name))
            .join()
            .unwrap_or_else(|e| {
                panic!(
                    "Pruner worker ({}) thread should join peacefully: {e:?}",
                    self.worker_name
                )
            });
    }
}
