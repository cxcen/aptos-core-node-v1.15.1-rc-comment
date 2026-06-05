// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pruner::db_pruner::DBPruner;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;

/// 数据库裁剪管理器接口。
///
/// `PrunerManager` 由 `AptosDB` 持有，提交路径在写入新版本后调用它推进目标裁剪版本。具体
/// 实现通常在启用裁剪时创建后台 worker 线程，并在 drop 时关闭唤醒 channel 后 join 线程。
/// 关闭是“尽快退出”语义：worker 不保证把所有待裁剪版本处理完，因此重启后必须依赖持久化的
/// pruner progress 继续推进，不能只相信内存目标版本。
pub trait PrunerManager: Sync {
    type Pruner: DBPruner;

    fn is_pruner_enabled(&self) -> bool;

    fn get_prune_window(&self) -> Version;

    fn get_min_viable_version(&self) -> Version {
        unimplemented!()
    }

    fn get_min_readable_version(&self) -> Version;

    /// 在必要时根据最新提交版本设置后台 pruner 的目标版本。
    ///
    /// 实现通常会结合保留窗口和批量阈值，避免每个新区块都唤醒 worker。目标版本只能单调推进，
    /// 不能超过上层仍需要读取或证明的最小安全版本。
    fn maybe_set_pruner_target_db_version(&self, latest_version: Version);

    // 仅在 fast sync 结束时使用：把 min_readable_version 持久化到数据库，并同步更新内存
    // progress。这里不执行实际删除，目的是让后续后台裁剪从同步完成边界继续。
    fn save_min_readable_version(&self, min_readable_version: Version) -> Result<()>;

    #[cfg(test)]
    fn is_pruning_pending(&self) -> bool;

    /// 仅测试使用：通知 worker 线程，并通过轮询内部进度等待当前目标裁剪完成。
    ///
    /// 该方法不能用于生产关闭路径；生产 drop 不等待 backlog 清空，只保证线程停止。
    #[cfg(test)]
    fn wake_and_wait_pruner(&self, latest_version: Version) -> Result<()> {
        self.maybe_set_pruner_target_db_version(latest_version);
        self.wait_for_pruner()
    }

    #[cfg(test)]
    fn wait_for_pruner(&self) -> Result<()> {
        use aptos_storage_interface::{db_other_bail, AptosDbError};
        use std::{
            thread::sleep,
            time::{Duration, Instant},
        };

        if !self.is_pruner_enabled() {
            return Ok(());
        }

        // 测试不会发起非常大的裁剪块，因此固定超时足以暴露 worker 卡住或 progress 未推进的问题。
        const TIMEOUT: Duration = Duration::from_secs(60);
        let end = Instant::now() + TIMEOUT;

        while Instant::now() < end {
            if !self.is_pruning_pending() {
                return Ok(());
            }
            sleep(Duration::from_millis(1));
        }
        db_other_bail!("Timeout waiting for pruner worker.");
    }

    #[cfg(test)]
    fn set_worker_target_version(&self, target_version: Version);
}
