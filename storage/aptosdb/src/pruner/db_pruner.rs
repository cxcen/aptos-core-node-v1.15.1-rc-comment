// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::cmp::min;

/// 单个数据库级 pruner 的通用接口。
///
/// `DBPruner` 由后台 `PrunerWorker` 驱动，内部通常持有一个或多个子 pruner。实现必须维护
/// 两个版本边界：`progress()` 表示已经完成并持久化的最小可读版本，`target_version()` 表示
/// 当前希望追到的目标。worker 可能被重复唤醒，也可能在 drop 时提前退出，因此 progress 必须是
/// 崩溃恢复后可信的状态来源。
pub trait DBPruner: Send + Sync {
    fn name(&self) -> &'static str;

    /// 执行一轮实际裁剪，并返回本轮结束后的 progress。
    ///
    /// `batch_size` 限制单次删除的版本跨度，避免长时间占用 RocksDB 写入和 compaction 资源。
    /// 实现不应越过 `target_version()`，也不应在全部相关子表成功删除前记录更高 progress。
    fn prune(&self, batch_size: usize) -> Result<Version>;

    /// 返回已经完成裁剪并记录的 progress。
    ///
    /// 该值是 worker 重启后的恢复边界，也是读路径判断最小可读版本的依据。
    fn progress(&self) -> Version;

    /// 设置 pruner 目标版本。
    ///
    /// 调用方应只单调推进目标；实现如果内部使用锁或原子值，必须保证 worker 随后读取到新目标。
    fn set_target_version(&self, target_version: Version);

    /// 返回当前数据库级 pruner 的目标版本。
    fn target_version(&self) -> Version;

    /// 返回当前裁剪轮次可处理到的版本。
    ///
    /// 该值可能小于 `target_version()`，因为每轮需要受 `max_versions` 限制，避免一次删除过多
    /// 版本造成写放大或长时间阻塞。
    #[allow(unused)]
    fn get_current_batch_target(&self, max_versions: Version) -> Version {
        // 为了保证单轮最多裁剪 `max_versions` 个版本，当前 batch 目标可能低于全局目标版本。
        min(self.progress() + max_versions, self.target_version())
    }
    /// 记录当前 pruner progress，也就是更新对应数据的最小可读版本。
    ///
    /// 该操作应在本轮所有相关删除成功后执行；提前记录会让读路径认为已裁剪范围不可读，或让重启后
    /// 跳过尚未删除的数据清理。
    fn record_progress(&self, min_readable_version: Version);

    /// 如果目标版本仍高于 progress，表示还有待处理的裁剪工作。
    fn is_pruning_pending(&self) -> bool {
        self.target_version() > self.progress()
    }
}
