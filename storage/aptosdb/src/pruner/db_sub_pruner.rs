// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_storage_interface::Result;
use aptos_types::transaction::Version;

/// 父级数据库 pruner 内部的子 pruner 接口。
///
/// 子 pruner 只负责某一类 schema 或分片的删除，不单独持有全局 worker 生命周期。父 pruner 负责
/// 决定本轮 `[current_progress, target_version)` 范围，并在所有子 pruner 成功后记录总进度。
pub trait DBSubPruner {
    /// 返回子 pruner 名称，用于日志和指标标签。
    fn name(&self) -> &str;

    /// 删除 `[current_progress, target_version)` 范围内该子表或分片的数据。
    ///
    /// 实现不应自行推进父 pruner progress；如果中途失败，父 pruner 会保留旧 progress，并在下一轮
    /// 重新尝试同一范围。
    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()>;
}
