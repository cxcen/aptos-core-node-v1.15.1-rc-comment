// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime};

/// 返回当前系统时间距离 Unix epoch 的 [`Duration`]。
///
/// 如果系统时间早于 Unix epoch，会保留 panic 语义；该 helper 不会把时钟异常转换成业务成功。
pub fn duration_since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("System time is before the UNIX_EPOCH")
}

/// 返回给定 [`SystemTime`] 距离 Unix epoch 的 [`Duration`]。
///
/// 如果入参早于 Unix epoch，会触发 panic，用于暴露调用方或系统时钟不变量失败。
pub fn duration_since_epoch_at(system_time: &SystemTime) -> Duration {
    system_time
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("System time is before the UNIX_EPOCH")
}
