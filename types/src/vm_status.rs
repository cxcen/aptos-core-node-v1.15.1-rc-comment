// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
/// VM 执行状态相关类型的公开重导出。
///
/// `KeptVMStatus` 表示交易输出会被保留并进入账本的状态，`DiscardedVMStatus` 表示交易在
/// 执行前或执行中被丢弃且不应保留输出。调用方在生成 `TransactionInfo`、事件和状态写集时
/// 必须区分这两类状态，不能把 discarded 交易当作具有可提交输出的 kept 交易处理。
pub use move_core_types::vm_status::{
    known_locations, sub_status, AbortLocation, DiscardedVMStatus, KeptVMStatus, StatusCode,
    StatusType, VMStatus,
};
