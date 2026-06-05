// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! AptosDB backup/restore 的内部入口。
//!
//! `backup_handler` 只从本地 AptosDB 导出 transaction、state snapshot、epoch ending ledger info
//! 以及相应 proof；`restore_handler` 和 `restore_utils` 只把已经由上层 restore 流程校验过的数据
//! 写回本地 DB。可信根来自调用方持有的 waypoint、可信 `LedgerInfoWithSignatures` 和 proof
//! 校验结果，而不是这些 handler 本身。

pub mod backup_handler;
pub mod restore_handler;
pub mod restore_utils;

#[cfg(test)]
mod test;
