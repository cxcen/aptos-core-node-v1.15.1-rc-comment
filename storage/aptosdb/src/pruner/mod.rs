// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod db_pruner;
mod db_sub_pruner;
mod ledger_pruner;
mod pruner_manager;
mod pruner_utils;
mod pruner_worker;
mod state_kv_pruner;
mod state_merkle_pruner;

// AptosDB pruner 的内部模块入口。
//
// pruner manager 根据已提交的 ledger/state 版本和保留窗口计算 target version，再驱动各类
// 子 pruner 删除历史数据并推进各自 progress。progress 是 crash recovery 的边界：
// 只有删除与 progress 同批落盘后，读取侧才可以把低于该版本的数据视为不可用。
// 这些模块不参与 `save_transactions()` 的主提交路径，但它们会影响历史交易、event、
// write set、state proof 和 storage service 响应能覆盖的版本范围。

pub(crate) use ledger_pruner::ledger_pruner_manager::LedgerPrunerManager;
pub(crate) use pruner_manager::PrunerManager;
pub(crate) use state_kv_pruner::state_kv_pruner_manager::StateKvPrunerManager;
pub(crate) use state_merkle_pruner::{
    leaked_stale_node_cleaner, state_merkle_pruner_manager::StateMerklePrunerManager,
};
