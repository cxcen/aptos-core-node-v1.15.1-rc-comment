// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos VM 和 Move VM/runtime 之间的类型适配层。
//!
//! 这个 crate 中的类型通常只在执行阶段使用：Move session 先产出资源写入、模块发布、
//! events、aggregator/delayed field 变化和资源组更新，随后 executor/VM 再把这些内部表示
//! 物化为 storage 可消费的 `WriteOp`、`ChangeSet` 和 `TransactionOutput`。因此这里的类型
//! 明确区分 VM 内部所有权和 storage 层提交格式，避免 loader/cache、module storage、
//! resource group 拆分和 storage pricing 的边界混在一起。

pub mod abstract_write_op;
pub mod change_set;
pub mod module_and_script_storage;
pub mod module_write_set;
pub mod output;
pub mod resolver;
pub mod resource_group_adapter;
pub mod storage;

#[cfg(test)]
mod tests;
