// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Gas schedule 链上配置。
//!
//! 这些表项由 Aptos VM 和 storage gas 计费路径读取。参数名和值都是共识相关
//! 输入：同一个交易在同一版本下必须看到相同 gas schedule，`feature_version`
//! 用于让 VM 按部署阶段选择兼容的计费解释。

use crate::on_chain_config::OnChainConfig;
use serde::{Deserialize, Serialize};
use std::collections::{btree_map, BTreeMap};

/// 旧版 gas schedule，保存参数名到 gas 值的线性列表。
///
/// 使用 `Vec` 是链上 BCS 布局的一部分；调用方若需要查找应先转换为 map。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct GasSchedule {
    pub entries: Vec<(String, u64)>,
}

/// 带 `feature_version` 的 gas schedule。
///
/// `feature_version` 与 VM 内部 gas 参数解释保持同步，避免新旧成本模型在历史
/// replay 或升级边界上混用。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct GasScheduleV2 {
    pub feature_version: u64,
    pub entries: Vec<(String, u64)>,
}

/// 两个 gas schedule 之间单个参数的差异。
#[derive(Debug)]
pub enum DiffItem<T> {
    Add { new_val: T },
    Delete { old_val: T },
    Modify { old_val: T, new_val: T },
}

/// storage gas 的基础单价配置。
///
/// 这些值影响状态读写和创建/删除相关收费，属于执行结果的一部分。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct StorageGasSchedule {
    pub per_item_read: u64,
    pub per_item_create: u64,
    pub per_item_write: u64,
    pub per_byte_read: u64,
    pub per_byte_create: u64,
    pub per_byte_write: u64,
}

impl StorageGasSchedule {
    pub fn zeros() -> Self {
        Self {
            per_item_read: 0,
            per_item_create: 0,
            per_item_write: 0,
            per_byte_read: 0,
            per_byte_create: 0,
            per_byte_write: 0,
        }
    }
}

impl GasSchedule {
    pub fn into_btree_map(self) -> BTreeMap<String, u64> {
        // TODO: 若 gas schedule 包含重复参数名，当前 collect 会保留最后一个值。
        self.entries.into_iter().collect()
    }
}

impl GasScheduleV2 {
    pub fn into_btree_map(self) -> BTreeMap<String, u64> {
        // TODO: 若 gas schedule 包含重复参数名，当前 collect 会保留最后一个值。
        self.entries.into_iter().collect()
    }

    pub fn to_btree_map_borrowed(&self) -> BTreeMap<&str, u64> {
        self.entries.iter().map(|(k, v)| (k.as_str(), *v)).collect()
    }

    pub fn diff<'a>(old: &'a Self, new: &'a Self) -> BTreeMap<&'a str, DiffItem<u64>> {
        let mut old = old.to_btree_map_borrowed();
        let new = new.to_btree_map_borrowed();

        let mut diff = BTreeMap::new();
        for (param_name, new_val) in new {
            match old.entry(param_name) {
                btree_map::Entry::Occupied(entry) => {
                    let (param_name, old_val) = entry.remove_entry();

                    if old_val != new_val {
                        diff.insert(param_name, DiffItem::Modify { old_val, new_val });
                    }
                },
                btree_map::Entry::Vacant(entry) => {
                    let param_name = entry.into_key();
                    diff.insert(param_name, DiffItem::Add { new_val });
                },
            }
        }
        diff.extend(
            old.into_iter()
                .map(|(param_name, old_val)| (param_name, DiffItem::Delete { old_val })),
        );

        diff
    }
}

impl OnChainConfig for GasSchedule {
    const MODULE_IDENTIFIER: &'static str = "gas_schedule";
    const TYPE_IDENTIFIER: &'static str = "GasSchedule";
}

impl OnChainConfig for GasScheduleV2 {
    const MODULE_IDENTIFIER: &'static str = "gas_schedule";
    const TYPE_IDENTIFIER: &'static str = "GasScheduleV2";
}

impl OnChainConfig for StorageGasSchedule {
    const MODULE_IDENTIFIER: &'static str = "storage_gas";
    const TYPE_IDENTIFIER: &'static str = "StorageGas";
}
