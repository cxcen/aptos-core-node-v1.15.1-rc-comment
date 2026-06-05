// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{contract_event::ContractEvent, write_set::WriteSet};
use serde::{Deserialize, Serialize};

/// Move 执行或治理脚本产生的一组状态变更和事件。
///
/// `ChangeSet` 是 `WriteSet` 与事件列表的轻量组合，常用于 genesis、writeset 交易或其它需要
/// 直接表达链上状态变化的路径。它描述的是“执行后要应用的结果”，不包含签名、gas 或交易状态。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeSet {
    write_set: WriteSet,
    events: Vec<ContractEvent>,
}

impl ChangeSet {
    /// 使用给定写集和事件构造变更集。
    pub fn new(write_set: WriteSet, events: Vec<ContractEvent>) -> Self {
        Self { write_set, events }
    }

    /// 构造没有状态写入和事件的空变更集。
    pub fn empty() -> Self {
        Self {
            write_set: WriteSet::default(),
            events: vec![],
        }
    }

    /// 拆出写集和事件，供提交或测试路径继续处理。
    pub fn into_inner(self) -> (WriteSet, Vec<ContractEvent>) {
        (self.write_set, self.events)
    }

    /// 查看执行后要应用到状态存储的写集。
    pub fn write_set(&self) -> &WriteSet {
        &self.write_set
    }

    /// 查看执行过程中产生的事件。
    pub fn events(&self) -> &[ContractEvent] {
        &self.events
    }
}
