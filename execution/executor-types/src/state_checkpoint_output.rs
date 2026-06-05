// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_config::config::HotStateConfig;
use aptos_crypto::HashValue;
use aptos_drop_helper::DropHelper;
use aptos_storage_interface::state_store::state_summary::LedgerStateSummary;
use derive_more::Deref;
use std::sync::Arc;

#[derive(Clone, Debug, Deref)]
/// state checkpoint 阶段的输出，描述执行后状态树的提交边界。
///
/// 它保存完整的 `LedgerStateSummary` 以及每个 checkpoint 交易对应的状态 hash。
/// 该对象通常由 `ExecutionOutput::result_state` 派生，供后续 ledger update、
/// storage commit 和证明生成使用；本身不写存储，只携带可共享的不可变快照。
pub struct StateCheckpointOutput {
    #[deref]
    inner: Arc<DropHelper<Inner>>,
}

impl StateCheckpointOutput {
    pub fn new(
        state_summary: LedgerStateSummary,
        state_checkpoint_hashes: Vec<Option<HashValue>>,
    ) -> Self {
        Self::new_impl(Inner {
            state_summary,
            state_checkpoint_hashes,
        })
    }

    pub fn new_empty(parent_state_summary: LedgerStateSummary) -> Self {
        Self::new_impl(Inner {
            state_summary: parent_state_summary,
            state_checkpoint_hashes: vec![],
        })
    }

    pub fn new_dummy() -> Self {
        Self::new_empty(LedgerStateSummary::new_empty(HotStateConfig::default()))
    }

    fn new_impl(inner: Inner) -> Self {
        Self {
            inner: Arc::new(DropHelper::new(inner)),
        }
    }

    pub fn reconfig_suffix(&self) -> Self {
        Self::new_empty(self.state_summary.clone())
    }
}

#[derive(Debug)]
/// `StateCheckpointOutput` 的实际字段集合。
///
/// `state_summary` 是批次结束时的状态摘要，`state_checkpoint_hashes`
/// 与 checkpoint 交易位置对应；没有 checkpoint 的 chunk 可以为空。
pub struct Inner {
    pub state_summary: LedgerStateSummary,
    pub state_checkpoint_hashes: Vec<Option<HashValue>>,
}
