// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::types::partial_state_compute_result::PartialStateComputeResult;
use aptos_types::ledger_info::LedgerInfoWithSignatures;

/// 完成 ledger update 后、准备提交到 storage 的 state sync chunk。
///
/// `output` 拥有完整的 `StateComputeResult` 所需数据；`ledger_info_opt` 只在 chunk 正好
/// 结束于 target LI、epoch change LI 或 genesis/hard-fork 边界时存在。该类型按值传递
/// 给 commit 队列，保证一个 chunk 在被取出提交后不会被另一个阶段重复消费。
#[derive(Debug)]
pub struct ExecutedChunk {
    /// VM 执行、state checkpoint 和 ledger update 的组合结果。
    pub output: PartialStateComputeResult,
    /// 需要随本 chunk 一起写入 storage 的结尾 LedgerInfo；普通中间 chunk 为 `None`。
    pub ledger_info_opt: Option<LedgerInfoWithSignatures>,
}
