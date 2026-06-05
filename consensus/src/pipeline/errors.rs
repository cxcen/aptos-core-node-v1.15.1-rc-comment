// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::block_info::BlockInfo;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
/// commit phase 中不同错误原因。
///
/// 这些错误描述 pipeline 内部阶段或 reset channel 的一致性问题，不改变 consensus safety 规则。
pub enum Error {
    #[error("The block in the message, {0}, does not match expected block, {1}")]
    InconsistentBlockInfo(BlockInfo, BlockInfo),
    #[error("Verification Error")]
    VerificationError,
    /// buffer manager reset 的 ACK host 已经被丢弃，调用方不能再依赖该 reset 完成通知。
    #[error("Reset host dropped")]
    ResetDropped,
    /// randomness manager reset 的 ACK host 已经被丢弃。
    #[error("Rand Reset host dropped")]
    RandResetDropped,
}
