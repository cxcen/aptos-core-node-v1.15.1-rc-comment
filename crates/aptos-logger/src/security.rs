// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//!
//! 该 security 模块收集安全相关日志，用于辅助发现其他 validator 的恶意行为。
//!
//! TODO: 该模块可能更适合放在 logging crate 之外。
//!
//! ```
//! use aptos_logger::{error, SecurityEvent};
//!
//! error!(
//!     SecurityEvent::InvalidRetrievedBlock,
//!     "some_key" = "some data",
//! );
//! ```
//!

use crate::{Key, Schema, Value, Visitor};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEvent {
    //
    // Mempool 相关事件。
    //
    /// Mempool 收到来自其他 peer 且签名无效的交易。
    InvalidTransactionMempool,

    /// Mempool 收到无效的网络事件。
    InvalidNetworkEventMempool,

    // Consensus 相关事件。
    // ---------
    /// Consensus 收到无效消息，例如格式错误、投票数据无效或签名不正确。
    ConsensusInvalidMessage,

    /// Consensus 收到双重投票。
    ConsensusEquivocatingVote,

    /// Consensus 收到双重 order vote。
    ConsensusEquivocatingOrderVote,

    /// Consensus 收到无效 proposal。
    InvalidConsensusProposal,

    /// Consensus 收到无效 new round 消息。
    InvalidConsensusRound,

    /// Consensus 收到无效 sync info 消息。
    InvalidSyncInfoMsg,

    /// 收到的 block 无效。
    InvalidRetrievedBlock,

    /// 正在 commit 或执行的 block 无效。
    InvalidBlock,

    // State-Sync 相关事件。
    // ----------
    /// 收到无效的交易 chunk。
    StateSyncInvalidChunk,

    // Health Checker 相关事件。
    // --------------
    /// HealthChecker 收到无效的网络事件。
    InvalidNetworkEventHC,

    /// HealthChecker 收到无效消息。
    InvalidHealthCheckerMsg,

    // Network 相关事件。
    // -------
    /// Network 收到来自远端 peer 的无效消息。
    InvalidNetworkEvent,

    /// Noise 握手失败，可能是明确 bug，也可能表示安全问题。
    NoiseHandshake,
}

impl Schema for SecurityEvent {
    fn visit(&self, visitor: &mut dyn Visitor) {
        visitor.visit_pair(Key::new("security-event"), Value::from_serde(self))
    }
}
