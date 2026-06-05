// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_consensus_types::common::Round;
use aptos_types::{
    on_chain_config::{OnChainChunkyDKGConfig, OnChainJWKConsensusConfig, OnChainRandomnessConfig},
    validator_txn::ValidatorTransaction,
};

// 共识内部通用工具模块。
//
// 这里放置跨 liveness、payload、随机数和 validator transaction 路径共用的小工具。
// 工具函数不持有共识状态，也不替代调用方的 epoch/on-chain config 检查；调用方
// 仍需在自己的边界处理错误、指标和持久化。

pub mod db_tool;
#[cfg(any(test, feature = "fuzzing"))]
pub mod mock_time_service;
pub mod time_service;

/// 判断某类 validator transaction 在当前 on-chain config 下是否应被接收。
///
/// 该函数只根据功能开关做粗过滤：DKG 依赖 randomness，JWK 依赖 JWK consensus，
/// Chunky DKG 依赖 chunky DKG config。更细的签名、epoch、payload 和提交规则由
/// validator transaction pool、共识和执行路径继续验证。
pub fn is_vtxn_expected(
    randomness_config: &OnChainRandomnessConfig,
    jwk_consensus_config: &OnChainJWKConsensusConfig,
    chunky_dkg_config: &OnChainChunkyDKGConfig,
    vtxn: &ValidatorTransaction,
) -> bool {
    match vtxn {
        ValidatorTransaction::DKGResult(_) => randomness_config.randomness_enabled(),
        ValidatorTransaction::ObservedJWKUpdate(_) => jwk_consensus_config.jwk_consensus_enabled(),
        ValidatorTransaction::ChunkyDKGResult(_) => chunky_dkg_config.chunky_dkg_enabled(),
    }
}

/// 根据当前 round 和窗口大小计算 execution/payload 窗口的起始 round。
///
/// 窗口包含当前 round，因此使用 `current_round + 1 - window_size`。当链刚启动或
/// 窗口大于当前 round 范围时，通过 `saturating_sub` 从 0 开始，避免 underflow。
pub fn calculate_window_start_round(current_round: Round, window_size: u64) -> Round {
    assert!(window_size > 0);
    (current_round + 1).saturating_sub(window_size)
}
