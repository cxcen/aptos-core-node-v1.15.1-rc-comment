// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::quorum_store::counters;
use aptos_consensus_types::{common::Author, proof_of_store::BatchInfoExt};
use aptos_infallible::duration_since_epoch;
use aptos_short_hex_str::AsShortHexStr;
use std::time::Duration;

pub struct BatchStage;

impl BatchStage {
    /// 本地收集到 quorum 签名后形成 ProofOfStore 的时间点。
    pub const POS_FORMED: &'static str = "pos";
    /// 收到远端 ProofOfStore 的时间点；该阶段只表示 batch 可用性证明到达。
    pub const PROOF_RECEIVED: &'static str = "proof_received";
    /// 收到 batch payload 并进入本地 QS 处理的时间点。
    pub const RECEIVED: &'static str = "received";
    /// 本节点对已持久化 batch 签名的时间点。
    pub const SIGNED: &'static str = "signed";
}

fn batch_version_label(batch_info: &BatchInfoExt) -> &'static str {
    if batch_info.is_v2() {
        "v2"
    } else {
        "v1"
    }
}

/// 记录 batch 在各阶段的耗时。
///
/// 这些指标追踪 batch 在 QS 可用性路径中的传播延迟，不代表 execution 或 commit 延迟。
pub fn observe_batch(
    timestamp: u64,
    author: Author,
    stage: &'static str,
    batch_info: &BatchInfoExt,
) {
    if let Some(t) = duration_since_epoch().checked_sub(Duration::from_micros(timestamp)) {
        counters::BATCH_TRACING
            .with_label_values(&[
                author.short_str().as_str(),
                stage,
                batch_version_label(batch_info),
            ])
            .observe(t.as_secs_f64());
    }
}

pub fn observe_batch_vote_pct(timestamp: u64, author: Author, pct: u8, batch_info: &BatchInfoExt) {
    if let Some(t) = duration_since_epoch().checked_sub(Duration::from_micros(timestamp)) {
        let pct = (pct / 10) * 10;
        counters::BATCH_VOTE_PROGRESS
            .with_label_values(&[
                author.short_str().as_str(),
                &pct.to_string(),
                batch_version_label(batch_info),
            ])
            .observe(t.as_secs_f64());
    }
}
