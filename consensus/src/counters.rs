// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::unwrap_used)]

use crate::{
    block_storage::tracing::{observe_block, BlockStage},
    quorum_store,
};
use aptos_consensus_types::{block::Block, pipelined_block::PipelinedBlock};
use aptos_crypto::HashValue;
use aptos_executor_types::{state_compute_result::StateComputeResult, ExecutorError};
use aptos_logger::prelude::warn;
use aptos_metrics_core::{
    exponential_buckets, op_counters::DurationHistogram, register_avg_counter, register_counter,
    register_gauge, register_gauge_vec, register_histogram, register_histogram_vec,
    register_int_counter, register_int_counter_vec, register_int_gauge, register_int_gauge_vec,
    Counter, Gauge, GaugeVec, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec,
};
use aptos_types::transaction::TransactionStatus;
use move_core_types::vm_status::DiscardedVMStatus;
use once_cell::sync::Lazy;
use std::sync::Arc;

/// 交易提交成功。
pub const TXN_COMMIT_SUCCESS_LABEL: &str = "success";
/// 交易提交失败，且不会重试。
pub const TXN_COMMIT_FAILED_LABEL: &str = "failed";
/// 交易因重复而提交失败，且不会重试。
pub const TXN_COMMIT_FAILED_DUPLICATE_LABEL: &str = "failed_duplicate";
/// 交易因 sequence number 过新而提交失败。
pub const TXN_COMMIT_SEQNUM_TOO_NEW_LABEL: &str = "failed_seqnum_too_new";
/// 交易因过期而提交失败，且不会重试。
pub const TXN_COMMIT_FAILED_EXPIRED_LABEL: &str = "failed_expired";
/// 交易因 nonce 已被之前交易使用而提交失败，且不会重试。
pub const TXN_COMMIT_FAILED_NONCE_ALREADY_USED_LABEL: &str = "failed_nonce_already_used";
/// 交易因过期时间距离未来太远而提交失败，且不会重试。
pub const TXN_COMMIT_FAILED_TXN_EXPIRATION_TOO_FAR_IN_FUTURE_LABEL: &str =
    "failed_txn_expiration_too_far_in_future";
/// 交易提交暂未成功，但会重试。
pub const TXN_COMMIT_RETRY_LABEL: &str = "retry";

fn gas_buckets() -> Vec<f64> {
    exponential_buckets(
        /*start=*/ 1.0, /*factor=*/ 1.5, /*count=*/ 30,
    )
    .unwrap()
}

//////////////////////
// 健康度指标。
//////////////////////

/// `monitor!` 宏使用的通用操作指标。
pub static OP_COUNTERS: Lazy<aptos_metrics_core::op_counters::OpMetrics> =
    Lazy::new(|| aptos_metrics_core::op_counters::OpMetrics::new_and_registered("consensus"));

/// 按是否需要 randomness 统计 block 总数。
pub static RAND_BLOCK: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_rand_block_count",
        "Count of the total number of blocks of whether randomness is required",
        &["type"]
    )
    .unwrap()
});

/// 主循环错误总数。
pub static ERROR_COUNT: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_error_count",
        "Total number of errors in main loop"
    )
    .unwrap()
});

/// 最高 committed block 的 round。
pub static LAST_COMMITTED_ROUND: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_last_committed_round",
        "This counter is set to the round of the highest committed block."
    )
    .unwrap()
});

/// 最高 committed optimistic block 的 round。
pub static LAST_COMMITTED_OPT_BLOCK_ROUND: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_last_committed_opt_block_round",
        "The counter corresponds to the round of the highest committed opt block."
    )
    .unwrap()
});

/// 最新 committed ledger info 的版本。
pub static LAST_COMMITTED_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_last_committed_version",
        "The counter corresponds to the version of the last committed ledger info."
    )
    .unwrap()
});

/// 最近一次重启后已提交的 failed rounds 数量。
pub static COMMITTED_FAILED_ROUNDS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_committed_failed_rounds_count",
        "Count of the committed failed rounds since last restart."
    )
    .unwrap()
});

/// 最近一次重启后已提交 blocks 数量。
pub static COMMITTED_BLOCKS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_committed_blocks_count",
        "Count of the committed blocks since last restart."
    )
    .unwrap()
});

/// 最近一次重启后已提交 optimistic blocks 数量。
pub static COMMITTED_OPT_BLOCKS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_committed_opt_blocks_count",
        "Count of the committed opt blocks since last restart."
    )
    .unwrap()
});

/// 最近一次重启后已提交交易数量。
pub static COMMITTED_TXNS_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_committed_txns_count",
        "Count of the transactions since last restart. state is success or failed",
        &["state"]
    )
    .unwrap()
});

//////////////////////
// proposal vote 指标。
//////////////////////

pub static PROPOSAL_VOTE_ADDED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_proposal_vote_added",
        "Count of the number of proposal votes added to pending votes"
    )
    .unwrap()
});

pub static QC_AGGREGATED_FROM_VOTES: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_qc_aggregated_from_votes",
        "Count of the number of QC aggregated from votes"
    )
    .unwrap()
});

pub static PROPOSAL_VOTE_BROADCASTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_proposal_vote_broadcasted",
        "Count of the number of proposal votes broadcasted"
    )
    .unwrap()
});

//////////////////////
// proposer election 指标。
//////////////////////

/// 最近一次重启后本 validator 发送的 block proposals 数量。
/// 包含 primary 和 secondary proposals。
pub static PROPOSALS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!("aptos_consensus_proposals_count", "Count of the block proposals sent by this validator since last restart (both primary and secondary)").unwrap()
});

/// 最近一次重启后 validator 为 nil block 投票的次数。
pub static VOTE_NIL_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_vote_nil_count",
        "Count the number of times a validator voted for a nil block since last restart."
    )
    .unwrap()
});

/// validator set 中 validators 的总 voting power。
pub static TOTAL_VOTING_POWER: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "aptos_total_voting_power",
        "Total voting power of validators in validator set"
    )
    .unwrap()
});

/// block 中不同 sender 的数量。
pub static NUM_SENDERS_IN_BLOCK: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!("num_senders_in_block", "Total number of senders in a block").unwrap()
});

/// transaction shuffling 调用延迟。
pub static TXN_SHUFFLE_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        // metric 名称。
        "aptos_execution_transaction_shuffle_seconds",
        // metric 描述。
        "The time spent in seconds in shuffle of transactions",
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
    )
    .unwrap()
});

/// transaction dedup 调用延迟。
pub static TXN_DEDUP_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        // metric 名称。
        "aptos_execution_transaction_dedup_seconds",
        // metric 描述。
        "The time spent in seconds in dedup of transaction",
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
    )
    .unwrap()
});

pub static BLOCK_PREPARER_LATENCY: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_execution_block_preparer_seconds",
            "The time spent in block preparer",
        )
        .unwrap(),
    )
});

/// transaction dedup 过滤掉的交易数量。
pub static TXN_DEDUP_FILTERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_execution_transaction_dedup_filtered",
        "The number of duplicates filtered per block",
    )
});

/// 本节点作为 proposer 收集 votes 的 rounds 数量。
/// 与 `PROPOSALS_COUNT` 类似；如果 proposal 创建/发送失败，该值可能更大。
pub static PROPOSER_COLLECTED_ROUND_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_proposer_collecting_round_count",
        "Total voting power of all votes collected for the round this node was proposer",
    )
    .unwrap()
});

/// 本节点作为 proposer 时，为同一 ledger info 收集到的总 voting power（累计）。
pub static PROPOSER_COLLECTED_MOST_VOTING_POWER: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "aptos_proposer_collected_most_voting_power_sum",
        "Total voting power of all votes collected for the same ledger info for the rounds this node was a proposer",
    )
        .unwrap()
});

/// 本节点作为 proposer 时，为其他 ledger info 收集到的总 voting power。
pub static PROPOSER_COLLECTED_CONFLICTING_VOTING_POWER: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "aptos_proposer_collected_conflicting_voting_power_sum",
        "Total voting power of all votes collected for all other ledger info for the rounds this node was a proposer",
    )
        .unwrap()
});

/// 本节点作为 proposer 时，收集到的 timeout voting power。
pub static PROPOSER_COLLECTED_TIMEOUT_VOTING_POWER: Lazy<Counter> = Lazy::new(|| {
    register_counter!(
        "aptos_proposer_collected_timeout_voting_power_sum",
        "Total voting power of all votes collected for the same ledger info for the rounds this node was a proposer",
    )
        .unwrap()
});

/// 使用 LeaderReputation 作为 ProposerElection 时的 committed proposals 映射。
pub static COMMITTED_PROPOSALS_IN_WINDOW: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_committed_proposals_in_window",
        "Total number committed proposals in the current reputation window",
    )
    .unwrap()
});

/// 使用 LeaderReputation 作为 ProposerElection 时的 failed proposals 映射。
pub static FAILED_PROPOSALS_IN_WINDOW: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_failed_proposals_in_window",
        "Total number of failed proposals in the current reputation window",
    )
    .unwrap()
});

/// 使用 LeaderReputation 作为 ProposerElection 时的 committed votes 映射。
pub static COMMITTED_VOTES_IN_WINDOW: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_committed_votes_in_window",
        "Total number of committed votes in the current reputation window",
    )
    .unwrap()
});

/// LeaderReputation 使用的 block events 数量。
pub static LEADER_REPUTATION_ROUND_HISTORY_SIZE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_leader_reputation_round_history_size",
        "Total number of new block events in the current reputation window"
    )
    .unwrap()
});

/// chain_health backoff 触发次数。
pub static CONSENSUS_WITHOLD_VOTE_BACKPRESSURE_TRIGGERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_consensus_withold_vote_backpressure_triggered",
        "Counts when consensus vote_backpressure is triggered",
    )
});

/// OptQS 连续成功次数。
pub static CHAIN_HEALTH_BACKOFF_TRIGGERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_chain_health_backoff_triggered",
        "Counts when chain_health backoff is triggered",
    )
});

/// 等待 full blocks 被触发的次数。
pub static WAIT_FOR_FULL_BLOCKS_TRIGGERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_wait_for_full_blocks_triggered",
        "Counts when waiting for full blocks is triggered",
    )
});

/// 完整 pull loop（含重试外层循环）的耗时，单位秒。
/// 自定义 buckets 覆盖 0 到 1 秒，避免默认 250 到 500ms 的间隔隐藏 300ms poll 上限。
pub static PULL_LOOP_DURATION: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_pull_loop_duration_seconds",
        "Duration of the full payload pull loop including retries",
        // fast path 覆盖亚毫秒到 10ms，之后按 30ms 步进（匹配 NO_TXN_DELAY）
        // 到 330ms，再用更粗粒度覆盖到 1s，以支持非默认配置。
        vec![
            0.001, 0.002, 0.005, 0.01, 0.03, 0.06, 0.09, 0.12, 0.15, 0.18, 0.21, 0.24, 0.27, 0.30,
            0.33, 0.5, 0.75, 1.0,
        ],
    )
    .unwrap()
});

/// pull loop 拿到 payload 前的空重试次数。
/// buckets 覆盖到 34 次重试，足够表示 1000ms 的非默认 poll 时间。
pub static PULL_LOOP_EMPTY_RETRIES: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_pull_loop_empty_retries",
        "Number of empty retries in the pull loop",
        vec![0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 15.0, 20.0, 25.0, 30.0, 35.0,],
    )
    .unwrap()
});

/// pipeline backpressure 触发次数。
pub static PIPELINE_BACKPRESSURE_ON_PROPOSAL_TRIGGERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_pipeline_backpressure_on_proposal_triggered",
        "Counts when pipeline backpressure is triggered",
    )
});

/// execution backpressure 触发次数。
pub static EXECUTION_BACKPRESSURE_ON_PROPOSAL_TRIGGERED: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_execution_backpressure_on_proposal_triggered",
        "Counts when execution backpressure is triggered",
    )
});

/// 创建 proposal 时 pending rounds 数量。
pub static CONSENSUS_PROPOSAL_PENDING_ROUNDS: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_consensus_proposal_pending_rounds",
        "number of rounds pending when creating proposal",
    )
});

/// 创建 proposal 时 pending 持续时间。
pub static CONSENSUS_PROPOSAL_PENDING_DURATION: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_proposal_pending_duration",
            "duration pending when creating proposal",
        )
        .unwrap(),
    )
});

pub static PROPOSER_DELAY_PROPOSAL: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_proposer_delay_proposal_seconds",
        "Amount of time (in seconds) proposal is delayed due to backpressure/backoff",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    )
    .unwrap()
});

/// proposer 创建 block 时使用的最大交易数直方图，已考虑 dedup、过期等过滤。
pub static PROPOSER_MAX_BLOCK_TXNS_AFTER_FILTERING: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_proposer_max_block_txns_after_filtering",
        "Histogram for max number of transactions (after filtering) proposer uses when creating block.",
        NUM_CONSENSUS_TRANSACTIONS_BUCKETS.to_vec()
    )
    .unwrap()
});

/// proposer 创建 block 时设置的最大执行交易数直方图。
pub static PROPOSER_MAX_BLOCK_TXNS_TO_EXECUTE: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_proposer_max_block_txns_to_execute",
        "Histogram for max number of transactions to execute proposer uses when creating block.",
        NUM_CONSENSUS_TRANSACTIONS_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 创建 proposal 时 pending blocks 数量。
pub static PROPOSER_PENDING_BLOCKS_COUNT: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_proposer_pending_blocks_count",
        "How many pending blocks are there, when we make a proposal",
    )
    .unwrap()
});

/// 最大 pending block 的填充比例，以 max len/bytes 的 0 到 1 分数表示。
pub static PROPOSER_PENDING_BLOCKS_FILL_FRACTION: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "aptos_proposer_pending_blocks_fill_fraction",
        "How full is a largest recent pending block, as a fraction of max len/bytes (between 0 and 1)",
    )
    .unwrap()
});

/// 基于 proposer 校准出的 block 最大交易数直方图。
pub static PROPOSER_ESTIMATED_CALIBRATED_BLOCK_TXNS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_proposer_estimated_calibrated_block_txns",
        "Histogram for max number of transactions calibrated block should have, based on the proposer",
        NUM_CONSENSUS_TRANSACTIONS_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 基于 proposer 校准出的 block 最大 gas 直方图。
pub static PROPOSER_ESTIMATED_CALIBRATED_BLOCK_GAS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_proposer_estimated_calibrated_block_gas",
        "Histogram for max gas calibrated block should have, based on the proposer",
        gas_buckets()
    )
    .unwrap()
});

/// 下一组指标在 leader election 时计算，存在一定延迟。

/// reputation 窗口内参与 consensus（投票或提案）的当前 voting power 比例，
/// 用于基于 chain-health 的 backoff。
pub static CHAIN_HEALTH_REPUTATION_PARTICIPATING_VOTING_POWER_FRACTION: Lazy<Gauge> =
    Lazy::new(|| {
        register_gauge!(
            "aptos_chain_health_participating_voting_power_fraction_last_reputation_rounds",
            "Total voting power of validators in validator set"
        )
        .unwrap()
    });

/// 用于测量 chain health 的窗口大小。
pub static CHAIN_HEALTH_WINDOW_SIZES: [usize; 4] = [10, 30, 100, 300];

/// 当前总 voting power，存在一定延迟。
pub static CHAIN_HEALTH_TOTAL_VOTING_POWER: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "aptos_chain_health_total_voting_power",
        "Total voting power of validators in validator set"
    )
    .unwrap()
});

/// 当前 validators 总数，存在一定延迟。
pub static CHAIN_HEALTH_TOTAL_NUM_VALIDATORS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_chain_health_total_num_validators",
        "Total number of validators in validator set"
    )
    .unwrap()
});

/// 给定窗口内参与 consensus（投票或提案）的 voting power，存在一定延迟。
pub static CHAIN_HEALTH_PARTICIPATING_VOTING_POWER: Lazy<Vec<Gauge>> = Lazy::new(|| {
    CHAIN_HEALTH_WINDOW_SIZES
        .iter()
        .map(|i| {
            register_gauge!(
                format!(
                    "aptos_chain_health_participating_voting_power_last_{}_rounds",
                    i
                ),
                "Current (with some delay) voting power that participated in consensus (voted or proposed) in the given window."
            )
                .unwrap()
        })
        .collect()
});

/// 给定窗口内参与 consensus（投票或提案）的 validators 数量，存在一定延迟。
pub static CHAIN_HEALTH_PARTICIPATING_NUM_VALIDATORS: Lazy<Vec<IntGauge>> = Lazy::new(|| {
    CHAIN_HEALTH_WINDOW_SIZES
        .iter()
        .map(|i| {
            register_int_gauge!(
                format!(
                    "aptos_chain_health_participating_num_validators_last_{}_rounds",
                    i
                ),
                "Current (with some delay) number of validators that participated in consensus (voted or proposed) in the given window."
            )
                .unwrap()
        })
        .collect()
});

/// 输出所有 peers 的 consensus 参与状态；0 表示窗口内未参与，1 表示参与。
pub static CONSENSUS_PARTICIPATION_STATUS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_participation_status",
        "Counter for consensus participation status, 0 means no participation and 1 otherwise",
        &["peer_id"]
    )
    .unwrap()
});

/// validator 的 voting power。
pub static VALIDATOR_VOTING_POWER: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "aptos_validator_voting_power",
        "Voting power of the validator"
    )
    .unwrap()
});

/// 输出当前 epoch 所有 validators 的 voting power。
pub static ALL_VALIDATORS_VOTING_POWER: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_all_validators_voting_power",
        "Voting power for all validators in current epoch",
        &["peer_id"]
    )
    .unwrap()
});

/// 当前 ordering round 达到 quorum 所需的 voting power。
pub static CONSENSUS_CURRENT_ROUND_QUORUM_VOTING_POWER: Lazy<Gauge> = Lazy::new(|| {
    register_gauge!(
        "aptos_consensus_current_round_quorum_voting_power",
        "Counter for consensus participation status, 0 means no participation and 1 otherwise",
    )
    .unwrap()
});

/// 当前 ordering round 中，每个 peer 是否投票以及投给哪个 hash_index。
pub static CONSENSUS_CURRENT_ROUND_VOTED_POWER: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "aptos_consensus_current_round_voted_power",
        "Counter for consensus participation status, 0 means no participation and 1 otherwise",
        &["peer_id", "hash_index"]
    )
    .unwrap()
});

/// 当前 ordering round 中，每个 peer 是否为 timeout 投票。
pub static CONSENSUS_CURRENT_ROUND_TIMEOUT_VOTED_POWER: Lazy<GaugeVec> = Lazy::new(|| {
    register_gauge_vec!(
        "aptos_consensus_current_round_timeout_voted_power",
        "Counter for consensus participation status, 0 means no participation and 1 otherwise",
        &["peer_id"]
    )
    .unwrap()
});

/// 每个 peer 最近一次普通 vote 的 epoch。
pub static CONSENSUS_LAST_VOTE_EPOCH: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_last_voted_epoch",
        "for each peer_id, last epoch we've seen consensus vote",
        &["peer_id"]
    )
    .unwrap()
});

/// 每个 peer 最近一次普通 vote 的 round。
pub static CONSENSUS_LAST_VOTE_ROUND: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_last_voted_round",
        "for each peer_id, last round we've seen consensus vote",
        &["peer_id"]
    )
    .unwrap()
});

/// 每个 peer 最近一次 timeout vote 的 epoch。
pub static CONSENSUS_LAST_TIMEOUT_VOTE_EPOCH: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_last_timeout_voted_epoch",
        "for each peer_id, last epoch we've seen consensus timeout vote",
        &["peer_id"]
    )
    .unwrap()
});

/// 每个 peer 最近一次 timeout vote 的 round。
pub static CONSENSUS_LAST_TIMEOUT_VOTE_ROUND: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_last_timeout_voted_round",
        "for each peer_id, last round we've seen consensus timeout vote",
        &["peer_id"]
    )
    .unwrap()
});

//////////////////////
// RoundState 指标。
//////////////////////
/// 本地 round_state 报告的最新 round。
pub static CURRENT_ROUND: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_current_round",
        "This counter is set to the last round reported by the local round_state."
    )
    .unwrap()
});

/// 最近一次重启后形成 QC 的 rounds 数量。
pub static QC_ROUNDS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_qc_rounds_count",
        "Count of the rounds that gathered QC since last restart."
    )
    .unwrap()
});

/// 最近一次重启后的 timeout rounds 数量；happy path 下应接近 0。
pub static TIMEOUT_ROUNDS_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_timeout_rounds_count",
        "Count of the timeout rounds since last restart (close to 0 in happy path)."
    )
    .unwrap()
});

/// 按 reason 以及聚合者是否为下一 proposer 统计 round timeout。
pub static AGGREGATED_ROUND_TIMEOUT_REASON: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_agg_round_timeout_reason",
        "Count of round timeouts by reason",
        &["reason", "author", "is_next_proposer"],
    )
    .unwrap()
});

/// round timeout reason 中报告的 missing authors 数量。
pub static AGGREGATED_ROUND_TIMEOUT_REASON_MISSING_AUTHORS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_agg_round_timeout_reason_missing_authors",
        "Count of missing authors in round timeout reason",
        &["author"],
    )
    .unwrap()
});

/// 最近一次重启后本节点经历的 timeout 次数；happy path 下应接近 0。
/// 该值不同于 `TIMEOUT_ROUNDS_COUNT`，因为并非每次本地 timeout 都会最终推进到下一 round；
/// 可能需要多次 timeout 才能形成 timeout certificate。
pub static TIMEOUT_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!("aptos_consensus_timeout_count", "Count the number of timeouts a node experienced since last restart (close to 0 in happy path).").unwrap()
});

/// 当前 round 的 timeout 时长。
pub static ROUND_TIMEOUT_MS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_round_timeout_s",
        "The timeout of the current round."
    )
    .unwrap()
});

////////////////////////
/// order vote 指标。
////////////////////////

pub static SUCCESSFUL_EXECUTED_WITH_ORDER_VOTE_QC: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_successful_executed_with_order_vote_qc",
        "Count of the number of blocks successfully executed with order vote QC"
    )
    .unwrap()
});

pub static LATE_EXECUTION_WITH_ORDER_VOTE_QC: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_late_execution_with_order_vote_qc",
        "Count of the number of blocks that were executed with order vote QC after the block was already ordered"
    )
    .unwrap()
});

// 已通过 order votes 创建 ordered certificate，但对应 block 不在 BlockStore 中。
pub static ORDER_CERT_CREATED_WITHOUT_BLOCK_IN_BLOCK_STORE: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_order_cert_created_without_block_in_block_store",
        "Count of the number of order certificates created without the block being in the block store"
    )
    .unwrap()
});

pub static SUCCESSFUL_EXECUTED_WITH_REGULAR_QC: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_successful_executed_with_regular_qc",
        "Count of the number of blocks successfully executed with regular QC"
    )
    .unwrap()
});

pub static SYNC_TO_HIGHEST_QC: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_sync_to_highest_qc",
        "Count of the number of times we sync to highest QC"
    )
    .unwrap()
});

/// 按原因统计跳过 state sync 的次数（pending_blocks、small_gap）。
pub static STATE_SYNC_SKIPPED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_state_sync_skipped",
        "Count of state syncs skipped by reason",
        &["reason"]
    )
    .unwrap()
});

pub static ORDER_VOTE_ADDED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_order_vote_added",
        "Count of the number of order votes added"
    )
    .unwrap()
});

pub static ORDER_VOTE_NOT_IN_RANGE: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_order_vote_not_in_range",
        "Count of the number of order votes that are very old"
    )
    .unwrap()
});

pub static ORDER_VOTE_OTHER_ERRORS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_order_vote_other_errors",
        "Count of the number of order votes that have other errors"
    )
    .unwrap()
});

pub static ORDER_VOTE_BROADCASTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_order_vote_broadcasted",
        "Count of the number of order votes broadcasted"
    )
    .unwrap()
});

////////////////////////
// sync manager 指标。
////////////////////////
/// 最近一次重启后 sync info message 被设置的次数。
pub static SYNC_INFO_MSGS_SENT_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_sync_info_msg_sent_count",
        "Counts the number of times the sync info message has been set since last restart."
    )
    .unwrap()
});

/// 收到携带更新证书的 sync info 次数。
pub static SYNC_INFO_RECEIVED_WITH_NEWER_CERT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_sync_info_received_with_newer_cert",
        "Received sync info with a newer cert"
    )
    .unwrap()
});

/// block retriever 从网络拉取的 blocks 数量。
pub static BLOCKS_FETCHED_FROM_NETWORK_IN_BLOCK_RETRIEVER: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_blocks_fetched_from_network_in_block_retriever",
        "Number of blocks being fetched from the network in block retriever"
    )
    .unwrap()
});

/// 插入 QC 时从网络拉取的 blocks 数量。
pub static BLOCKS_FETCHED_FROM_NETWORK_WHILE_INSERTING_QUORUM_CERT: Lazy<IntCounter> =
    Lazy::new(|| {
        register_int_counter!(
            "aptos_consensus_blocks_fetched_network_while_inserting_quorum_cert",
            "Number of blocks fetched from the network while inserting quorum cert"
        )
        .unwrap()
    });

/// fast-forward sync 时从网络拉取的 blocks 数量。
pub static BLOCKS_FETCHED_FROM_NETWORK_WHILE_FAST_FORWARD_SYNC: Lazy<IntCounter> =
    Lazy::new(|| {
        register_int_counter!(
            "aptos_consensus_blocks_fetched_network_while_fast_forward_sync",
            "Number of blocks fetched from the network while fast forward sync"
        )
        .unwrap()
    });

/// state sync 触发次数，带 reason 和 commit_gap 标签。
/// reason 包括 block_not_received、opt_block_pending、regular_block_pending、commit_gap_only。
/// commit_gap 表示 commit round gap 是否也超过阈值。
pub static STATE_SYNC_TRIGGER: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_state_sync_trigger",
        "State sync trigger with reason and commit_gap labels",
        &["reason", "commit_gap"]
    )
    .unwrap()
});

/// state sync 触发时 commit round 与 ordered root round 的 gap。
pub static STATE_SYNC_TRIGGER_GAP: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_state_sync_trigger_gap",
        "Gap between commit round and ordered root round when state sync triggers",
        vec![1.0, 2.0, 3.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0]
    )
    .unwrap()
});

//////////////////////
// reconfiguration 指标。
//////////////////////
/// 当前 epoch 编号。
pub static EPOCH: Lazy<IntGauge> =
    Lazy::new(|| register_int_gauge!("aptos_consensus_epoch", "Current epoch num").unwrap());

/// 当前 epoch 的 validator 数量。
pub static CURRENT_EPOCH_VALIDATORS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_current_epoch_validators",
        "The number of validators in the current epoch"
    )
    .unwrap()
});

//////////////////////
// BlockStore 指标。
//////////////////////
/// block tree 中 blocks 数量（包含 root）。
/// 没有冲突和 timeout 的 happy path 下，该值通常为 3 或 4。
pub static NUM_BLOCKS_IN_TREE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_num_blocks_in_tree",
        "Counter for the number of blocks in the block tree (including the root)."
    )
    .unwrap()
});

/// 按 stage 拆分的 pipeline 中 blocks 数量。
pub static NUM_BLOCKS_IN_PIPELINE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_consensus_num_blocks_in_pipeline",
        "Counter for the number of blocks in the pipeline",
        &["stage"]
    )
    .unwrap()
});

//////////////////////
// 性能指标。
//////////////////////
// TODO: 评估是否重新引入 unwrapped proposal size 指标。

const NUM_CONSENSUS_TRANSACTIONS_BUCKETS: [f64; 24] = [
    5.0, 10.0, 20.0, 40.0, 75.0, 100.0, 200.0, 400.0, 800.0, 1200.0, 1800.0, 2500.0, 3300.0,
    4000.0, 5000.0, 6500.0, 8000.0, 10000.0, 12500.0, 15000.0, 18000.0, 21000.0, 25000.0, 30000.0,
];

/// 每个已提交 block 的交易数量直方图。
pub static NUM_TXNS_PER_BLOCK: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_num_txns_per_block",
        "Histogram for the number of txns per (committed) blocks.",
        NUM_CONSENSUS_TRANSACTIONS_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 已提交 blocks 字节数直方图。
pub static NUM_BYTES_PER_BLOCK: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_num_bytes_per_block",
        "Histogram for the number of bytes per (committed) blocks.",
        exponential_buckets(/*start=*/ 500.0, /*factor=*/ 1.4, /*count=*/ 32).unwrap()
    )
    .unwrap()
});

// 在 DEFAULT_BUCKETS 基础上提供更细粒度的直方图 buckets：
// * 0.3 到 2.0：步长 0.1
// * 2.0 到 4.0：步长 0.2
// * 4.0 到 7.5：步长 0.5
const TRACING_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.1,
    1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 2.0, 2.2, 2.4, 2.6, 2.8, 3.0, 3.2, 3.4, 3.6, 3.8, 4.0,
    4.5, 5.0, 5.5, 6.0, 6.5, 7.0, 7.5, 10.0,
];

/// 跟踪 block 在节点内各阶段的流转。
pub static BLOCK_TRACING: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_block_tracing",
        "Histogram for different stages of a block",
        &["stage"],
        TRACING_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 跟踪 pipeline 阶段。
pub static PIPELINE_TRACING: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_pipeline_tracing",
        "Histogram for different stages of a block's pipeline",
        &["stage", "type"],
        TRACING_BUCKETS.to_vec()
    )
    .unwrap()
});

pub static PIPELINE_INSERTION_TO_EXECUTED_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_pipeline_insertion_to_executed_time",
            "Histogram for the time it takes for a block to be executed after being inserted into the pipeline"
        ).unwrap()
    )
});

pub static PIPELINE_ENTRY_TO_INSERTED_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_pipeline_entry_to_inserted_time",
            "Histogram for the time it takes for a block to be inserted into the pipeline after being received"
        ).unwrap()
    )
});

pub static PREPARE_BLOCK_SIG_VERIFICATION_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_prepare_block_sig_verification_time",
            "Histogram for the time it takes to verify the signatures of a block after it is prepared"
        ).unwrap()
    )
});

pub static PREPARE_BLOCK_WAIT_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_prepare_block_wait_time",
            "Histogram for the time the block waits after it enters the pipeline before the block prepration starts"
        ).unwrap()
    )
});

pub static EXECUTE_BLOCK_WAIT_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_execute_block_wait_time",
            "Histogram for the time the block waits after the block is prepared before the block execution starts"
        ).unwrap()
    )
});

pub static APPLY_LEDGER_WAIT_TIME: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_apply_ledger_wait_time",
            "Histogram for the time the block waits after the block is executed before the ledger is applied"
        ).unwrap()
    )
});

const CONSENSUS_WAIT_DURATION_BUCKETS: [f64; 19] = [
    0.005, 0.01, 0.015, 0.02, 0.04, 0.06, 0.08, 0.10, 0.125, 0.15, 0.175, 0.2, 0.225, 0.25, 0.3,
    0.4, 0.6, 0.8, 2.0,
];

/// block 插入 BlockStore 前需要等待的时长直方图。
/// 以 block timestamp 减本地 timestamp 计算。
pub static WAIT_DURATION_S: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(register_histogram!("aptos_consensus_wait_duration_s",
    "Histogram of the time it requires to wait before inserting blocks into block store. Measured as the block's timestamp minus the local timestamp.",
    CONSENSUS_WAIT_DURATION_BUCKETS.to_vec()).unwrap())
});

const VERIFY_BUCKETS: &[f64] = &[
    0.0001, 0.00025, 0.0005, 0.001, 0.0015, 0.002, 0.0025, 0.003, 0.0035, 0.004, 0.005, 0.006,
    0.007, 0.008, 0.009, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

pub static VERIFY_MSG: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_verify_msg",
        "Histogram of the time it takes to verify a message",
        &["msg"],
        VERIFY_BUCKETS.to_vec()
    )
    .unwrap()
});

///////////////////
// channel 指标。
///////////////////
/// channel 中发送给自身的 pending messages 数量。
pub static PENDING_SELF_MESSAGES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_pending_self_messages",
        "Count of the pending messages sent to itself in the channel"
    )
    .unwrap()
});

/// pending outbound round timeouts 数量。
pub static PENDING_ROUND_TIMEOUTS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_pending_round_timeouts",
        "Count of the pending outbound round timeouts"
    )
    .unwrap()
});

/// 发往 Consensus 的 pending network events 数量。
pub static PENDING_CONSENSUS_NETWORK_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_pending_network_events",
        "Counters(queued,dequeued,dropped) related to pending network notifications to Consensus",
        &["state"]
    )
    .unwrap()
});

/// pending state sync notification 数量。
pub static PENDING_STATE_SYNC_NOTIFICATION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_pending_state_sync_notification",
        "Count of the pending state sync notification"
    )
    .unwrap()
});

pub static PENDING_COMMIT_NOTIFICATION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_pending_commit_notification",
        "Count of the pending commit notification"
    )
    .unwrap()
});

/// pending quorum store commit notification 数量。
pub static PENDING_QUORUM_STORE_COMMIT_NOTIFICATION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_pending_quorum_store_commit_notification",
        "Count of the pending quorum store commit notification"
    )
    .unwrap()
});

/// pending commit votes 相关指标。
pub static BUFFER_MANAGER_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_buffer_manager_msgs_count",
        "Counters(queued,dequeued,dropped) related to pending commit votes",
        &["state"]
    )
    .unwrap()
});

/// consensus channel 相关 queued/dequeued/dropped 指标。
pub static CONSENSUS_CHANNEL_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_channel_msgs_count",
        "Counters(queued,dequeued,dropped) related to consensus channel",
        &["state"]
    )
    .unwrap()
});

/// buffer manager channel 相关 queued/dequeued/dropped 指标。
pub static BUFFER_MANAGER_CHANNEL_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_buffer_manager_channel_msgs_count",
        "Counters(queued,dequeued,dropped) related to buffer manager channel",
        &["state"]
    )
    .unwrap()
});

/// 按类型拆分的 received consensus messages 指标。
pub static CONSENSUS_RECEIVED_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_received_msgs_count",
        "Counters for received consensus messages broken down by type",
        &["type"]
    )
    .unwrap()
});

/// 按类型拆分的 sent consensus messages 指标。
pub static CONSENSUS_SENT_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_sent_msgs_count",
        "Counters for received consensus messages broken down by type",
        &["type"]
    )
    .unwrap()
});

/// consensus round manager channel 相关 queued/dequeued/dropped 指标。
pub static ROUND_MANAGER_CHANNEL_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_round_manager_msgs_count",
        "Counters(queued,dequeued,dropped) related to consensus round manager channel",
        &["state"]
    )
    .unwrap()
});

/// quorum store channel 相关 queued/dequeued/dropped 指标。
pub static QUORUM_STORE_CHANNEL_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_quorum_store_channel_msgs_count",
        "Counters(queued,dequeued,dropped) related to quorum store channel",
        &["state"]
    )
    .unwrap()
});

/// RPC request channel 相关 queued/dequeued/dropped 指标。
pub static RPC_CHANNEL_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_rpc_channel_msgs_count",
        "Counters(queued,dequeued,dropped) related to rpc request channel",
        &["state"]
    )
    .unwrap()
});

/// per-epoch block retrieval task 相关 queued/dequeued/dropped 指标。
pub static BLOCK_RETRIEVAL_TASK_MSGS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_block_retrieval_task_msgs_count",
        "Counters(queued,dequeued,dropped) related to block retrieval task",
        &["state"]
    )
    .unwrap()
});

pub static BLOCK_RETRIEVAL_LOCAL_FULFILL_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_block_retrieval_local_fulfill_count",
        "Count of the number of local fulfillments of block retrieval requests"
    )
    .unwrap()
});

/// 最近一次重启后 buffer manager retry requests 数量。
pub static BUFFER_MANAGER_RETRY_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_buffer_manager_retry_count",
        "Count of the buffer manager retry requests since last restart"
    )
    .unwrap()
});

/// buffer manager 收到 executor error 的次数。
pub static BUFFER_MANAGER_RECEIVED_EXECUTOR_ERROR_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_buffer_manager_received_executor_error_count",
        "Count of the buffer manager receiving executor error",
        &["error_type"],
    )
    .unwrap()
});

/// pipeline 丢弃 executor errors 的次数。
pub static PIPELINE_DISCARDED_EXECUTOR_ERROR_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_pipeline_discarded_executor_error_count",
        "Count of the executor errors pipeline discarded",
        &["error_type"],
    )
    .unwrap()
});

pub fn log_executor_error_occurred(
    e: ExecutorError,
    counter: &Lazy<IntCounterVec>,
    block_id: HashValue,
) {
    match e {
        ExecutorError::CouldNotGetData => {
            counter.with_label_values(&["CouldNotGetData"]).inc();
            warn!(
                block_id = block_id,
                "Execution error - CouldNotGetData {}", block_id
            );
        },
        ExecutorError::BlockNotFound(block_id) => {
            counter.with_label_values(&["BlockNotFound"]).inc();
            warn!(
                block_id = block_id,
                "Execution error BlockNotFound {}", block_id
            );
        },
        e => {
            counter.with_label_values(&["UnexpectedError"]).inc();
            warn!(
                block_id = block_id,
                "Execution error {:?} for {}", e, block_id
            );
        },
    }
}

const PROPSER_ELECTION_DURATION_BUCKETS: [f64; 17] = [
    0.001, 0.002, 0.003, 0.004, 0.006, 0.008, 0.01, 0.012, 0.014, 0.0175, 0.02, 0.025, 0.05, 0.25,
    0.5, 1.0, 2.0,
];

/// proposer election 未命中缓存时计算 proposer 的耗时。
pub static PROPOSER_ELECTION_DURATION: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_proposer_election_duration",
        "Time it takes for proposer election to compute proposer (when not cached)",
        PROPSER_ELECTION_DURATION_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 已有 ready batches 可执行的 blocks 数量。
pub static QUORUM_BATCH_READY_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_quorum_store_batch_ready_count",
        "Count of the number of blocks that have ready batches to execute"
    )
    .unwrap()
});

/// 执行时等待 batch 的耗时直方图。
pub static BATCH_WAIT_DURATION: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_batch_wait_duration",
            "Histogram of the time durations for waiting batches.",
            // 这里沿用默认 bucket；如需收窄分布，再显式传入自定义 bucket。
        )
        .unwrap(),
    )
});

/// buffer manager 各 phase processor 的计时器直方图。
pub static BUFFER_MANAGER_PHASE_PROCESS_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        // metric 名称。
        "aptos_consensus_buffer_manager_phase_process_seconds",
        // metric 描述。
        "Timer for buffer manager PipelinePhase::process()",
        // metric 标签维度。
        &["name"],
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
    )
    .unwrap()
});

/// feature 关闭时收到 `ProposalExt` blocks 的数量。
pub static UNEXPECTED_PROPOSAL_EXT_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_unexpected_proposal_ext_count",
        "Count of the number of `ProposalExt` blocks received while the feature is disabled."
    )
    .unwrap()
});

/// 因 denied inline transactions 被拒绝的 proposals 数量。
pub static REJECTED_PROPOSAL_DENY_TXN_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_rejected_proposal_deny_txn_count",
        "Count of the number of rejected proposals due to denied inline transactions"
    )
    .unwrap()
});

/// block 中交易数量直方图。
pub static TXNS_IN_BLOCK: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "txns_in_block",
        "Histogram for the number of txns to be executed in a block.",
        &["type"],
        exponential_buckets(/*start=*/ 1.5, /*factor=*/ 1.5, /*count=*/ 25).unwrap(),
    )
    .unwrap()
});

/// block 中待执行交易数量直方图。
pub static MAX_TXNS_FROM_BLOCK_TO_EXECUTE: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "max_txns_from_block_to_execute",
        "Histogram for the number of txns to be executed in a block.",
        exponential_buckets(/*start=*/ 1.5, /*factor=*/ 1.5, /*count=*/ 25).unwrap(),
    )
    .unwrap()
});

/// feature 关闭时收到 `DKG` validator transactions 的数量。
pub static UNEXPECTED_DKG_VTXN_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_consensus_unexpected_dkg_vtxn_count",
        "Count of the number of `DKG` validator transactions received while the feature is disabled."
    )
        .unwrap()
});

/// 拉取 commit history 的耗时直方图。
pub static FETCH_COMMIT_HISTORY_DURATION: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_fetch_commit_history_duration",
            "Histogram of the time durations for fetching commit history.",
            // 这里沿用默认 bucket；如需收窄分布，再显式传入自定义 bucket。
        )
        .unwrap(),
    )
});

pub fn update_counters_for_block(block: &Block) {
    observe_block(block.timestamp_usecs(), BlockStage::COMMITTED);
    NUM_BYTES_PER_BLOCK.observe(block.payload().map_or(0, |payload| payload.size()) as f64);
    COMMITTED_BLOCKS_COUNT.inc();
    LAST_COMMITTED_ROUND.set(block.round() as i64);
    if block.is_opt_block() {
        observe_block(block.timestamp_usecs(), BlockStage::COMMITTED_OPT_BLOCK);
        COMMITTED_OPT_BLOCKS_COUNT.inc();
        LAST_COMMITTED_OPT_BLOCK_ROUND.set(block.round() as i64);
    }
    let failed_rounds = block
        .block_data()
        .failed_authors()
        .map(|v| v.len())
        .unwrap_or(0);
    if failed_rounds > 0 {
        COMMITTED_FAILED_ROUNDS_COUNT.inc_by(failed_rounds as u64);
    }
    quorum_store::counters::update_batch_stats(block);
}

pub fn update_counters_for_compute_result(compute_result: &StateComputeResult) {
    let txn_status = compute_result.compute_status_for_input_txns();
    LAST_COMMITTED_VERSION.set(compute_result.last_version_or_0() as i64);
    NUM_TXNS_PER_BLOCK.observe(txn_status.len() as f64);
    for status in txn_status.iter() {
        let commit_status = match status {
            TransactionStatus::Keep(_) => TXN_COMMIT_SUCCESS_LABEL,
            TransactionStatus::Discard(reason) => {
                if *reason == DiscardedVMStatus::SEQUENCE_NUMBER_TOO_NEW {
                    TXN_COMMIT_SEQNUM_TOO_NEW_LABEL
                } else if *reason == DiscardedVMStatus::SEQUENCE_NUMBER_TOO_OLD {
                    TXN_COMMIT_FAILED_DUPLICATE_LABEL
                } else if *reason == DiscardedVMStatus::TRANSACTION_EXPIRED {
                    TXN_COMMIT_FAILED_EXPIRED_LABEL
                } else if *reason == DiscardedVMStatus::NONCE_ALREADY_USED {
                    TXN_COMMIT_FAILED_NONCE_ALREADY_USED_LABEL
                } else if *reason == DiscardedVMStatus::TRANSACTION_EXPIRATION_TOO_FAR_IN_FUTURE {
                    TXN_COMMIT_FAILED_TXN_EXPIRATION_TOO_FAR_IN_FUTURE_LABEL
                } else {
                    TXN_COMMIT_FAILED_LABEL
                }
            },
            TransactionStatus::Retry => TXN_COMMIT_RETRY_LABEL,
        };
        COMMITTED_TXNS_COUNT
            .with_label_values(&[commit_status])
            .inc();
    }
}

/// 更新 committed blocks 相关指标。
pub fn update_counters_for_committed_blocks(blocks_to_commit: &[Arc<PipelinedBlock>]) {
    for block in blocks_to_commit {
        update_counters_for_block(block.block());
        update_counters_for_compute_result(&block.compute_result());
    }
}

pub static EPOCH_MANAGER_ISSUES_DETAILS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_epoch_manager_issues",
        "Count of occurences of different epoch manager processing issues.",
        &["kind"]
    )
    .unwrap()
});

pub static PROPOSED_VTXN_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_proposed_vtxn_count",
        "Number of validator transactions proposed",
        &["proposer"]
    )
    .unwrap()
});

pub static PROPOSED_VTXN_BYTES: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_proposed_vtxn_bytes",
        "The total size in bytes of validator transactions proposed",
        &["proposer"]
    )
    .unwrap()
});

pub static RAND_QUEUE_SIZE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_rand_queue_size",
        "Number of randomness-pending blocks."
    )
    .unwrap()
});

pub static DEC_QUEUE_SIZE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_dec_queue_size",
        "Number of decryption-pending blocks."
    )
    .unwrap()
});

pub static RAND_PRE_AGGREGATE_VERIFY_DURATION: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_rand_pre_aggregate_verify_seconds",
            "Time spent in pre-aggregation share verification",
        )
        .unwrap(),
    )
});

pub static RAND_AGGREGATION_DURATION: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_consensus_rand_aggregation_seconds",
            "Time spent in randomness aggregation (derive_eval)",
        )
        .unwrap(),
    )
});

pub static SECRET_SHARE_BAD_SHARES: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_secret_share_bad_shares_count",
        "Number of bad secret shares detected during post-aggregate fallback verification.",
        &["author"]
    )
    .unwrap()
});

pub static CONSENSUS_PROPOSAL_PAYLOAD_AVAILABILITY: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_proposal_payload_availability_count",
        "The availability of proposal payload locally",
        &["status"]
    )
    .unwrap()
});

pub static CONSENSUS_PROPOSAL_PAYLOAD_FETCH_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_proposal_payload_fetch_duration",
        "Time to fetch payload behind proposal with status",
        &["status"]
    )
    .unwrap()
});

pub static CONSENSUS_PROPOSAL_PAYLOAD_BATCH_AVAILABILITY_IN_QS: Lazy<IntCounterVec> = Lazy::new(
    || {
        register_int_counter_vec!(
            "aptos_consensus_proposal_payload_batch_availability",
            "The number of batches in payload that are available and missing locally by batch author",
            &["author", "is_proof", "state"]
        )
        .unwrap()
    },
);

pub static OPTQS_EXCLUDE_AUTHORS_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_optqs_exclude_authors",
        "The number of times a batch author appears on the exclude list",
        &["author"]
    )
    .unwrap()
});

pub static OPTQS_LAST_CONSECUTIVE_SUCCESS_COUNT: Lazy<Histogram> = Lazy::new(|| {
    register_avg_counter(
        "aptos_optqs_last_consecutive_successes",
        "The number of last consecutive successes capped at window length",
    )
});

pub static DECRYPTION_PIPELINE_TXNS_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_consensus_decryption_pipeline_txns_count",
        "Count of transactions processed by the decryption pipeline by category.",
        &["category"]
    )
    .unwrap()
});
