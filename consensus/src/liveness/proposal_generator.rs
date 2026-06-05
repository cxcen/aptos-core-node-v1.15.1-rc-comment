// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! proposer 在指定 round 生成 block payload 的逻辑。
//!
//! `ProposalGenerator` 选择要扩展的分支，向 payload client 拉取交易/Quorum Store proof，并根据链健康度、
//! pipeline 积压和执行耗时动态降低提案大小或延迟提案。背压只影响新提案负载，不改变已经排序 block 的执行义务。

use super::{
    proposal_status_tracker::TOptQSPullParamsProvider, proposer_election::ProposerElection,
};
use crate::{
    block_storage::BlockReader,
    counters::{
        CHAIN_HEALTH_BACKOFF_TRIGGERED, EXECUTION_BACKPRESSURE_ON_PROPOSAL_TRIGGERED,
        PIPELINE_BACKPRESSURE_ON_PROPOSAL_TRIGGERED, PROPOSER_DELAY_PROPOSAL,
        PROPOSER_ESTIMATED_CALIBRATED_BLOCK_GAS, PROPOSER_ESTIMATED_CALIBRATED_BLOCK_TXNS,
        PROPOSER_MAX_BLOCK_TXNS_AFTER_FILTERING, PROPOSER_MAX_BLOCK_TXNS_TO_EXECUTE,
        PROPOSER_PENDING_BLOCKS_COUNT, PROPOSER_PENDING_BLOCKS_FILL_FRACTION,
    },
    payload_client::PayloadClient,
    util::time_service::TimeService,
};
use anyhow::{bail, ensure, format_err, Context};
use aptos_config::config::{
    ChainHealthBackoffValues, ExecutionBackpressureConfig, ExecutionBackpressureMetric,
    PipelineBackpressureValues,
};
use aptos_consensus_types::{
    block::Block,
    block_data::BlockData,
    common::{Author, Payload, PayloadFilter, Round},
    opt_block_data::OptBlockData,
    payload_pull_params::{OptQSPayloadPullParams, PayloadPullParameters},
    pipelined_block::ExecutionSummary,
    quorum_cert::QuorumCert,
    utils::PayloadTxnsSize,
};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_infallible::Mutex;
use aptos_logger::{debug, error, sample, sample::SampleRate, warn};
use aptos_types::{
    block_info::BlockInfo, on_chain_config::ValidatorTxnConfig, validator_txn::ValidatorTransaction,
};
use aptos_validator_transaction_pool as vtxn_pool;
use itertools::Itertools;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Duration,
};

#[cfg(test)]
#[path = "proposal_generator_test.rs"]
mod proposal_generator_test;

#[derive(Clone)]
pub struct ChainHealthBackoffConfig {
    backoffs: BTreeMap<usize, ChainHealthBackoffValues>,
}

impl ChainHealthBackoffConfig {
    pub fn new(backoffs: Vec<ChainHealthBackoffValues>) -> Self {
        let original_len = backoffs.len();
        let backoffs = backoffs
            .into_iter()
            .map(|v| (v.backoff_if_below_participating_voting_power_percentage, v))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(original_len, backoffs.len());
        Self { backoffs }
    }

    #[allow(dead_code)]
    pub fn new_no_backoff() -> Self {
        Self {
            backoffs: BTreeMap::new(),
        }
    }

    pub fn get_backoff(&self, voting_power_ratio: f64) -> Option<&ChainHealthBackoffValues> {
        if self.backoffs.is_empty() {
            return None;
        }

        if voting_power_ratio < 2.0 / 3.0 {
            error!("Voting power ratio {} is below 2f + 1", voting_power_ratio);
        }
        let voting_power_percentage = (voting_power_ratio * 100.0).floor() as usize;
        if voting_power_percentage > 100 {
            error!(
                "Voting power participation percentatge {} is > 100, before rounding {}",
                voting_power_percentage, voting_power_ratio
            );
        }
        self.backoffs
            .range(voting_power_percentage..)
            .next()
            .map(|(_, v)| {
                sample!(
                    SampleRate::Duration(Duration::from_secs(10)),
                    warn!(
                        "Using chain health backoff config for {} voting power percentage: {:?}",
                        voting_power_percentage, v
                    )
                );
                v
            })
    }
}

#[derive(Clone)]
pub struct PipelineBackpressureConfig {
    backoffs: BTreeMap<Round, PipelineBackpressureValues>,
    execution: Option<ExecutionBackpressureConfig>,
}

impl PipelineBackpressureConfig {
    pub fn new(
        backoffs: Vec<PipelineBackpressureValues>,
        execution: Option<ExecutionBackpressureConfig>,
    ) -> Self {
        let original_len = backoffs.len();
        let backoffs = backoffs
            .into_iter()
            .map(|v| (v.back_pressure_pipeline_latency_limit_ms, v))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(original_len, backoffs.len());
        Self {
            backoffs,
            execution,
        }
    }

    #[allow(dead_code)]
    pub fn new_no_backoff() -> Self {
        Self {
            backoffs: BTreeMap::new(),
            execution: None,
        }
    }

    pub fn get_backoff(
        &self,
        pipeline_pending_latency: Duration,
    ) -> Option<&PipelineBackpressureValues> {
        if self.backoffs.is_empty() {
            return None;
        }

        self.backoffs
            .range(..(pipeline_pending_latency.as_millis() as u64))
            .last()
            .map(|(_, v)| {
                sample!(
                    SampleRate::Duration(Duration::from_secs(10)),
                    warn!(
                        "Using consensus backpressure config for {}ms pending duration: {:?}",
                        pipeline_pending_latency.as_millis(),
                        v
                    )
                );
                v
            })
    }

    fn compute_lookback_blocks(
        &self,
        block_execution_times: &[ExecutionSummary],
        f: impl Fn(&ExecutionSummary) -> Option<u64>,
    ) -> Vec<u64> {
        block_execution_times
            .iter()
            .flat_map(|summary| {
                // 对每个历史 block 计算重新校准后的目标大小。
                f(summary)
            })
            .sorted()
            .collect::<Vec<_>>()
    }

    fn compute_lookback_metric(&self, blocks: &[u64], metric: &ExecutionBackpressureMetric) -> u64 {
        match metric {
            ExecutionBackpressureMetric::Mean => {
                if blocks.is_empty() {
                    return 0;
                }
                (blocks.iter().sum::<u64>() as f64 / blocks.len() as f64) as u64
            },
            ExecutionBackpressureMetric::Percentile(percentile) => *blocks
                .get(((percentile * blocks.len() as f64) as usize).min(blocks.len() - 1))
                .expect("guaranteed to be within vector size"),
        }
    }

    /// TODO: execution pool 部署后关闭 txn 数量背压，只保留基于 gas limit 的背压。
    ///
    /// 在此之前，需要根据近期执行结果估算应该生成多大的 block。交易会经过多层过滤：去重/重排后，
    /// `max_txns_to_execute` 限制真正传给 executor 的交易数（这里的 `summary.payload_len`），其中一部分又会因
    /// 各种原因被 discard。对剩余交易，只有 `summary.to_commit / (summary.to_commit + summary.to_retry)` 比例
    /// 实际执行成功；因此这里假设 discard 比例稳定，并按该比例缩放 `summary.payload_len`。
    fn get_execution_block_size_backoff(
        &self,
        block_execution_times: &[ExecutionSummary],
        max_block_txns: u64,
    ) -> Option<u64> {
        self.execution.as_ref().and_then(|config| {
            let config = config.txn_limit.as_ref()?;

            let lookback_config = &config.lookback_config;
            let min_calibrated_txns_per_block =
                config.min_calibrated_txns_per_block;
            let sizes = self.compute_lookback_blocks(block_execution_times, |summary| {
                let execution_time_ms = summary.execution_time.as_millis();
                // 只有超过时间阈值的 block 才提供足够校准信号；耗时过短的 block 被过滤。
                if execution_time_ms as u64 > lookback_config.min_block_time_ms_to_activate as u64
                    && summary.payload_len > 0
                {
                    Some(
                        ((lookback_config.target_block_time_ms as f64
                            / summary.execution_time.as_millis() as f64
                            * (summary.to_commit as f64
                                / (summary.to_commit + summary.to_retry) as f64)
                            * summary.payload_len as f64)
                            .floor() as u64)
                            .max(1),
                    )
                } else {
                    None
                }
            });
            if sizes.len() >= lookback_config.min_blocks_to_activate {
                let calibrated_block_size = self
                    .compute_lookback_metric(&sizes, &lookback_config.metric)
                    .max(min_calibrated_txns_per_block);
                PROPOSER_ESTIMATED_CALIBRATED_BLOCK_TXNS.observe(calibrated_block_size as f64);
                // 只有校准值小于当前上限时才启用背压，避免把正常执行结果误用为放大提案。
                if max_block_txns > calibrated_block_size {
                    warn!(
                        block_execution_times = format!("{:?}", block_execution_times),
                        estimated_calibrated_block_sizes = format!("{:?}", sizes),
                        calibrated_block_size = calibrated_block_size,
                        "Execution backpressure recalibration: txn limit: proposing reducing from {} to {}",
                        max_block_txns,
                        calibrated_block_size,
                    );
                    Some(calibrated_block_size)
                } else {
                    None
                }
            } else {
                None
            }
        })
    }

    /// TODO: execution pool 部署后通过链上配置在执行侧启用基于 gas limit 的背压。
    ///
    /// 在执行侧启用之前，这里的日志用于审计和校准 proposer 计算出的背压值。
    fn get_execution_gas_limit_backoff(
        &self,
        block_execution_times: &[ExecutionSummary],
        max_block_gas_limit: u64,
    ) -> Option<u64> {
        self.execution.as_ref().and_then(|config| {
            let config = config.gas_limit.as_ref()?;

            let lookback_config = &config.lookback_config;
            let block_execution_overhead_ms = config.block_execution_overhead_ms;
            let min_calibrated_block_gas_limit = config.min_calibrated_block_gas_limit;
            let gas_limit_estimates =
                self.compute_lookback_blocks(block_execution_times, |summary| {
                    let execution_time_ms = summary.execution_time.as_millis() as u64;
                    let execution_time_ms =
                        execution_time_ms.saturating_sub(block_execution_overhead_ms);
                    // 只有超过时间阈值的 block 才提供足够校准信号；耗时过短的 block 被过滤。
                    if execution_time_ms > lookback_config.min_block_time_ms_to_activate as u64 {
                        if let Some(gas_used) = summary.gas_used {
                            if gas_used >= min_calibrated_block_gas_limit {
                                Some(
                                    ((lookback_config.target_block_time_ms as f64
                                        / execution_time_ms as f64
                                        * gas_used as f64)
                                        .floor() as u64)
                                        .max(min_calibrated_block_gas_limit),
                                )
                            } else {
                                None
                            }
                        } else {
                            warn!("Block execution summary missing gas used, skipping");
                            None
                        }
                    } else {
                        None
                    }
                });
            if gas_limit_estimates.len() >= lookback_config.min_blocks_to_activate {
                let calibrated_gas_limit = self
                    .compute_lookback_metric(&gas_limit_estimates, &lookback_config.metric)
                    .max(min_calibrated_block_gas_limit);
                PROPOSER_ESTIMATED_CALIBRATED_BLOCK_GAS.observe(calibrated_gas_limit as f64);
                // 只有校准 gas limit 小于当前上限时才启用背压。
                if max_block_gas_limit > calibrated_gas_limit {
                    warn!(
                        num_samples = block_execution_times.len(),
                        target_gas_lmt = calibrated_gas_limit,
                        max_gas_lmt = max_block_gas_limit,
                        "backpressure_recalibration",
                    );
                    debug!(
                        block_execution_times = ?block_execution_times,
                        gas_limit_estimates = ?gas_limit_estimates,
                        "backpressure_recalibration_detail",
                    );
                    Some(calibrated_gas_limit)
                } else {
                    None
                }
            } else {
                None
            }
        })
    }

    pub fn num_blocks_to_look_at(&self) -> Option<usize> {
        let config = self.execution.as_ref()?;

        let mut num_blocks_to_look_at = None;
        if let Some(config) = &config.txn_limit {
            num_blocks_to_look_at = Some(
                config
                    .lookback_config
                    .num_blocks_to_look_at
                    .max(num_blocks_to_look_at.unwrap_or(0)),
            );
        }
        if let Some(config) = &config.gas_limit {
            num_blocks_to_look_at = Some(
                config
                    .lookback_config
                    .num_blocks_to_look_at
                    .max(num_blocks_to_look_at.unwrap_or(0)),
            );
        }
        num_blocks_to_look_at
    }

    pub fn get_execution_block_txn_and_gas_limit_backoff(
        &self,
        block_execution_times: &[ExecutionSummary],
        max_block_txns: u64,
        max_block_gas_limit: Option<u64>,
    ) -> (Option<u64>, Option<u64>) {
        let txn_limit_backoff =
            self.get_execution_block_size_backoff(block_execution_times, max_block_txns);
        let gas_limit_backoff = max_block_gas_limit.and_then(|max_block_gas_limit| {
            self.get_execution_gas_limit_backoff(block_execution_times, max_block_gas_limit)
        });
        (txn_limit_backoff, gas_limit_backoff)
    }
}

/// 按需生成提案 block。
///
/// 通常由认为自己是某 round 合法 proposer 的 validator 调用。`ProposalGenerator` 负责选择要扩展的分支：
/// round 由调用方提供（通常来自 `RoundState`），交易由 `PayloadClient` 拉取。`PayloadClient` 必须知道被扩展分支中
/// 仍 pending 的交易，以便过滤它们并避免同一交易在同一分支中重复出现。
pub struct ProposalGenerator {
    // 当前 validator 的账户地址。
    author: Author,
    // 用于选择扩展分支和读取 pending ancestors 的 block store。
    block_store: Arc<dyn BlockReader + Send + Sync>,
    // payload client 负责提供交易、ProofOfStore 或 direct mempool payload。
    payload_client: Arc<dyn PayloadClient>,
    // 用于生成单调 block timestamp 的时间服务。
    time_service: Arc<dyn TimeService>,
    // proposer 等待 payload client 准备提案的最长时间。
    quorum_store_poll_time: Duration,
    // 提案中允许加入的最大交易数量和字节数。
    max_block_txns: PayloadTxnsSize,
    // 过滤重复交易后允许加入的最大唯一交易数。
    max_block_txns_after_filtering: u64,
    // 提案中允许 inline 携带的最大交易数量和字节数。
    max_inline_txns: PayloadTxnsSize,
    // block 中记录的最近失败 proposer 上限。
    max_failed_authors_to_store: usize,

    /// 背压目标小于该值时，不再降低 payload pull 上限，而是设置 `max_txns_to_execute`。
    ///
    /// 该规则适用于 execution、pipeline 和 chain health 背压。Quorum Store batch 不能再细分，因此需要用执行侧软上限
    /// 表达更小的目标。
    min_max_txns_in_block_after_filtering_from_backpressure: u64,
    max_block_gas_limit: Option<u64>,

    pipeline_backpressure_config: PipelineBackpressureConfig,
    chain_health_backoff_config: ChainHealthBackoffConfig,

    // 最近一次生成提案的 round，用锁保证同一 round 不会重复提案。
    last_round_generated: Mutex<Round>,
    quorum_store_enabled: bool,
    vtxn_config: ValidatorTxnConfig,
    opt_qs_payload_param_provider: Arc<dyn TOptQSPullParamsProvider>,

    proposal_under_backpressure: Mutex<bool>,
}

impl ProposalGenerator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        author: Author,
        block_store: Arc<dyn BlockReader + Send + Sync>,
        payload_client: Arc<dyn PayloadClient>,
        time_service: Arc<dyn TimeService>,
        quorum_store_poll_time: Duration,
        max_block_txns: PayloadTxnsSize,
        max_block_txns_after_filtering: u64,
        max_inline_txns: PayloadTxnsSize,
        max_failed_authors_to_store: usize,
        min_max_txns_in_block_after_filtering_from_backpressure: u64,
        max_block_gas_limit: Option<u64>,
        pipeline_backpressure_config: PipelineBackpressureConfig,
        chain_health_backoff_config: ChainHealthBackoffConfig,
        quorum_store_enabled: bool,
        vtxn_config: ValidatorTxnConfig,
        opt_qs_payload_param_provider: Arc<dyn TOptQSPullParamsProvider>,
    ) -> Self {
        Self {
            author,
            block_store,
            payload_client,
            time_service,
            quorum_store_poll_time,
            max_block_txns,
            max_block_txns_after_filtering,
            min_max_txns_in_block_after_filtering_from_backpressure,
            max_inline_txns,
            max_failed_authors_to_store,
            max_block_gas_limit,
            pipeline_backpressure_config,
            chain_health_backoff_config,
            last_round_generated: Mutex::new(0),
            quorum_store_enabled,
            vtxn_config,
            opt_qs_payload_param_provider,
            proposal_under_backpressure: Mutex::new(false),
        }
    }

    pub fn author(&self) -> Author {
        self.author
    }

    /// 生成扩展最高认证 block 的 NIL block。
    ///
    /// NIL block 不携带交易，但仍记录 failed authors，用于 leader reputation 和后续 round 的失败统计。
    pub fn generate_nil_block(
        &self,
        round: Round,
        proposer_election: Arc<dyn ProposerElection>,
    ) -> anyhow::Result<Block> {
        let hqc = self.ensure_highest_quorum_cert(round)?;
        let quorum_cert = hqc.as_ref().clone();
        let failed_authors = self.compute_failed_authors(
            round, // to include current round, as that is what failed
            quorum_cert.certified_block().round(),
            true,
            proposer_election,
        );
        Ok(Block::new_nil(round, quorum_cert, failed_authors))
    }

    pub fn can_propose_in_round(&self, round: Round) -> bool {
        *self.last_round_generated.lock() < round
    }

    pub fn is_proposal_under_backpressure(&self) -> bool {
        *self.proposal_under_backpressure.lock()
    }

    /// 生成新的提案 block。
    ///
    /// 返回 future 会在 `PayloadClient` 提供 payload 后完成。同一 round 最多只能生成一个提案，避免 proposer
    /// equivocation。`PayloadClient` 的错误会原样向上传播。
    ///
    /// 分支选择逻辑：
    /// 1. 从 block tree 取 one-chain 的最高 head；新提案必须扩展 HQC 以保持 optimistic responsiveness。
    /// 2. round 由调用方提供。
    /// 3. 如果给定 round 不大于计算出的 parent round，返回 old round 错误。
    pub async fn generate_proposal(
        &self,
        round: Round,
        proposer_election: Arc<dyn ProposerElection + Send + Sync>,
    ) -> anyhow::Result<BlockData> {
        let maybe_optqs_payload_pull_params = self.opt_qs_payload_param_provider.get_params();

        let hqc = self.ensure_highest_quorum_cert(round)?;

        let (validator_txns, payload, timestamp) = if hqc.certified_block().has_reconfiguration() {
            // reconfiguration 规则：reconfig block 提交前，后续只提空 block，并沿用父 block timestamp。
            (
                vec![],
                Payload::empty(self.quorum_store_enabled),
                hqc.certified_block().timestamp_usecs(),
            )
        } else {
            self.generate_proposal_inner(
                round,
                hqc.certified_block().id(),
                proposer_election.clone(),
                maybe_optqs_payload_pull_params,
            )
            .await?
        };

        let quorum_cert = hqc.as_ref().clone();
        let failed_authors = self.compute_failed_authors(
            round,
            quorum_cert.certified_block().round(),
            false,
            proposer_election,
        );

        let block = if self.vtxn_config.enabled() {
            BlockData::new_proposal_ext(
                validator_txns,
                payload,
                self.author,
                failed_authors,
                round,
                timestamp,
                quorum_cert,
            )
        } else {
            BlockData::new_proposal(
                payload,
                self.author,
                failed_authors,
                round,
                timestamp,
                quorum_cert,
            )
        };

        Ok(block)
    }

    async fn generate_proposal_inner(
        &self,
        round: Round,
        parent_id: HashValue,
        proposer_election: Arc<dyn ProposerElection + Send + Sync>,
        maybe_optqs_payload_pull_params: Option<OptQSPayloadPullParams>,
    ) -> anyhow::Result<(Vec<ValidatorTransaction>, Payload, u64)> {
        {
            let mut last_round_generated = self.last_round_generated.lock();
            if *last_round_generated < round {
                *last_round_generated = round;
            } else {
                bail!("Already proposed in the round {}", round);
            }
        }
        // 拉取 payload 期间必须持有带 payload 引用的 pending blocks；该向量保存被扩展分支上从 parent 到 root 的
        // 所有未提交祖先。
        let mut pending_blocks = self
            .block_store
            .path_from_commit_root(parent_id)
            .ok_or_else(|| format_err!("Parent block {} already pruned", parent_id))?;
        // root block 有交易时避免 txn manager long poll，让 leader 能优先把 commit proof 尽快发给其他节点。
        pending_blocks.push(self.block_store.commit_root());

        // 排除所有 pending 交易：包括 parent 到 root（两端都包含）的祖先 payload。
        let exclude_payload: Vec<_> = pending_blocks
            .iter()
            .flat_map(|block| block.payload())
            .collect();
        let payload_filter = PayloadFilter::from(&exclude_payload);

        let pending_ordering = self
            .block_store
            .path_from_ordered_root(parent_id)
            .ok_or_else(|| format_err!("Parent block {} already pruned", parent_id))?
            .iter()
            .any(|block| !block.payload().is_none_or(|txns| txns.is_empty()));

        // 同一分支中的提案 timestamp 保证递增，因为前驱 block 只有在本地时间超过其 timestamp 后才会进入 BlockStore。
        let timestamp = self.time_service.get_current_timestamp();

        let voting_power_ratio = proposer_election.get_voting_power_participation_ratio(round);

        let (
            max_block_txns,
            max_block_txns_after_filtering,
            max_txns_from_block_to_execute,
            block_gas_limit_override,
            proposal_delay,
        ) = self
            .calculate_max_block_sizes(voting_power_ratio, timestamp, round)
            .await;

        PROPOSER_MAX_BLOCK_TXNS_AFTER_FILTERING.observe(max_block_txns_after_filtering as f64);
        if let Some(max_to_execute) = max_txns_from_block_to_execute {
            PROPOSER_MAX_BLOCK_TXNS_TO_EXECUTE.observe(max_to_execute as f64);
        }

        PROPOSER_DELAY_PROPOSAL.observe(proposal_delay.as_secs_f64());
        if !proposal_delay.is_zero() {
            tokio::time::sleep(proposal_delay).await;
        }

        let max_pending_block_size = pending_blocks
            .iter()
            .map(|block| {
                block.payload().map_or(PayloadTxnsSize::zero(), |p| {
                    PayloadTxnsSize::new(p.len() as u64, p.size() as u64)
                })
            })
            .reduce(PayloadTxnsSize::maximum)
            .unwrap_or_default();
        // fill fraction 使用未被背压降低的原始上限计算，用于衡量 pending blocks 对正常容量的占用。
        let max_fill_fraction =
            (max_pending_block_size.count() as f32 / self.max_block_txns.count() as f32).max(
                max_pending_block_size.size_in_bytes() as f32
                    / self.max_block_txns.size_in_bytes() as f32,
            );
        PROPOSER_PENDING_BLOCKS_COUNT.set(pending_blocks.len() as i64);
        PROPOSER_PENDING_BLOCKS_FILL_FRACTION.set(max_fill_fraction as f64);

        let pending_validator_txn_hashes: HashSet<HashValue> = pending_blocks
            .iter()
            .filter_map(|block| block.validator_txns())
            .flatten()
            .map(ValidatorTransaction::hash)
            .collect();
        let validator_txn_filter =
            vtxn_pool::TransactionFilter::PendingTxnHashSet(pending_validator_txn_hashes);

        let (validator_txns, mut payload) = self
            .payload_client
            .pull_payload(
                PayloadPullParameters {
                    max_poll_time: self.quorum_store_poll_time.saturating_sub(proposal_delay),
                    max_txns: max_block_txns,
                    max_txns_after_filtering: max_block_txns_after_filtering,
                    soft_max_txns_after_filtering: max_txns_from_block_to_execute
                        .unwrap_or(max_block_txns_after_filtering),
                    max_inline_txns: self.max_inline_txns,
                    maybe_optqs_payload_pull_params,
                    user_txn_filter: payload_filter,
                    pending_ordering,
                    pending_uncommitted_blocks: pending_blocks.len(),
                    recent_max_fill_fraction: max_fill_fraction,
                    block_timestamp: timestamp,
                },
                validator_txn_filter,
            )
            .await
            .context("Fail to retrieve payload")?;

        if !payload.is_direct()
            && max_txns_from_block_to_execute.is_some()
            && max_txns_from_block_to_execute.is_some_and(|v| payload.len() as u64 > v)
        {
            payload = payload.transform_to_quorum_store_v2(
                max_txns_from_block_to_execute,
                block_gas_limit_override,
            );
        } else if block_gas_limit_override.is_some() {
            payload = payload.transform_to_quorum_store_v2(None, block_gas_limit_override);
        }
        Ok((validator_txns, payload, timestamp.as_micros() as u64))
    }

    pub async fn generate_opt_proposal(
        &self,
        epoch: u64,
        round: Round,
        parent: BlockInfo,
        grandparent_qc: QuorumCert,
        proposer_election: Arc<dyn ProposerElection + Send + Sync>,
    ) -> anyhow::Result<OptBlockData> {
        let maybe_optqs_payload_pull_params = self.opt_qs_payload_param_provider.get_params();

        let hqc = self.ensure_highest_quorum_cert(round)?;

        ensure!(
            hqc.certified_block().round() + 2 == round,
            "[OptProposal] Given round {} is not equal to hqc round {} + 2, should generate regular proposal instead of optimistic",
            round,
            hqc.certified_block().round()
        );

        let (validator_txns, payload, timestamp) = if hqc.certified_block().has_reconfiguration() {
            bail!("[OptProposal] HQC has reconfiguration!");
        } else {
            self.generate_proposal_inner(
                round,
                parent.id(),
                proposer_election,
                maybe_optqs_payload_pull_params,
            )
            .await?
        };

        let validator_txns = if self.vtxn_config.enabled() {
            validator_txns
        } else {
            vec![]
        };

        let block = OptBlockData::new(
            validator_txns,
            payload,
            self.author,
            epoch,
            round,
            timestamp,
            parent,
            grandparent_qc,
        );

        Ok(block)
    }

    async fn calculate_max_block_sizes(
        &self,
        voting_power_ratio: f64,
        timestamp: Duration,
        round: Round,
    ) -> (PayloadTxnsSize, u64, Option<u64>, Option<u64>, Duration) {
        let mut values_max_block_txns_after_filtering = vec![self.max_block_txns_after_filtering];
        let mut values_max_block = vec![self.max_block_txns];
        let mut values_proposal_delay = vec![Duration::ZERO];
        let mut block_gas_limit_override = None;

        let chain_health_backoff = self
            .chain_health_backoff_config
            .get_backoff(voting_power_ratio);
        if let Some(value) = chain_health_backoff {
            values_max_block_txns_after_filtering
                .push(value.max_sending_block_txns_after_filtering_override);
            values_max_block.push(
                self.max_block_txns
                    .compute_with_bytes(value.max_sending_block_bytes_override),
            );
            values_proposal_delay.push(Duration::from_millis(value.backoff_proposal_delay_ms));
            CHAIN_HEALTH_BACKOFF_TRIGGERED.observe(1.0);
        } else {
            CHAIN_HEALTH_BACKOFF_TRIGGERED.observe(0.0);
        }

        let pipeline_pending_latency = self.block_store.pipeline_pending_latency(timestamp);
        let pipeline_backpressure = self
            .pipeline_backpressure_config
            .get_backoff(pipeline_pending_latency);
        if let Some(value) = pipeline_backpressure {
            values_max_block_txns_after_filtering
                .push(value.max_sending_block_txns_after_filtering_override);
            values_max_block.push(
                self.max_block_txns
                    .compute_with_bytes(value.max_sending_block_bytes_override),
            );
            values_proposal_delay.push(Duration::from_millis(value.backpressure_proposal_delay_ms));
            PIPELINE_BACKPRESSURE_ON_PROPOSAL_TRIGGERED.observe(1.0);
        } else {
            PIPELINE_BACKPRESSURE_ON_PROPOSAL_TRIGGERED.observe(0.0);
        };

        let mut execution_backpressure_applied = false;
        if let Some(num_blocks_to_look_at) =
            self.pipeline_backpressure_config.num_blocks_to_look_at()
        {
            let (txn_limit, gas_limit) = self
                .pipeline_backpressure_config
                .get_execution_block_txn_and_gas_limit_backoff(
                    &self
                        .block_store
                        .get_recent_block_execution_times(num_blocks_to_look_at),
                    self.max_block_txns_after_filtering,
                    self.max_block_gas_limit,
                );
            if let Some(txn_limit) = txn_limit {
                values_max_block_txns_after_filtering.push(txn_limit);
                execution_backpressure_applied = true;
            }
            block_gas_limit_override = gas_limit;
            if gas_limit.is_some() {
                execution_backpressure_applied = true;
            }
        }
        EXECUTION_BACKPRESSURE_ON_PROPOSAL_TRIGGERED.observe(
            if execution_backpressure_applied {
                1.0
            } else {
                0.0
            },
        );

        let max_block_txns_after_filtering = values_max_block_txns_after_filtering
            .into_iter()
            .min()
            .expect("always initialized to at least one value");

        let max_block_size = values_max_block
            .into_iter()
            .reduce(PayloadTxnsSize::minimum)
            .expect("always initialized to at least one value");
        let proposal_delay = values_proposal_delay
            .into_iter()
            .max()
            .expect("always initialized to at least one value");

        let (max_block_txns_after_filtering, max_txns_from_block_to_execute) = if self
            .min_max_txns_in_block_after_filtering_from_backpressure
            > max_block_txns_after_filtering
        {
            (
                self.min_max_txns_in_block_after_filtering_from_backpressure,
                Some(max_block_txns_after_filtering),
            )
        } else {
            (max_block_txns_after_filtering, None)
        };

        warn!(
            pipeline_pending_latency = pipeline_pending_latency.as_millis(),
            proposal_delay_ms = proposal_delay.as_millis(),
            max_block_txns_after_filtering = max_block_txns_after_filtering,
            max_txns_from_block_to_execute =
                max_txns_from_block_to_execute.unwrap_or(max_block_txns_after_filtering),
            max_block_size = max_block_size,
            block_gas_limit_override =
                block_gas_limit_override.unwrap_or(self.max_block_gas_limit.unwrap_or(0)),
            is_pipeline_backpressure = pipeline_backpressure.is_some(),
            is_execution_backpressure = execution_backpressure_applied,
            is_chain_health_backoff = chain_health_backoff.is_some(),
            round = round,
            "Proposal generation backpressure details",
        );

        *self.proposal_under_backpressure.lock() = !proposal_delay.is_zero();

        (
            max_block_size,
            max_block_txns_after_filtering,
            max_txns_from_block_to_execute,
            block_gas_limit_override,
            proposal_delay,
        )
    }

    fn ensure_highest_quorum_cert(&self, round: Round) -> anyhow::Result<Arc<QuorumCert>> {
        let hqc = self.block_store.highest_quorum_cert();
        ensure!(
            hqc.certified_block().round() < round,
            "Given round {} is lower than hqc round {}",
            round,
            hqc.certified_block().round()
        );
        ensure!(
            !hqc.ends_epoch(),
            "The epoch has already ended,a proposal is not allowed to generated"
        );

        Ok(hqc)
    }

    /// 计算紧邻前序 round 中连续未产出成功 block 的 proposer 列表。
    ///
    /// `include_cur_round` 用于 NIL block 场景，把当前失败 round 也纳入记录。结果最多保留配置的失败作者数量。
    pub fn compute_failed_authors(
        &self,
        round: Round,
        previous_round: Round,
        include_cur_round: bool,
        proposer_election: Arc<dyn ProposerElection>,
    ) -> Vec<(Round, Author)> {
        let end_round = round + u64::from(include_cur_round);
        let mut failed_authors = Vec::new();
        let start = std::cmp::max(
            previous_round + 1,
            end_round.saturating_sub(self.max_failed_authors_to_store as u64),
        );
        for i in start..end_round {
            failed_authors.push((i, proposer_election.get_valid_proposer(i)));
        }

        failed_authors
    }
}
