// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters,
    pending_votes::{PendingVotes, VoteReceptionResult, VoteStatus},
    util::time_service::{SendTask, TimeService},
};
use aptos_consensus_types::{
    common::Round,
    round_timeout::{RoundTimeout, RoundTimeoutReason},
    sync_info::SyncInfo,
    timeout_2chain::TwoChainTimeoutWithPartialSignatures,
    vote::Vote,
};
use aptos_crypto::HashValue;
use aptos_logger::{prelude::*, Schema};
use aptos_types::validator_verifier::ValidatorVerifier;
use futures::future::AbortHandle;
use serde::Serialize;
use std::{fmt, sync::Arc, time::Duration};

/// 启动新 round 的原因，仅用于监控和调试。
#[derive(Serialize, Debug, PartialEq, Eq, Clone)]
pub enum NewRoundReason {
    QCReady,
    Timeout(RoundTimeoutReason),
}

impl fmt::Display for NewRoundReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            NewRoundReason::QCReady => write!(f, "QCReady"),
            NewRoundReason::Timeout(_) => write!(f, "TCReady"),
        }
    }
}

/// `RoundState` 产生的 `NewRoundEvent` 保证 round 单调递增。
///
/// 事件会被共识主循环消费，可能触发本地提案或允许处理之前因 round 不匹配而不能投票的 proposal。
/// `timeout` 字段用于调试和测试，不是共识安全证明的一部分。
#[derive(Debug)]
pub struct NewRoundEvent {
    pub round: Round,
    pub reason: NewRoundReason,
    pub timeout: Duration,
    pub prev_round_votes: Vec<(HashValue, VoteStatus)>,
    pub prev_round_timeout_votes: Option<TwoChainTimeoutWithPartialSignatures>,
}

impl fmt::Display for NewRoundEvent {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "NewRoundEvent: [round: {}, reason: {}, timeout: {:?}]",
            self.round, self.reason, self.timeout,
        )
    }
}

/// 根据当前 round 与最高 ordered round 的距离计算本轮超时时长。
pub trait RoundTimeInterval: Send + Sync + 'static {
    /// 用“最高 ordered round 之后的 round 索引”计算当前 round 的时长。
    ///
    /// 索引从 0 开始：如果 round `r` 是能够形成 ordered block 的最高 round，
    /// 那么 `r + 1` 的索引为 0。genesis 不遵循普通的 3-chain commit 规则，
    /// 因此 round 1 的索引也为 0。例如最高 ordered round 是 3，表示最高可排序
    /// block round 是 5，则计算 round 6 时索引为 0。
    fn get_round_duration(&self, round_index_after_ordered_qc: usize) -> Duration;
}

/// 指数增长的 round 超时间隔。
///
/// 基本公式为 `base * mul^power`，其中 `power` 由距离最高 ordered round 的
/// round 数决定，并被 `max_exponent` 截断。
#[derive(Clone)]
pub struct ExponentialTimeInterval {
    // 成功形成 quorum ordering 后的初始超时时长。
    base_ms: u64,
    // 每次增长超时时长的倍率。
    exponent_base: f64,
    // 最大超时时长不超过 `base * mul^max_pow`。从协议假设看，这相当于在已知最大
    // 消息延迟为 max_interval 时依赖同步性；也可理解为满足部分同步模型中
    // 未知 delta 但 delta <= max_interval 的配置。
    max_exponent: usize,
}

impl ExponentialTimeInterval {
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn fixed(duration: Duration) -> Self {
        Self::new(duration, 1.0, 0)
    }

    pub fn new(base: Duration, exponent_base: f64, max_exponent: usize) -> Self {
        assert!(
            max_exponent < 32,
            "max_exponent for RoundStateTimeInterval should be <32"
        );
        assert!(
            exponent_base.powf(max_exponent as f64).ceil() < f64::from(u32::MAX),
            "Maximum interval multiplier should be less then u32::Max"
        );
        ExponentialTimeInterval {
            base_ms: base.as_millis() as u64, // 合理的毫秒级 timeout 都能放入 u64。
            exponent_base,
            max_exponent,
        }
    }
}

impl RoundTimeInterval for ExponentialTimeInterval {
    fn get_round_duration(&self, round_index_after_ordered_qc: usize) -> Duration {
        let pow = round_index_after_ordered_qc.min(self.max_exponent) as u32;
        let base_multiplier = self.exponent_base.powf(f64::from(pow));
        let duration_ms = ((self.base_ms as f64) * base_multiplier).ceil() as u64;
        Duration::from_millis(duration_ms)
    }
}

/// `RoundState` 保存本地当前 round 的投票、timeout 和定时器状态。
///
/// 收到更新的证书后它只负责单调推进 round，并重置本地 timeout；是否为 proposal 投票
/// 仍由 round manager 结合 safety rules 决定。
///
/// round `r` 在以下情况下开始：
/// * 存在 round `r-1` 的 QC；
/// * 存在 round `r-1` 的 TC。
///
/// round 间隔由 `RoundTimeInterval` 计算，取决于当前 round 距离最高 ordered round
/// 的距离；距离越远，timeout 按指数方式增长。每次进入新 round 都会设置本地 timeout，
/// timeout 到期后发送本地 timeout 事件，并继续重设直到进入更新的 round。
pub struct RoundState {
    // 根据距离上次 ordering 的未排序 round 数计算当前 round 的超时时长。
    time_interval: Box<dyn RoundTimeInterval>,
    // 调用方告知的最高 ordered round。调用方可能故意不报告某些 ordered round
    // （例如 NIL block），因此这里的值可能落后于 block tree。
    highest_ordered_round: Round,
    // 当前 round 等于 `max{highest_qc, highest_tc} + 1`。
    current_round: Round,
    // 下一次本地 timeout 事件的 deadline。进入新 round 或上一个 deadline 到期时重置。
    // 表示为自 UNIX_EPOCH 起的 Duration。
    current_round_deadline: Duration,
    // 定时器服务。
    time_service: Arc<dyn TimeService>,
    // 向订阅者（例如 SMR 主循环）发送本地 timeout 事件。
    timeout_sender: aptos_channels::Sender<Round>,
    // 当前 round 收到的 vote/timeout vote。
    pending_votes: PendingVotes,
    // 本地在当前 round 已发送的 vote。
    vote_sent: Option<Vote>,
    // 本地在当前 round 已发送的 timeout。
    timeout_sent: Option<RoundTimeout>,
    // 进入新 round 时用于取消旧 timeout task 的句柄。
    abort_handle: Option<AbortHandle>,
}

#[derive(Default, Schema)]
pub struct RoundStateLogSchema<'a> {
    round: Option<Round>,
    highest_ordered_round: Option<Round>,
    #[schema(display)]
    pending_votes: Option<&'a PendingVotes>,
    #[schema(display)]
    self_vote: Option<&'a Vote>,
}

impl<'a> RoundStateLogSchema<'a> {
    pub fn new(state: &'a RoundState) -> Self {
        Self {
            round: Some(state.current_round),
            highest_ordered_round: Some(state.highest_ordered_round),
            pending_votes: Some(&state.pending_votes),
            self_vote: state.vote_sent.as_ref(),
        }
    }
}

impl RoundState {
    pub fn new(
        time_interval: Box<dyn RoundTimeInterval>,
        time_service: Arc<dyn TimeService>,
        timeout_sender: aptos_channels::Sender<Round>,
    ) -> Self {
        // counters 是惰性初始化的；如果某些条件从未发生，Prometheus 中不会出现对应序列。
        // 调用 `get()` 强制创建指标。
        counters::QC_ROUNDS_COUNT.get();
        counters::TIMEOUT_ROUNDS_COUNT.get();
        counters::TIMEOUT_COUNT.get();

        let pending_votes = PendingVotes::new();
        Self {
            time_interval,
            highest_ordered_round: 0,
            current_round: 0,
            current_round_deadline: time_service.get_current_timestamp(),
            time_service,
            timeout_sender,
            pending_votes,
            vote_sent: None,
            timeout_sent: None,
            abort_handle: None,
        }
    }

    /// 返回本地是否已经为当前 round 发送过 timeout 相关投票。
    pub fn is_timeout_sent(&self) -> bool {
        self.vote_sent.as_ref().is_some_and(|v| v.is_timeout()) || self.timeout_sent.is_some()
    }

    /// 返回当前 round。
    pub fn current_round(&self) -> Round {
        self.current_round
    }

    /// 返回当前 round 的本地 timeout deadline。
    pub fn current_round_deadline(&self) -> Duration {
        self.current_round_deadline
    }

    /// 如果本地 timeout 属于当前 round，则重置 timeout 并返回 true；否则忽略。
    pub fn process_local_timeout(&mut self, round: Round) -> bool {
        if round != self.current_round {
            return false;
        }
        warn!(round = round, "Local timeout");
        counters::TIMEOUT_COUNT.inc();
        self.setup_timeout(1);
        true
    }

    /// 用可能更新的 QC、TC 和最高 ordered round 通知 `RoundState`。
    ///
    /// 调用方不一定能提供所有值；`SyncInfo` 中缺失的部分不会让 round 回退。
    pub fn process_certificates(
        &mut self,
        sync_info: SyncInfo,
        verifier: &ValidatorVerifier,
    ) -> Option<NewRoundEvent> {
        if sync_info.highest_ordered_round() > self.highest_ordered_round {
            self.highest_ordered_round = sync_info.highest_ordered_round();
        }
        let new_round = sync_info.highest_round() + 1;
        if new_round > self.current_round {
            let (prev_round_votes, prev_round_timeout_votes) = self.pending_votes.drain_votes();

            // 开始新 round：清空上一轮聚合状态和本地投票记录，并重置 timeout。
            self.current_round = new_round;
            self.pending_votes = PendingVotes::new();
            self.vote_sent = None;
            self.timeout_sent = None;
            let timeout = self.setup_timeout(1);

            let (prev_round_timeout_votes, prev_round_timeout_reason) = prev_round_timeout_votes
                .map(|votes| votes.unpack_aggregate(verifier))
                .unzip();

            // 如果 `QC.round + 1 == new_round`，说明由 QC 推进；否则由 TC 推进。
            let new_round_reason = if sync_info.highest_certified_round() + 1 == new_round {
                NewRoundReason::QCReady
            } else {
                let prev_round_timeout_reason =
                    prev_round_timeout_reason.unwrap_or(RoundTimeoutReason::Unknown);
                NewRoundReason::Timeout(prev_round_timeout_reason)
            };

            let new_round_event = NewRoundEvent {
                round: self.current_round,
                reason: new_round_reason,
                timeout,
                prev_round_votes,
                prev_round_timeout_votes,
            };
            info!(round = new_round, reason = %new_round_event.reason, timeout_ms = new_round_event.timeout.as_millis() as u64, "new_round");
            return Some(new_round_event);
        }
        None
    }

    pub fn insert_vote(
        &mut self,
        vote: &Vote,
        validator_verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        if vote.vote_data().proposed().round() == self.current_round {
            self.pending_votes.insert_vote(vote, validator_verifier)
        } else {
            VoteReceptionResult::UnexpectedRound(
                vote.vote_data().proposed().round(),
                self.current_round,
            )
        }
    }

    pub fn insert_round_timeout(
        &mut self,
        timeout: &RoundTimeout,
        verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        if timeout.round() == self.current_round {
            self.pending_votes.insert_round_timeout(timeout, verifier)
        } else {
            VoteReceptionResult::UnexpectedRound(timeout.round(), self.current_round)
        }
    }

    pub fn record_vote(&mut self, vote: Vote) {
        if vote.vote_data().proposed().round() == self.current_round {
            self.vote_sent = Some(vote);
        }
    }

    pub fn record_round_timeout(&mut self, timeout: RoundTimeout) {
        if timeout.round() == self.current_round {
            self.timeout_sent = Some(timeout)
        }
    }

    pub fn vote_sent(&self) -> Option<Vote> {
        self.vote_sent.clone()
    }

    pub fn timeout_sent(&self) -> Option<RoundTimeout> {
        self.timeout_sent.clone()
    }

    /// 设置 timeout task，并返回当前 timeout 时长。
    fn setup_timeout(&mut self, multiplier: u32) -> Duration {
        let timeout_sender = self.timeout_sender.clone();
        let timeout = self.setup_deadline(multiplier);
        trace!(
            "Scheduling timeout of {} ms for round {}",
            timeout.as_millis(),
            self.current_round
        );
        let abort_handle = self
            .time_service
            .run_after(timeout, SendTask::make(timeout_sender, self.current_round));
        if let Some(handle) = self.abort_handle.replace(abort_handle) {
            handle.abort();
        }
        timeout
    }

    /// 设置当前 round 的 deadline，并返回本轮 timeout 时长。
    fn setup_deadline(&mut self, multiplier: u32) -> Duration {
        let round_index_after_ordered_round = {
            if self.highest_ordered_round == 0 {
                // Genesis 不需要普通 3-chain commit 规则，因此索引从 genesis 后一轮开始。
                self.current_round - 1
            } else if self.current_round < self.highest_ordered_round + 3 {
                0
            } else {
                self.current_round - self.highest_ordered_round - 3
            }
        } as usize;
        let timeout = self
            .time_interval
            .get_round_duration(round_index_after_ordered_round)
            * multiplier;
        let now = self.time_service.get_current_timestamp();
        debug!(
            round = self.current_round,
            "{:?} passed since the previous deadline.",
            now.checked_sub(self.current_round_deadline)
                .map_or_else(|| "0 ms".to_string(), |v| format!("{:?}", v))
        );
        debug!(
            round = self.current_round,
            "Set round deadline to {:?} from now", timeout
        );
        self.current_round_deadline = now + timeout;
        timeout
    }
}
