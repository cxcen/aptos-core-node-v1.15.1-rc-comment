// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters::{
        CHAIN_HEALTH_PARTICIPATING_NUM_VALIDATORS, CHAIN_HEALTH_PARTICIPATING_VOTING_POWER,
        CHAIN_HEALTH_REPUTATION_PARTICIPATING_VOTING_POWER_FRACTION,
        CHAIN_HEALTH_TOTAL_NUM_VALIDATORS, CHAIN_HEALTH_TOTAL_VOTING_POWER,
        CHAIN_HEALTH_WINDOW_SIZES, COMMITTED_PROPOSALS_IN_WINDOW, COMMITTED_VOTES_IN_WINDOW,
        CONSENSUS_PARTICIPATION_STATUS, FAILED_PROPOSALS_IN_WINDOW,
        LEADER_REPUTATION_ROUND_HISTORY_SIZE,
    },
    liveness::proposer_election::{choose_index, ProposerElection},
};
use anyhow::{ensure, Result};
use aptos_bitvec::BitVec;
use aptos_consensus_types::common::{Author, Round};
use aptos_crypto::HashValue;
use aptos_infallible::{Mutex, MutexGuard};
use aptos_logger::prelude::*;
use aptos_storage_interface::DbReader;
use aptos_types::{
    account_config::NewBlockEvent, epoch_change::EpochChangeProof, epoch_state::EpochState,
};
use std::{
    cmp::max,
    collections::{HashMap, HashSet},
    convert::TryFrom,
    sync::Arc,
};

pub type VotingPowerRatio = f64;

/// 查询已提交 `NewBlockEvent` 的接口。
pub trait MetadataBackend: Send + Sync {
    /// 返回连续的 `NewBlockEvent` 窗口。窗口最新端位于 `target_round` 或最新提交事件；
    /// 历史不足时返回所有可用事件。
    fn get_block_metadata(
        &self,
        target_epoch: u64,
        target_round: Round,
    ) -> (Vec<NewBlockEvent>, HashValue);
}

#[derive(Debug, Clone)]
pub struct VersionedNewBlockEvent {
    /// 已反序列化的 `NewBlockEvent`。
    pub event: NewBlockEvent,
    /// 该事件所在交易版本。
    pub version: u64,
}

pub struct AptosDBBackend {
    window_size: usize,
    seek_len: usize,
    aptos_db: Arc<dyn DbReader>,
    db_result: Mutex<Option<(Vec<VersionedNewBlockEvent>, u64, bool)>>,
}

impl AptosDBBackend {
    pub fn new(window_size: usize, seek_len: usize, aptos_db: Arc<dyn DbReader>) -> Self {
        Self {
            window_size,
            seek_len,
            aptos_db,
            db_result: Mutex::new(None),
        }
    }

    fn refresh_db_result(
        &self,
        locked: &mut MutexGuard<'_, Option<(Vec<VersionedNewBlockEvent>, u64, bool)>>,
        latest_db_version: u64,
    ) -> Result<(Vec<VersionedNewBlockEvent>, u64, bool)> {
        // 假设目标 round 距离最新提交不太远，因此一次读取 window + seek_len 即可覆盖。
        let limit = self.window_size + self.seek_len;

        let events = self.aptos_db.get_latest_block_events(limit)?;

        let max_returned_version = events.first().map_or(0, |first| first.transaction_version);

        let new_block_events = events
            .into_iter()
            .map(|event| {
                Ok(VersionedNewBlockEvent {
                    event: bcs::from_bytes::<NewBlockEvent>(event.event.event_data())?,
                    version: event.transaction_version,
                })
            })
            .collect::<Result<Vec<VersionedNewBlockEvent>, bcs::Error>>()?;

        let hit_end = new_block_events.len() < limit;

        let result = (
            new_block_events,
            std::cmp::max(latest_db_version, max_returned_version),
            hit_end,
        );
        **locked = Some(result.clone());
        Ok(result)
    }

    fn get_from_db_result(
        &self,
        target_epoch: u64,
        target_round: Round,
        events: &Vec<VersionedNewBlockEvent>,
        hit_end: bool,
    ) -> (Vec<NewBlockEvent>, HashValue) {
        // round == 0 时不告警，因为此时无法确认是否拥有前一 epoch 的完整事件。
        // 如果确有问题，下一 round 会记录。
        if target_round != 0 {
            let has_larger = events.first().is_some_and(|e| {
                (e.event.epoch(), e.event.round()) >= (target_epoch, target_round)
            });
            if !has_larger {
                // 这是异常但不是致命错误：连续大量失败且没有更新的成功块时，可能只会降低
                // proposer 选择质量。
                warn!(
                    "Local history is too old, asking for {} epoch and {} round, and latest from db is {} epoch and {} round! Elected proposers are unlikely to match!!",
                    target_epoch, target_round, events.first().map_or(0, |e| e.event.epoch()), events.first().map_or(0, |e| e.event.round()))
            }
        }

        let mut max_version = 0;
        let mut result = vec![];
        for event in events {
            if (event.event.epoch(), event.event.round()) <= (target_epoch, target_round)
                && result.len() < self.window_size
            {
                max_version = std::cmp::max(max_version, event.version);
                result.push(event.event.clone());
            }
        }

        if result.len() < self.window_size && !hit_end {
            error!(
                "We are not fetching far enough in history, we filtered from {} to {}, but asked for {}. Target ({}, {}), received from {:?} to {:?}.",
                events.len(),
                result.len(),
                self.window_size,
                target_epoch,
                target_round,
                events.last().map_or((0, 0), |e| (e.event.epoch(), e.event.round())),
                events.first().map_or((0, 0), |e| (e.event.epoch(), e.event.round())),
            );
        }

        if result.is_empty() {
            warn!("No events in the requested window could be found");
            (result, HashValue::zero())
        } else {
            let root_hash = self
                .aptos_db
                .get_accumulator_root_hash(max_version)
                .unwrap_or_else(|_| {
                    error!(
                        "We couldn't fetch accumulator hash for the {} version, for {} epoch, {} round",
                        max_version, target_epoch, target_round,
                    );
                    HashValue::zero()
                });
            (result, root_hash)
        }
    }
}

impl MetadataBackend for AptosDBBackend {
    // 假设调用方传入的 `target_round` 单调递增。
    fn get_block_metadata(
        &self,
        target_epoch: u64,
        target_round: Round,
    ) -> (Vec<NewBlockEvent>, HashValue) {
        let mut locked = self.db_result.lock();
        let latest_db_version = self.aptos_db.get_latest_ledger_info_version().unwrap_or(0);
        // 惰性初始化 DB 结果缓存。
        if locked.is_none() {
            if let Err(e) = self.refresh_db_result(&mut locked, latest_db_version) {
                warn!(
                    error = ?e, "[leader reputation] Fail to initialize db result",
                );
                return (vec![], HashValue::zero());
            }
        }
        let (events, version, hit_end) = {
            // 前面已确保 `locked` 是 Some。
            #[allow(clippy::unwrap_used)]
            let result = locked.as_ref().unwrap();
            (&result.0, result.1, result.2)
        };

        let has_larger = events
            .first()
            .is_some_and(|e| (e.event.epoch(), e.event.round()) >= (target_epoch, target_round));
        // 如果更新的 DB 版本可能改变窗口结果，则刷新缓存。
        if !has_larger && version < latest_db_version {
            let fresh_db_result = self.refresh_db_result(&mut locked, latest_db_version);
            match fresh_db_result {
                Ok((events, _version, hit_end)) => {
                    self.get_from_db_result(target_epoch, target_round, &events, hit_end)
                },
                Err(e) => {
                    // 请求的事件被裁剪，或历史从未补齐时会失败。
                    warn!(
                        error = ?e, "[leader reputation] Fail to refresh window",
                    );
                    (vec![], HashValue::zero())
                },
            }
        } else {
            self.get_from_db_result(target_epoch, target_round, events, hit_end)
        }
    }
}

/// 根据历史表现计算 proposer 权重的接口。
pub trait ReputationHeuristic: Send + Sync {
    /// 基于历史返回所有候选者的权重。
    fn get_weights(
        &self,
        epoch: u64,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
    ) -> Vec<u64>;
}

pub struct NewBlockEventAggregation {
    // 窗口大小按成功块数量计，而不是按 round 数计。因此失败越多，同一窗口覆盖的
    // round 范围可能越长。
    voter_window_size: usize,
    proposer_window_size: usize,
    reputation_window_from_stale_end: bool,
}

impl NewBlockEventAggregation {
    pub fn new(
        voter_window_size: usize,
        proposer_window_size: usize,
        reputation_window_from_stale_end: bool,
    ) -> Self {
        Self {
            voter_window_size,
            proposer_window_size,
            reputation_window_from_stale_end,
        }
    }

    pub fn bitvec_to_voters<'a>(
        validators: &'a [Author],
        bitvec: &BitVec,
    ) -> Result<Vec<&'a Author>, String> {
        if BitVec::required_buckets(validators.len() as u16) != bitvec.num_buckets() {
            return Err(format!(
                "bitvec bucket {} does not match validators len {}",
                bitvec.num_buckets(),
                validators.len()
            ));
        }

        Ok(validators
            .iter()
            .enumerate()
            .filter_map(|(index, validator)| {
                if bitvec.is_set(index as u16) {
                    Some(validator)
                } else {
                    None
                }
            })
            .collect())
    }

    pub fn indices_to_validators<'a>(
        validators: &'a [Author],
        indices: &[u64],
    ) -> Result<Vec<&'a Author>, String> {
        indices
            .iter()
            .map(|index| {
                usize::try_from(*index)
                    .map_err(|_err| format!("index {} out of bounds", index))
                    .and_then(|index| {
                        validators.get(index).ok_or_else(|| {
                            format!(
                                "index {} is larger than number of validators {}",
                                index,
                                validators.len()
                            )
                        })
                    })
            })
            .collect()
    }

    fn history_iter<'a>(
        history: &'a [NewBlockEvent],
        epoch_to_candidates: &'a HashMap<u64, Vec<Author>>,
        window_size: usize,
        from_stale_end: bool,
    ) -> impl Iterator<Item = &'a NewBlockEvent> {
        let sub_history = if from_stale_end {
            let start = if history.len() > window_size {
                history.len() - window_size
            } else {
                0
            };

            &history[start..]
        } else {
            if let (Some(first), Some(last)) = (history.first(), history.last()) {
                assert!((first.epoch(), first.round()) >= (last.epoch(), last.round()));
            }
            let end = if history.len() > window_size {
                window_size
            } else {
                history.len()
            };

            &history[..end]
        };
        sub_history
            .iter()
            .filter(move |&meta| epoch_to_candidates.contains_key(&meta.epoch()))
    }

    pub fn get_aggregated_metrics(
        &self,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
        author: &Author,
    ) -> (
        HashMap<Author, u32>,
        HashMap<Author, u32>,
        HashMap<Author, u32>,
    ) {
        let votes = self.count_votes(epoch_to_candidates, history);
        let proposals = self.count_proposals(epoch_to_candidates, history);
        let failed_proposals = self.count_failed_proposals(epoch_to_candidates, history);

        COMMITTED_PROPOSALS_IN_WINDOW.set(*proposals.get(author).unwrap_or(&0) as i64);
        FAILED_PROPOSALS_IN_WINDOW.set(*failed_proposals.get(author).unwrap_or(&0) as i64);
        COMMITTED_VOTES_IN_WINDOW.set(*votes.get(author).unwrap_or(&0) as i64);

        LEADER_REPUTATION_ROUND_HISTORY_SIZE.set(
            proposals.values().sum::<u32>() as i64 + failed_proposals.values().sum::<u32>() as i64,
        );

        (votes, proposals, failed_proposals)
    }

    pub fn count_votes(
        &self,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
    ) -> HashMap<Author, u32> {
        Self::count_votes_custom(
            epoch_to_candidates,
            history,
            self.voter_window_size,
            self.reputation_window_from_stale_end,
        )
    }

    pub fn count_votes_custom(
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
        window_size: usize,
        from_stale_end: bool,
    ) -> HashMap<Author, u32> {
        Self::history_iter(history, epoch_to_candidates, window_size, from_stale_end).fold(
            HashMap::new(),
            |mut map, meta| {
                match Self::bitvec_to_voters(
                    &epoch_to_candidates[&meta.epoch()],
                    &meta.previous_block_votes_bitvec().clone().into(),
                ) {
                    Ok(voters) => {
                        for &voter in voters {
                            let count = map.entry(voter).or_insert(0);
                            *count += 1;
                        }
                    },
                    Err(msg) => {
                        error!(
                            "Voter conversion from bitmap failed at epoch {}, round {}: {}",
                            meta.epoch(),
                            meta.round(),
                            msg
                        )
                    },
                }
                map
            },
        )
    }

    pub fn count_proposals(
        &self,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
    ) -> HashMap<Author, u32> {
        Self::count_proposals_custom(
            epoch_to_candidates,
            history,
            self.proposer_window_size,
            self.reputation_window_from_stale_end,
        )
    }

    pub fn count_proposals_custom(
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
        window_size: usize,
        from_stale_end: bool,
    ) -> HashMap<Author, u32> {
        Self::history_iter(history, epoch_to_candidates, window_size, from_stale_end).fold(
            HashMap::new(),
            |mut map, meta| {
                let count = map.entry(meta.proposer()).or_insert(0);
                *count += 1;
                map
            },
        )
    }

    pub fn count_failed_proposals(
        &self,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
    ) -> HashMap<Author, u32> {
        Self::history_iter(
            history,
            epoch_to_candidates,
            self.proposer_window_size,
            self.reputation_window_from_stale_end,
        )
        .fold(HashMap::new(), |mut map, meta| {
            match Self::indices_to_validators(
                &epoch_to_candidates[&meta.epoch()],
                meta.failed_proposer_indices(),
            ) {
                Ok(failed_proposers) => {
                    for &failed_proposer in failed_proposers {
                        let count = map.entry(failed_proposer).or_insert(0);
                        *count += 1;
                    }
                },
                Err(msg) => {
                    error!(
                        "Failed proposer conversion from indices failed at epoch {}, round {}: {}",
                        meta.epoch(),
                        meta.round(),
                        msg
                    )
                },
            }
            map
        })
    }
}

/// 根据成功 proposal、失败 proposal 和投票历史计算节点声誉的启发式策略。
///
/// leader reputation 主要用于提升网络吞吐，同时也要与 staking rewards 逻辑保持
/// 足够公平。它只影响未来 proposer 权重，不改变已有 round 的安全判断。
///
/// 逻辑：
/// * 如果 proposer 窗口内失败率严格高于阈值，使用 `failed_weight`（默认 1）；
/// * 否则，如果节点没有 proposal 机会且没有成功投票，使用 `inactive_weight`（默认 10）；
/// * 其他情况使用 `active_weight`（默认 100）。
///
/// 失败 round 对网络影响最大，因此当某节点作为 leader 多次失败时，应降低其被选中概率。
/// 阈值用于避免因单次瞬时网络问题或后续 leader 恶意行为而过度惩罚。通常一个节点在窗口内
/// 约有 `proposer_window_size / num_validators` 次 leader 机会，因此单次失败或少数后继
/// leader 恶意不足以排除该节点；但如果节点此前没有任何成功记录，单次失败也会触发降权。
/// 阈值通常位于：
/// * 10%：更激进，10 次 proposal 中 1 次失败即可排除；
/// * 33%：更保守，每 2 次成功对应 1 次失败才降权，仍能显著减少失败 round。
pub struct ProposerAndVoterHeuristic {
    author: Author,
    active_weight: u64,
    inactive_weight: u64,
    failed_weight: u64,
    failure_threshold_percent: u32,
    aggregation: NewBlockEventAggregation,
}

impl ProposerAndVoterHeuristic {
    pub fn new(
        author: Author,
        active_weight: u64,
        inactive_weight: u64,
        failed_weight: u64,
        failure_threshold_percent: u32,
        voter_window_size: usize,
        proposer_window_size: usize,
        reputation_window_from_stale_end: bool,
    ) -> Self {
        Self {
            author,
            active_weight,
            inactive_weight,
            failed_weight,
            failure_threshold_percent,
            aggregation: NewBlockEventAggregation::new(
                voter_window_size,
                proposer_window_size,
                reputation_window_from_stale_end,
            ),
        }
    }
}

impl ReputationHeuristic for ProposerAndVoterHeuristic {
    fn get_weights(
        &self,
        epoch: u64,
        epoch_to_candidates: &HashMap<u64, Vec<Author>>,
        history: &[NewBlockEvent],
    ) -> Vec<u64> {
        assert!(epoch_to_candidates.contains_key(&epoch));

        let (votes, proposals, failed_proposals) =
            self.aggregation
                .get_aggregated_metrics(epoch_to_candidates, history, &self.author);

        epoch_to_candidates[&epoch]
            .iter()
            .map(|author| {
                let cur_votes = *votes.get(author).unwrap_or(&0);
                let cur_proposals = *proposals.get(author).unwrap_or(&0);
                let cur_failed_proposals = *failed_proposals.get(author).unwrap_or(&0);

                if cur_failed_proposals * 100
                    > (cur_proposals + cur_failed_proposals) * self.failure_threshold_percent
                {
                    self.failed_weight
                } else if cur_proposals > 0 || cur_votes > 0 {
                    self.active_weight
                } else {
                    self.inactive_weight
                }
            })
            .collect()
    }
}

/// 基于已提交历史的 proposer election 实现。
///
/// 它把选择概率偏向近期表现更稳定的 leader，以提升性能；所有诚实节点必须基于同一
/// committed history 得到一致结果。
pub struct LeaderReputation {
    epoch: u64,
    epoch_to_proposers: HashMap<u64, Vec<Author>>,
    voting_powers: Vec<u64>,
    backend: Arc<dyn MetadataBackend>,
    heuristic: Box<dyn ReputationHeuristic>,
    exclude_round: u64,
    use_root_hash: bool,
    window_for_chain_health: usize,
}

impl LeaderReputation {
    pub fn new(
        epoch: u64,
        epoch_to_proposers: HashMap<u64, Vec<Author>>,
        voting_powers: Vec<u64>,
        backend: Arc<dyn MetadataBackend>,
        heuristic: Box<dyn ReputationHeuristic>,
        exclude_round: u64,
        use_root_hash: bool,
        window_for_chain_health: usize,
    ) -> Self {
        assert!(epoch_to_proposers.contains_key(&epoch));
        assert_eq!(epoch_to_proposers[&epoch].len(), voting_powers.len());

        Self {
            epoch,
            epoch_to_proposers,
            voting_powers,
            backend,
            heuristic,
            exclude_round,
            use_root_hash,
            window_for_chain_health,
        }
    }

    // 计算链健康指标：
    // - 返回 `window_for_chain_health` 内参与的 voting power 比例；
    // - 更新不同窗口大小对应的指标。
    fn compute_chain_health_and_add_metrics(
        &self,
        history: &[NewBlockEvent],
        round: Round,
    ) -> VotingPowerRatio {
        let candidates = self
            .epoch_to_proposers
            .get(&self.epoch)
            .expect("Epoch should always map to proposers");
        // total voting power 是 u128，指标使用 f64 表示比例。
        let total_voting_power = self.voting_powers.iter().map(|v| *v as f64).sum();
        CHAIN_HEALTH_TOTAL_VOTING_POWER.set(total_voting_power);
        CHAIN_HEALTH_TOTAL_NUM_VALIDATORS.set(candidates.len() as i64);

        let mut result = None;

        for (counter_index, participants_window_size) in
            CHAIN_HEALTH_WINDOW_SIZES.iter().enumerate()
        {
            let chosen = self.window_for_chain_health == *participants_window_size;
            let sample_fraction = participants_window_size / 10;
            // 对较长窗口做抽样，避免指标维度和计算成本过高。
            if chosen || sample_fraction <= 1 || (round % sample_fraction as u64) == 1 {
                let participants: HashSet<_> = NewBlockEventAggregation::count_votes_custom(
                    &self.epoch_to_proposers,
                    history,
                    *participants_window_size,
                    false,
                )
                .into_keys()
                .chain(
                    NewBlockEventAggregation::count_proposals_custom(
                        &self.epoch_to_proposers,
                        history,
                        *participants_window_size,
                        false,
                    )
                    .into_keys(),
                )
                .collect();

                let participating_voting_power = candidates
                    .iter()
                    .zip(self.voting_powers.iter())
                    .filter(|(c, _vp)| participants.contains(c))
                    .map(|(_c, vp)| *vp as f64)
                    .sum();

                if counter_index == max(CHAIN_HEALTH_WINDOW_SIZES.len() - 2, 0) {
                    // 该指标只对一个窗口值输出；当前默认窗口为 100。
                    candidates.iter().for_each(|author| {
                        if participants.contains(author) {
                            CONSENSUS_PARTICIPATION_STATUS
                                .with_label_values(&[&author.to_hex()])
                                .set(1_i64)
                        } else {
                            CONSENSUS_PARTICIPATION_STATUS
                                .with_label_values(&[&author.to_hex()])
                                .set(0_i64)
                        }
                    });
                }

                CHAIN_HEALTH_PARTICIPATING_VOTING_POWER[counter_index]
                    .set(participating_voting_power);
                CHAIN_HEALTH_PARTICIPATING_NUM_VALIDATORS[counter_index]
                    .set(participants.len() as i64);

                if chosen {
                    // 链刚启动且历史不足时，不把链判定为不健康。
                    let voting_power_participation_ratio: VotingPowerRatio =
                        if history.len() < *participants_window_size && self.epoch <= 2 {
                            1.0
                        } else if total_voting_power >= 1.0 {
                            participating_voting_power / total_voting_power
                        } else {
                            error!(
                                "Total voting power is {}, should never happen",
                                total_voting_power
                            );
                            1.0
                        };
                    CHAIN_HEALTH_REPUTATION_PARTICIPATING_VOTING_POWER_FRACTION
                        .set(voting_power_participation_ratio);
                    result = Some(voting_power_participation_ratio);
                }
            }
        }

        result.unwrap_or_else(|| {
            panic!(
                "asked window size {} not found in predefined window sizes: {:?}",
                self.window_for_chain_health, CHAIN_HEALTH_WINDOW_SIZES
            )
        })
    }
}

impl ProposerElection for LeaderReputation {
    fn get_valid_proposer_and_voting_power_participation_ratio(
        &self,
        round: Round,
    ) -> (Author, VotingPowerRatio) {
        let target_round = round.saturating_sub(self.exclude_round);
        let (sliding_window, root_hash) = self.backend.get_block_metadata(self.epoch, target_round);
        let voting_power_participation_ratio =
            self.compute_chain_health_and_add_metrics(&sliding_window, round);
        let mut weights =
            self.heuristic
                .get_weights(self.epoch, &self.epoch_to_proposers, &sliding_window);
        let proposers = &self.epoch_to_proposers[&self.epoch];
        assert_eq!(weights.len(), proposers.len());

        // 将声誉权重乘以 voting power，得到最终抽样权重。
        let stake_weights: Vec<u128> = weights
            .iter_mut()
            .enumerate()
            .map(|(i, w)| *w as u128 * self.voting_powers[i] as u128)
            .collect();

        let state = if self.use_root_hash {
            [
                root_hash.to_vec(),
                self.epoch.to_le_bytes().to_vec(),
                round.to_le_bytes().to_vec(),
            ]
            .concat()
        } else {
            [
                self.epoch.to_le_bytes().to_vec(),
                round.to_le_bytes().to_vec(),
            ]
            .concat()
        };

        let chosen_index = choose_index(stake_weights, state);
        (proposers[chosen_index], voting_power_participation_ratio)
    }

    fn get_valid_proposer(&self, round: Round) -> Author {
        self.get_valid_proposer_and_voting_power_participation_ratio(round)
            .0
    }

    fn get_voting_power_participation_ratio(&self, round: Round) -> VotingPowerRatio {
        self.get_valid_proposer_and_voting_power_participation_ratio(round)
            .1
    }
}

pub(crate) fn extract_epoch_to_proposers_impl(
    next_epoch_states_and_cur_epoch_rounds: &[(&EpochState, u64)],
    epoch: u64,
    proposers: &[Author],
    needed_rounds: u64,
) -> Result<HashMap<u64, Vec<Author>>> {
    let last_index = next_epoch_states_and_cur_epoch_rounds.len() - 1;
    let mut num_rounds = 0;
    let mut result = HashMap::new();
    for (index, (next_epoch_state, cur_epoch_rounds)) in next_epoch_states_and_cur_epoch_rounds
        .iter()
        .enumerate()
        .rev()
    {
        let next_epoch_proposers = next_epoch_state
            .verifier
            .get_ordered_account_addresses_iter()
            .collect::<Vec<_>>();
        if index == last_index {
            ensure!(
                epoch == next_epoch_state.epoch,
                "fetched epoch_ending ledger_infos are for a wrong epoch {} vs {}",
                epoch,
                next_epoch_state.epoch
            );
            ensure!(
                proposers == next_epoch_proposers,
                "proposers from state and fetched epoch_ending ledger_infos are missaligned"
            );
        }
        result.insert(next_epoch_state.epoch, next_epoch_proposers);

        if num_rounds > needed_rounds {
            break;
        }
        // LI 携带的是下一 epoch 的 validator set（即 `next_epoch_state`）。
        // 因此在累计一个 epoch 的 round 数后，需要先处理前一个 LI 上对应的
        // ValidatorSet，再判断是否已收集完成。
        num_rounds += cur_epoch_rounds;
    }

    ensure!(
        result.contains_key(&epoch),
        "Current epoch ({}) not in fetched map ({:?})",
        epoch,
        result.keys().collect::<Vec<_>>()
    );
    Ok(result)
}

pub fn extract_epoch_to_proposers(
    proof: EpochChangeProof,
    epoch: u64,
    proposers: &[Author],
    needed_rounds: u64,
) -> Result<HashMap<u64, Vec<Author>>> {
    extract_epoch_to_proposers_impl(
        &proof
            .ledger_info_with_sigs
            .iter()
            .map::<Result<(&EpochState, u64)>, _>(|ledger_info| {
                let cur_epoch_rounds = ledger_info.ledger_info().round();
                let next_epoch_state = ledger_info
                    .ledger_info()
                    .next_epoch_state()
                    .ok_or_else(|| anyhow::anyhow!("no cur_epoch_state"))?;
                Ok((next_epoch_state, cur_epoch_rounds))
            })
            .collect::<Result<Vec<_>, _>>()?,
        epoch,
        proposers,
        needed_rounds,
    )
}
