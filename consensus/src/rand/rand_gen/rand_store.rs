// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_storage::tracing::{observe_block, BlockStage},
    counters,
    rand::rand_gen::{
        rand_manager::Sender,
        types::{RandConfig, RandShare, TShare, FUTURE_ROUNDS_TO_ACCEPT},
    },
};
use anyhow::ensure;
use aptos_consensus_types::common::{Author, Round};
use aptos_logger::warn;
use aptos_types::randomness::{FullRandMetadata, RandMetadata, Randomness};
use futures::future::{BoxFuture, Shared};
use itertools::Either;
use std::collections::{BTreeMap, HashMap, HashSet};

pub enum AggregationResult {
    Success {
        randomness: Randomness,
        round: Round,
    },
    /// pipeline 已判定该 block 不含随机数交易，可跳过随机数聚合。
    Skip { round: Round },
}

/// 可 clone 的 future，用于判断 block 是否需要随机数。
///
/// `true` 表示需要聚合随机数，`false` 表示跳过；`Shared` 允许多个聚合路径等待同一判定结果。
pub type RandCheckFuture = Shared<BoxFuture<'static, bool>>;

pub struct ShareAggregator<S> {
    author: Author,
    shares: HashMap<Author, RandShare<S>>,
    total_weight: u64,
}

impl<S: TShare> ShareAggregator<S> {
    pub fn new(author: Author) -> Self {
        Self {
            author,
            shares: HashMap::new(),
            total_weight: 0,
        }
    }

    pub fn add_share(&mut self, weight: u64, share: RandShare<S>) {
        if self.shares.insert(*share.author(), share).is_none() {
            self.total_weight += weight;
        }
    }

    /// 在累计权重达到阈值时尝试聚合 share。
    ///
    /// 注意：调用方持有 `Mutex<RandStore>` 时会进入本方法。下面的 `pre_aggregate_verify`
    /// 在 mainnet 规模下可能耗时数毫秒，并阻塞所有 round 的 share 写入；后续可把预校验移到
    /// 异步任务并增加失败恢复状态。
    ///
    /// 如果传入 `rand_check_rx`，后台任务会先等待 block 是否需要随机数；若结果为 `false`，
    /// 聚合任务静默退出，真正的 `Skip` 由 `rand_manager` 中的 shared future 发送。
    /// `None` 表示无需等待判定，直接聚合。
    pub fn try_aggregate(
        mut self,
        rand_config: &RandConfig,
        rand_metadata: FullRandMetadata,
        result_tx: Sender<AggregationResult>,
        rand_check_rx: Option<RandCheckFuture>,
    ) -> Either<Self, RandShare<S>> {
        if self.total_weight < rand_config.threshold() {
            return Either::Left(self);
        }

        observe_block(
            rand_metadata.timestamp,
            BlockStage::RAND_ADD_ENOUGH_SHARE_SLOW,
        );

        // 生成聚合任务前先剔除可识别的坏 share，降低后台聚合失败概率。
        let _verify_timer = counters::RAND_PRE_AGGREGATE_VERIFY_DURATION.start_timer();
        let bad_authors =
            S::pre_aggregate_verify(self.shares.values(), rand_config, &rand_metadata.metadata);
        drop(_verify_timer);
        for author in &bad_authors {
            if self.shares.remove(author).is_some() {
                self.total_weight = self
                    .total_weight
                    .saturating_sub(rand_config.get_peer_weight(author));
            }
        }
        if self.total_weight < rand_config.threshold() {
            return Either::Left(self);
        }

        let rand_config = rand_config.clone();
        // RandManager 在加入 metadata 前会先生成并保存 self share；因此进入 Decided 状态时必须能
        // 返回 self share，供后续 RequestShare 或节点恢复重建响应。远端 share 单独达到阈值不应触发这里。
        let self_share = self
            .get_self_share()
            .expect("Aggregated item should have self share");
        tokio::spawn(async move {
            // 如有 rand_check，则先等待执行流水线确认该 block 需要随机数；Skip 发送由 manager 负责。
            if let Some(rx) = rand_check_rx {
                if !rx.await {
                    return;
                }
            }
            tokio::task::spawn_blocking(move || {
                let _agg_timer = counters::RAND_AGGREGATION_DURATION.start_timer();
                let maybe_randomness = S::aggregate(
                    self.shares.values(),
                    &rand_config,
                    rand_metadata.metadata.clone(),
                );
                drop(_agg_timer);
                match maybe_randomness {
                    Ok(randomness) => {
                        let _ = result_tx.unbounded_send(AggregationResult::Success {
                            randomness,
                            round: rand_metadata.metadata.round,
                        });
                    },
                    Err(e) => {
                        warn!(
                            epoch = rand_metadata.metadata.epoch,
                            round = rand_metadata.metadata.round,
                            "Aggregation error: {e}"
                        );
                    },
                }
            });
        });
        Either::Right(self_share)
    }

    fn retain(&mut self, rand_config: &RandConfig, rand_metadata: &FullRandMetadata) {
        self.shares
            .retain(|_, share| share.metadata() == &rand_metadata.metadata);
        self.total_weight = self
            .shares
            .keys()
            .map(|author| rand_config.get_peer_weight(author))
            .sum();
    }

    fn get_self_share(&self) -> Option<RandShare<S>> {
        self.shares.get(&self.author).cloned()
    }

    fn total_weights(&self) -> u64 {
        self.total_weight
    }
}

enum RandItem<S> {
    PendingMetadata(ShareAggregator<S>),
    PendingDecision {
        metadata: FullRandMetadata,
        share_aggregator: ShareAggregator<S>,
        rand_check_future: Option<RandCheckFuture>,
    },
    Decided {
        self_share: RandShare<S>,
    },
}

impl<S: TShare> RandItem<S> {
    fn new(author: Author) -> Self {
        Self::PendingMetadata(ShareAggregator::new(author))
    }

    fn total_weights(&self) -> Option<u64> {
        match self {
            RandItem::PendingMetadata(aggr) => Some(aggr.total_weights()),
            RandItem::PendingDecision {
                share_aggregator, ..
            } => Some(share_aggregator.total_weights()),
            RandItem::Decided { .. } => None,
        }
    }

    fn has_decision(&self) -> bool {
        matches!(self, RandItem::Decided { .. })
    }

    fn add_share(&mut self, share: RandShare<S>, rand_config: &RandConfig) -> anyhow::Result<()> {
        match self {
            RandItem::PendingMetadata(aggr) => {
                aggr.add_share(rand_config.get_peer_weight(share.author()), share);
                Ok(())
            },
            RandItem::PendingDecision {
                metadata,
                share_aggregator,
                ..
            } => {
                ensure!(
                    &metadata.metadata == share.metadata(),
                    "[RandStore] RandShare metadata from {} mismatch with block metadata!",
                    share.author(),
                );
                share_aggregator.add_share(rand_config.get_peer_weight(share.author()), share);
                Ok(())
            },
            RandItem::Decided { .. } => Ok(()),
        }
    }

    fn try_aggregate(&mut self, rand_config: &RandConfig, result_tx: Sender<AggregationResult>) {
        let item = std::mem::replace(self, Self::new(Author::ONE));
        let new_item = match item {
            RandItem::PendingDecision {
                share_aggregator,
                metadata,
                rand_check_future,
            } => match share_aggregator.try_aggregate(
                rand_config,
                metadata.clone(),
                result_tx,
                rand_check_future.clone(),
            ) {
                Either::Left(share_aggregator) => RandItem::PendingDecision {
                    metadata,
                    share_aggregator,
                    rand_check_future,
                },
                // Decided 只表示本 round 已启动或完成随机数聚合，并保留 self share 以便响应请求；
                // 真正的 randomness 决定仍通过后台任务返回的 AggregationResult 驱动。
                Either::Right(self_share) => RandItem::Decided { self_share },
            },
            item @ (RandItem::Decided { .. } | RandItem::PendingMetadata(_)) => item,
        };
        let _ = std::mem::replace(self, new_item);
    }

    fn add_metadata(
        &mut self,
        rand_config: &RandConfig,
        rand_metadata: FullRandMetadata,
        rand_check_future: Option<RandCheckFuture>,
    ) {
        let item = std::mem::replace(self, Self::new(Author::ONE));
        let new_item = match item {
            RandItem::PendingMetadata(mut share_aggregator) => {
                share_aggregator.retain(rand_config, &rand_metadata);
                RandItem::PendingDecision {
                    metadata: rand_metadata,
                    share_aggregator,
                    rand_check_future,
                }
            },
            item @ (RandItem::PendingDecision { .. } | RandItem::Decided { .. }) => item,
        };
        let _ = std::mem::replace(self, new_item);
    }

    fn get_all_shares_authors(&self) -> Option<HashSet<Author>> {
        match self {
            RandItem::PendingDecision {
                share_aggregator, ..
            } => Some(share_aggregator.shares.keys().cloned().collect()),
            RandItem::Decided { .. } => None,
            RandItem::PendingMetadata(_) => {
                unreachable!("Should only be called after block is added")
            },
        }
    }

    fn get_self_share(&self) -> Option<RandShare<S>> {
        match self {
            RandItem::PendingMetadata(aggr) => aggr.get_self_share(),
            RandItem::PendingDecision {
                share_aggregator, ..
            } => share_aggregator.get_self_share(),
            RandItem::Decided { self_share, .. } => Some(self_share.clone()),
        }
    }
}

/// 每个 epoch 的随机数 share 聚合状态机。
///
/// metadata 和 share 可以任意先后到达：share 先到时进入 `PendingMetadata`，block metadata 到达后
/// 转为 `PendingDecision` 并按 metadata 过滤旧 share。达到阈值后保存 self share 进入 `Decided`，
/// 以便后续 RequestShare 能恢复响应。
pub struct RandStore<S> {
    epoch: u64,
    author: Author,
    rand_config: RandConfig,
    rand_map: BTreeMap<Round, RandItem<S>>,
    highest_known_round: u64,
    result_tx: Sender<AggregationResult>,
}

impl<S: TShare> RandStore<S> {
    pub fn new(
        epoch: u64,
        author: Author,
        rand_config: RandConfig,
        result_tx: Sender<AggregationResult>,
    ) -> Self {
        Self {
            epoch,
            author,
            rand_config,
            rand_map: BTreeMap::new(),
            highest_known_round: 0,
            result_tx,
        }
    }

    pub fn update_highest_known_round(&mut self, round: u64) {
        self.highest_known_round = std::cmp::max(self.highest_known_round, round);
    }

    pub fn reset(&mut self, round: u64) {
        self.update_highest_known_round(round);
        // 删除目标 round 及之后的条目；这些条目若已 Decided，block 重新入队时会因旧状态卡住。
        let _ = self.rand_map.split_off(&round);
    }

    pub fn add_rand_metadata(
        &mut self,
        rand_metadata: FullRandMetadata,
        rand_check_future: Option<RandCheckFuture>,
    ) {
        let round = rand_metadata.round();
        let rand_item = self
            .rand_map
            .entry(round)
            .or_insert_with(|| RandItem::new(self.author));
        rand_item.add_metadata(
            &self.rand_config,
            rand_metadata.clone(),
            rand_check_future.clone(),
        );
        rand_item.try_aggregate(&self.rand_config, self.result_tx.clone());
    }

    pub fn add_share(&mut self, share: RandShare<S>) -> anyhow::Result<bool> {
        ensure!(
            share.metadata().epoch == self.epoch,
            "Share from different epoch"
        );
        ensure!(
            share.metadata().round <= self.highest_known_round + FUTURE_ROUNDS_TO_ACCEPT,
            "Share from future round"
        );
        let rand_metadata = share.metadata().clone();

        let rand_config = &self.rand_config;
        let rand_item = self
            .rand_map
            .entry(rand_metadata.round)
            .or_insert_with(|| RandItem::new(self.author));

        rand_item.add_share(share, rand_config)?;
        rand_item.try_aggregate(rand_config, self.result_tx.clone());
        Ok(rand_item.has_decision())
    }

    /// 仅在 block metadata 已加入后调用。
    ///
    /// 返回 `None` 表示已经决定或尚无可请求状态；否则返回当前已收到 share 的 authors，
    /// 供 manager 只向缺失 author 请求 share。
    pub fn get_all_shares_authors(&self, round: Round) -> Option<HashSet<Author>> {
        self.rand_map
            .get(&round)
            .and_then(|item| item.get_all_shares_authors())
    }

    pub fn get_self_share(
        &mut self,
        metadata: &RandMetadata,
    ) -> anyhow::Result<Option<RandShare<S>>> {
        ensure!(
            metadata.round <= self.highest_known_round,
            "Request share from future round {}, highest known round {}",
            metadata.round,
            self.highest_known_round
        );
        Ok(self
            .rand_map
            .get(&metadata.round)
            .and_then(|item| item.get_self_share())
            .filter(|share| share.metadata() == metadata))
    }
}

#[cfg(test)]
mod tests {
    use crate::rand::rand_gen::{
        block_queue::QueueItem,
        rand_store::{AggregationResult, RandCheckFuture, RandItem, RandStore, ShareAggregator},
        test_utils::{create_ordered_blocks, create_share, create_share_for_round},
        types::{MockShare, RandConfig},
    };
    use aptos_consensus_types::common::Author;
    use aptos_crypto::{bls12381, HashValue, Uniform};
    use aptos_dkg::{
        pvss::{traits::TranscriptCore, Player, WeightedConfigBlstrs},
        weighted_vuf::traits::WeightedVUF,
    };
    use aptos_types::{
        dkg::{real_dkg::maybe_dk_from_bls_sk, DKGSessionMetadata, DKGTrait, DefaultDKG},
        on_chain_config::OnChainRandomnessConfig,
        randomness::{FullRandMetadata, RandKeys, WvufPP, WVUF},
        validator_verifier::{
            ValidatorConsensusInfo, ValidatorConsensusInfoMoveStruct, ValidatorVerifier,
        },
    };
    use futures::{FutureExt, StreamExt};
    use futures_channel::mpsc::unbounded;
    use rand::thread_rng;
    use std::str::FromStr;

    /// 捕获整个 DKG-WVUF 流程中的关键数据项。
    struct TestContext {
        authors: Vec<Author>,
        dealer_epoch: u64,
        target_epoch: u64,
        rand_config: RandConfig,
    }

    impl TestContext {
        fn new(weights: Vec<u64>, my_index: usize) -> Self {
            let dealer_epoch = 0;
            let target_epoch = 1;
            let num_validators = weights.len();
            let mut rng = thread_rng();
            let authors: Vec<_> = (0..num_validators)
                .map(|i| Author::from_str(&format!("{:x}", i)).unwrap())
                .collect();
            let private_keys: Vec<bls12381::PrivateKey> = (0..num_validators)
                .map(|_| bls12381::PrivateKey::generate_for_testing())
                .collect();
            let public_keys: Vec<bls12381::PublicKey> =
                private_keys.iter().map(bls12381::PublicKey::from).collect();
            let dkg_decrypt_keys: Vec<<DefaultDKG as DKGTrait>::NewValidatorDecryptKey> =
                private_keys
                    .iter()
                    .map(|sk| maybe_dk_from_bls_sk(sk).unwrap())
                    .collect();
            let consensus_infos: Vec<ValidatorConsensusInfo> = (0..num_validators)
                .map(|idx| {
                    ValidatorConsensusInfo::new(
                        authors[idx],
                        public_keys[idx].clone(),
                        weights[idx],
                    )
                })
                .collect();
            let consensus_info_move_structs = consensus_infos
                .clone()
                .into_iter()
                .map(ValidatorConsensusInfoMoveStruct::from)
                .collect::<Vec<_>>();
            let verifier = ValidatorVerifier::new(consensus_infos.clone());
            let dkg_session_metadata = DKGSessionMetadata {
                dealer_epoch: 999,
                randomness_config: OnChainRandomnessConfig::default_enabled().into(),
                dealer_validator_set: consensus_info_move_structs.clone(),
                target_validator_set: consensus_info_move_structs.clone(),
            };
            let dkg_pub_params = DefaultDKG::new_public_params(&dkg_session_metadata);
            let input_secret = <DefaultDKG as DKGTrait>::InputSecret::generate_for_testing();
            let transcript = DefaultDKG::generate_transcript(
                &mut rng,
                &dkg_pub_params,
                &input_secret,
                0,
                &private_keys[0],
                &public_keys[0],
            );
            let (sk, pk) = DefaultDKG::decrypt_secret_share_from_transcript(
                &dkg_pub_params,
                &transcript,
                my_index as u64,
                &dkg_decrypt_keys[my_index],
            )
            .unwrap();

            let pk_shares = (0..num_validators)
                .map(|id| {
                    transcript
                        .main
                        .get_public_key_share(&dkg_pub_params.pvss_config.wconfig, &Player { id })
                })
                .collect::<Vec<_>>();
            let vuf_pub_params = WvufPP::from(&dkg_pub_params.pvss_config.pp);

            let aggregate_pk = transcript.main.get_dealt_public_key();
            let (ask, apk) = WVUF::augment_key_pair(&vuf_pub_params, sk.main, pk.main, &mut rng);

            let rand_keys = RandKeys::new(ask, apk, pk_shares, num_validators);
            let weights: Vec<usize> = weights.into_iter().map(|x| x as usize).collect();
            let half_total_weights = weights.clone().into_iter().sum::<usize>() / 2;
            let weighted_config = WeightedConfigBlstrs::new(half_total_weights, weights).unwrap();
            let rand_config = RandConfig::new(
                authors[my_index],
                target_epoch,
                verifier.into(),
                vuf_pub_params,
                rand_keys,
                weighted_config,
                aggregate_pk,
                false,
            );

            Self {
                authors,
                dealer_epoch,
                target_epoch,
                rand_config,
            }
        }
    }

    /// Create an already-resolved rand_check future for tests.
    fn resolved_rand_check(needs_rand: bool) -> RandCheckFuture {
        futures::future::ready(needs_rand).boxed().shared()
    }

    /// Create a pending rand_check future and its resolver for tests.
    fn pending_rand_check() -> (tokio::sync::oneshot::Sender<bool>, RandCheckFuture) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let future = async move { rx.await.unwrap_or(true) }.boxed().shared();
        (tx, future)
    }

    #[test]
    fn test_share_aggregator() {
        let ctxt = TestContext::new(vec![1, 2, 3], 0);
        let mut aggr = ShareAggregator::new(ctxt.authors[0]);
        aggr.add_share(
            1,
            create_share_for_round(ctxt.target_epoch, 1, ctxt.authors[0]),
        );
        aggr.add_share(
            2,
            create_share_for_round(ctxt.target_epoch, 2, ctxt.authors[1]),
        );
        aggr.add_share(
            3,
            create_share_for_round(ctxt.target_epoch, 1, ctxt.authors[2]),
        );
        assert_eq!(aggr.shares.len(), 3);
        assert_eq!(aggr.total_weight, 6);
        // retain the shares with the same metadata
        aggr.retain(
            &ctxt.rand_config,
            &FullRandMetadata::new(ctxt.target_epoch, 1, HashValue::zero(), 1700000000),
        );
        assert_eq!(aggr.shares.len(), 2);
        assert_eq!(aggr.total_weight, 4);
    }

    #[tokio::test]
    async fn test_rand_item() {
        let ctxt = TestContext::new(vec![1, 2, 3], 1);
        let (tx, mut rx) = unbounded::<AggregationResult>();
        let shares = [
            create_share_for_round(ctxt.target_epoch, 2, ctxt.authors[0]),
            create_share_for_round(ctxt.target_epoch, 1, ctxt.authors[1]),
            create_share_for_round(ctxt.target_epoch, 1, ctxt.authors[2]),
        ];

        let mut item = RandItem::<MockShare>::new(ctxt.authors[1]);
        for share in shares.iter() {
            item.add_share(share.clone(), &ctxt.rand_config).unwrap();
        }
        assert_eq!(item.total_weights().unwrap(), 6);
        item.add_metadata(
            &ctxt.rand_config,
            FullRandMetadata::new(ctxt.target_epoch, 1, HashValue::zero(), 1700000000),
            None,
        );
        assert_eq!(item.total_weights().unwrap(), 5);
        item.try_aggregate(&ctxt.rand_config, tx);
        assert!(item.has_decision());
        assert!(matches!(
            rx.next().await,
            Some(AggregationResult::Success { .. })
        ));

        let mut item = RandItem::<MockShare>::new(ctxt.authors[0]);
        item.add_metadata(
            &ctxt.rand_config,
            FullRandMetadata::new(ctxt.target_epoch, 2, HashValue::zero(), 1700000000),
            None,
        );
        for share in shares[1..].iter() {
            item.add_share(share.clone(), &ctxt.rand_config)
                .unwrap_err();
        }
    }

    #[tokio::test]
    async fn test_rand_store() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, mut result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let rounds = [vec![1], vec![2, 3], vec![5, 8, 13]];
        let blocks_1 = QueueItem::new(create_ordered_blocks(rounds[0].clone()), None);
        let blocks_2 = QueueItem::new(create_ordered_blocks(rounds[1].clone()), None);
        let metadata_1 = blocks_1.all_rand_metadata();
        let metadata_2 = blocks_2.all_rand_metadata();

        // shares come before metadata
        for share in ctxt.authors[0..5]
            .iter()
            .map(|author| create_share(metadata_1[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }
        assert!(result_rx.try_next().is_err());
        for metadata in blocks_1.all_rand_metadata() {
            rand_store.add_rand_metadata(metadata, Some(resolved_rand_check(true)));
        }
        assert!(matches!(
            result_rx.next().await,
            Some(AggregationResult::Success { .. })
        ));

        // metadata come after shares
        for metadata in blocks_2.all_rand_metadata() {
            rand_store.add_rand_metadata(metadata, Some(resolved_rand_check(true)));
        }
        assert!(result_rx.try_next().is_err());

        for share in ctxt.authors[1..6]
            .iter()
            .map(|author| create_share(metadata_2[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }
        assert!(matches!(
            result_rx.next().await,
            Some(AggregationResult::Success { .. })
        ));
    }

    #[tokio::test]
    async fn test_deferred_aggregation_signal_after_threshold() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, mut result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let blocks = QueueItem::new(create_ordered_blocks(vec![1]), None);
        let metadata = blocks.all_rand_metadata();

        // Add metadata with a pending future — aggregation will await this before proceeding
        let (resolve_tx, future) = pending_rand_check();
        for m in metadata.iter() {
            rand_store.add_rand_metadata(m.clone(), Some(future.clone()));
        }

        // Add enough shares to exceed threshold
        for share in ctxt.authors[0..5]
            .iter()
            .map(|author| create_share(metadata[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }

        // No decision yet because the future hasn't resolved
        assert!(result_rx.try_next().is_err());

        // Resolve the future — the spawned task proceeds to aggregate
        resolve_tx.send(true).unwrap();
        assert!(matches!(
            result_rx.next().await,
            Some(AggregationResult::Success { .. })
        ));
    }

    #[tokio::test]
    async fn test_deferred_aggregation_signal_before_shares() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, mut result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let blocks = QueueItem::new(create_ordered_blocks(vec![1]), None);
        let metadata = blocks.all_rand_metadata();

        // Add metadata with resolved future
        for m in metadata.iter() {
            rand_store.add_rand_metadata(m.clone(), Some(resolved_rand_check(true)));
        }
        assert!(result_rx.try_next().is_err());

        // Add shares one by one — aggregation should trigger when threshold is met
        for share in ctxt.authors[0..4]
            .iter()
            .map(|author| create_share(metadata[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }
        // 4 shares * 100 weight = 400, threshold is > 350 (half of 700)
        assert!(matches!(
            result_rx.next().await,
            Some(AggregationResult::Success { .. })
        ));
    }

    #[tokio::test]
    async fn test_deferred_aggregation_skip_no_rand() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, mut result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let blocks = QueueItem::new(create_ordered_blocks(vec![1]), None);
        let metadata = blocks.all_rand_metadata();

        // Add metadata with future signaling no randomness needed
        for m in metadata.iter() {
            rand_store.add_rand_metadata(m.clone(), Some(resolved_rand_check(false)));
        }
        for share in ctxt.authors[0..5]
            .iter()
            .map(|author| create_share(metadata[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }

        // The spawned task sees the future resolved to false → skips aggregation silently
        // (Skip sending is handled by the shared future in rand_manager, not by try_aggregate)
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(result_rx.try_next().is_err());
    }

    #[tokio::test]
    async fn test_deferred_aggregation_signal_before_metadata() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, mut result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let blocks = QueueItem::new(create_ordered_blocks(vec![1]), None);
        let metadata = blocks.all_rand_metadata();

        // Add shares first (they go to PendingMetadata state, no future yet)
        for share in ctxt.authors[0..5]
            .iter()
            .map(|author| create_share(metadata[0].metadata.clone(), *author))
        {
            rand_store.add_share(share).unwrap();
        }
        // No decision yet — still waiting for metadata
        assert!(result_rx.try_next().is_err());

        // Now add metadata with resolved future — threshold already met → aggregation triggered
        for m in metadata.iter() {
            rand_store.add_rand_metadata(m.clone(), Some(resolved_rand_check(true)));
        }
        assert!(matches!(
            result_rx.next().await,
            Some(AggregationResult::Success { .. })
        ));
    }

    #[test]
    fn test_deferred_aggregation_reset_clears_state() {
        let ctxt = TestContext::new(vec![100; 7], 0);
        let (result_tx, _result_rx) = unbounded::<AggregationResult>();
        let mut rand_store = RandStore::<MockShare>::new(
            ctxt.target_epoch,
            ctxt.authors[1],
            ctxt.rand_config.clone(),
            result_tx,
        );

        let blocks_1 = QueueItem::new(create_ordered_blocks(vec![1]), None);
        let blocks_2 = QueueItem::new(create_ordered_blocks(vec![2]), None);
        let blocks_5 = QueueItem::new(create_ordered_blocks(vec![5]), None);

        rand_store.update_highest_known_round(5);
        for m in blocks_1.all_rand_metadata() {
            rand_store.add_rand_metadata(m, Some(resolved_rand_check(true)));
        }
        for m in blocks_2.all_rand_metadata() {
            rand_store.add_rand_metadata(m, Some(resolved_rand_check(false)));
        }
        for m in blocks_5.all_rand_metadata() {
            rand_store.add_rand_metadata(m, Some(resolved_rand_check(true)));
        }

        // Reset to round 3 — rounds >= 3 should be cleared
        rand_store.reset(3);

        // Round 5 was cleared, so adding it back should not crash
        let blocks_5b = QueueItem::new(create_ordered_blocks(vec![5]), None);
        rand_store.update_highest_known_round(5);
        for m in blocks_5b.all_rand_metadata() {
            rand_store.add_rand_metadata(m, Some(resolved_rand_check(false)));
        }
    }
}
