// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::TIMER,
    state_store::{
        state::LedgerState,
        state_update_refs::{BatchedStateUpdateRefs, StateUpdateRefs},
        HotStateShardUpdates, HotStateUpdates,
    },
    DbReader,
};
use anyhow::{bail, Result};
use aptos_config::config::HotStateConfig;
use aptos_crypto::{
    hash::{CryptoHash, CORRUPTION_SENTINEL},
    HashValue,
};
use aptos_logger::warn;
use aptos_metrics_core::TimerHelper;
use aptos_scratchpad::{ProofRead, SparseMerkleTree};
use aptos_types::{
    proof::SparseMerkleProofExt, state_store::NUM_STATE_SHARDS, transaction::Version,
};
use derive_more::Deref;
use itertools::Itertools;
use rayon::prelude::*;

/// 把某个版本的完整状态压缩成 root hash 的摘要结构。
///
/// `hot_state_summary` 和 `global_state_summary` 分别覆盖 hot state 与全局 cold state。
/// writer 在提交时必须让这里的 `next_version` 与 `LedgerState` 的 `next_version`
/// 同步推进，否则 ledger info 中的 state root 无法证明对应版本的状态读取。
#[derive(Clone, Debug)]
pub struct StateSummary {
    /// 下一笔交易版本；为 0 时表示 genesis 前空状态。
    next_version: Version,
    pub hot_state_summary: SparseMerkleTree,
    pub global_state_summary: SparseMerkleTree,
    hot_state_config: HotStateConfig,
}

impl StateSummary {
    pub fn new_at_version(
        version: Option<Version>,
        hot_state_summary: SparseMerkleTree,
        global_state_summary: SparseMerkleTree,
        hot_state_config: HotStateConfig,
    ) -> Self {
        Self {
            next_version: version.map_or(0, |v| v + 1),
            hot_state_summary,
            global_state_summary,
            hot_state_config,
        }
    }

    pub fn new_empty(hot_state_config: HotStateConfig) -> Self {
        Self {
            next_version: 0,
            hot_state_summary: SparseMerkleTree::new_empty(),
            global_state_summary: SparseMerkleTree::new_empty(),
            hot_state_config,
        }
    }

    pub fn hot_root_hash(&self) -> HashValue {
        self.hot_state_summary.root_hash()
    }

    pub fn root_hash(&self) -> HashValue {
        self.global_state_summary.root_hash()
    }

    pub fn next_version(&self) -> Version {
        self.next_version
    }

    pub fn version(&self) -> Option<Version> {
        self.next_version.checked_sub(1)
    }

    pub fn is_descendant_of(&self, other: &Self) -> bool {
        self.global_state_summary
            .is_descendant_of(&other.global_state_summary)
    }

    fn update(
        &self,
        persisted: &ProvableStateSummary,
        hot_updates: &[HotStateShardUpdates; NUM_STATE_SHARDS],
        updates: &BatchedStateUpdateRefs,
    ) -> Result<Self> {
        let _timer = TIMER.timer_with(&["state_summary__update"]);

        assert_ne!(self.hot_state_summary.root_hash(), *CORRUPTION_SENTINEL);
        assert_ne!(self.global_state_summary.root_hash(), *CORRUPTION_SENTINEL);

        // 持久化摘要必须早于或等于当前摘要版本；否则说明 fork 或恢复边界混入了未来状态。
        if persisted.next_version() > self.next_version() {
            let msg = format!(
                "Persisted version ({}) is ahead of current version ({}), possibly due to a fork.",
                persisted.next_version(),
                self.next_version(),
            );
            warn!("{}", msg);
            bail!("{}", msg);
        }
        // 更新必须正好从当前 `next_version` 开始，保证 root hash 与交易版本连续。
        assert_eq!(
            updates.first_version(),
            self.next_version(),
            "updates first version: {}, self next version: {}",
            updates.first_version(),
            self.next_version(),
        );

        let (hot_smt_result, smt_result) = rayon::join(
            || self.update_hot_state_summary(persisted, hot_updates),
            || self.update_global_state_summary(persisted, updates),
        );

        Ok(Self {
            next_version: updates.next_version(),
            hot_state_summary: hot_smt_result?,
            global_state_summary: smt_result?,
            hot_state_config: self.hot_state_config,
        })
    }

    fn update_hot_state_summary(
        &self,
        persisted: &ProvableStateSummary,
        hot_updates: &[HotStateShardUpdates; NUM_STATE_SHARDS],
    ) -> Result<SparseMerkleTree> {
        if !self.hot_state_config.compute_root_hash {
            return Ok(SparseMerkleTree::new_empty());
        }

        let hot_smt_updates = hot_updates
            .par_iter()
            .flat_map(|shard| {
                shard
                    .insertions
                    .iter()
                    .map(|(k, op)| (k, Some(op.value.hash())))
                    .chain(shard.evictions.keys().map(|k| (k, None)))
                    .sorted_by_key(|(k, _)| *k)
                    .collect_vec()
            })
            .collect::<Vec<_>>();

        Ok(self
            .hot_state_summary
            .freeze(&persisted.hot_state_summary)
            .batch_update_sorted_uniq(&hot_smt_updates, &HotProvableStateSummary::new(persisted))?
            .unfreeze())
    }

    fn update_global_state_summary(
        &self,
        persisted: &ProvableStateSummary,
        updates: &BatchedStateUpdateRefs,
    ) -> Result<SparseMerkleTree> {
        let smt_updates = updates
            .shards
            .par_iter() // 并行克隆 hash 并排序每个分片内的 item。
            // TODO(aldenhu): 评估是否改成每分片一个 SMT。
            .flat_map(|shard| {
                shard
                    .iter()
                    .filter_map(|(k, u)| {
                        // 过滤 `MakeHot`，它只改变 hotness，不改变全局状态值。
                        u.state_op
                            .as_state_value_opt()
                            .map(|value_opt| (k, value_opt))
                    })
                    .map(|(k, value_opt)| (*k, value_opt.map(|v| v.hash())))
                    // 分片内 key 已经唯一，分片按 key hash 的首个 nibble 排序。只要每个
                    // 分片内部再按 key hash 排序，就满足 `batch_update_sorted_uniq` 的输入要求。
                    .sorted_by_key(|(k, _v)| k.crypto_hash_ref())
                    .collect_vec()
            })
            .collect::<Vec<_>>();

        Ok(self
            .global_state_summary
            .freeze(&persisted.global_state_summary)
            .batch_update_sorted_uniq(&smt_updates, &ColdProvableStateSummary::new(persisted))?
            .unfreeze())
    }
}

/// 某个版本的 latest state summary，以及该版本之前或正好在该版本的最近 checkpoint summary。
#[derive(Clone, Debug, Deref)]
pub struct LedgerStateSummary {
    #[deref]
    latest: StateSummary,
    last_checkpoint: StateSummary,
}

impl LedgerStateSummary {
    pub fn new(last_checkpoint: StateSummary, latest: StateSummary) -> Self {
        assert!(last_checkpoint.next_version() <= latest.next_version());

        Self {
            last_checkpoint,
            latest,
        }
    }

    pub fn new_empty(hot_state_config: HotStateConfig) -> Self {
        let state_summary = StateSummary::new_empty(hot_state_config);
        Self::new(state_summary.clone(), state_summary)
    }

    pub fn next_version(&self) -> Version {
        self.latest.next_version()
    }

    pub fn assert_versions_match(&self, state: &LedgerState) {
        assert_eq!(self.next_version(), state.next_version());
        assert_eq!(
            self.last_checkpoint.next_version(),
            state.last_checkpoint().next_version()
        );
    }

    pub fn latest(&self) -> &StateSummary {
        &self.latest
    }

    pub fn last_checkpoint(&self) -> &StateSummary {
        &self.last_checkpoint
    }

    pub fn update(
        &self,
        persisted: &ProvableStateSummary,
        hot_state_updates: &HotStateUpdates,
        updates: &StateUpdateRefs,
    ) -> Result<Self> {
        let _timer = TIMER.timer_with(&["ledger_state_summary__update"]);

        let last_checkpoint = if let Some(updates) = updates.for_last_checkpoint_batched() {
            self.latest.update(
                persisted,
                hot_state_updates.for_last_checkpoint.as_ref().unwrap(),
                updates,
            )?
        } else {
            self.last_checkpoint.clone()
        };

        let base_of_latest = if updates.for_last_checkpoint_batched().is_none() {
            self.latest()
        } else {
            &last_checkpoint
        };
        let latest = if let Some(updates) = updates.for_latest_batched() {
            base_of_latest.update(
                persisted,
                hot_state_updates.for_latest.as_ref().unwrap(),
                updates,
            )?
        } else {
            base_of_latest.clone()
        };

        Ok(Self::new(last_checkpoint, latest))
    }
}

struct HotProvableStateSummary<'a, 'db> {
    inner: &'a ProvableStateSummary<'db>,
}

impl<'a, 'db> HotProvableStateSummary<'a, 'db> {
    fn new(inner: &'a ProvableStateSummary<'db>) -> Self {
        Self { inner }
    }
}

struct ColdProvableStateSummary<'a, 'db> {
    inner: &'a ProvableStateSummary<'db>,
}

impl<'a, 'db> ColdProvableStateSummary<'a, 'db> {
    fn new(inner: &'a ProvableStateSummary<'db>) -> Self {
        Self { inner }
    }
}

#[derive(Deref)]
pub struct ProvableStateSummary<'db> {
    #[deref]
    state_summary: StateSummary,
    db: &'db (dyn DbReader + Sync),
}

impl<'db> ProvableStateSummary<'db> {
    pub fn new_persisted(db: &'db (dyn DbReader + Sync)) -> Result<Self> {
        Ok(Self::new(db.get_persisted_state_summary()?, db))
    }

    pub fn new(state_summary: StateSummary, db: &'db (dyn DbReader + Sync)) -> Self {
        Self { state_summary, db }
    }

    fn get_proof(
        &self,
        key: &HashValue,
        version: Version,
        root_depth: usize,
        use_hot_state: bool,
    ) -> Result<SparseMerkleProofExt> {
        if rand::random::<usize>().is_multiple_of(10000) {
            // 每 10000 次抽样 1 次从 root 开始验证完整 proof，尽早发现 DB proof/缓存不一致。
            if use_hot_state {
                let (hot_value_opt, proof) =
                    self.db.get_hot_state_value_with_proof_by_version_ext(
                        *key, version, /* root_depth = */ 0,
                    )?;
                proof.verify(
                    self.state_summary.hot_state_summary.root_hash(),
                    *key,
                    hot_value_opt.as_ref(),
                )?;
                Ok(proof)
            } else {
                let (val_opt, proof) = self.db.get_state_value_with_proof_by_version_ext(
                    *key, version, /* root_depth = */ 0,
                )?;
                proof.verify(
                    self.state_summary.global_state_summary.root_hash(),
                    *key,
                    val_opt.as_ref(),
                )?;
                Ok(proof)
            }
        } else {
            Ok(self
                .db
                .get_state_proof_by_version_ext(key, version, root_depth, use_hot_state)?)
        }
    }
}

impl ProofRead for HotProvableStateSummary<'_, '_> {
    // TODO(aldenhu): 改接口返回 error，避免 proof 读取失败时 panic。
    fn get_proof(&self, key: &HashValue, root_depth: usize) -> Option<SparseMerkleProofExt> {
        let inner = &self.inner;
        inner.version().map(|ver| {
            let _timer = TIMER.timer_with(&["hot_provable_state_summary__get_proof"]);
            inner
                .get_proof(key, ver, root_depth, /* use_hot_state = */ true)
                .expect("Failed to get account state with proof by version.")
        })
    }
}

impl ProofRead for ColdProvableStateSummary<'_, '_> {
    // TODO(aldenhu): 改接口返回 error，避免 proof 读取失败时 panic。
    fn get_proof(&self, key: &HashValue, root_depth: usize) -> Option<SparseMerkleProofExt> {
        let inner = &self.inner;
        inner.version().map(|ver| {
            let _timer = TIMER.timer_with(&["provable_state_summary__get_proof"]);
            inner
                .get_proof(key, ver, root_depth, /* use_hot_state = */ false)
                .expect("Failed to get account state with proof by version.")
        })
    }
}
