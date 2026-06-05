// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{gauged_api, Result};
use crate::{
    metrics::{LATEST_CHECKPOINT_VERSION, LEDGER_VERSION, NEXT_BLOCK_EPOCH},
    AptosDB,
};
use anyhow::format_err;
use aptos_accumulator::{HashReader, MerkleAccumulator};
use aptos_crypto::{
    hash::{CryptoHash, TransactionAccumulatorHasher, SPARSE_MERKLE_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_infallible::Mutex;
use aptos_logger::debug;
use aptos_scratchpad::SparseMerkleTree;
use aptos_storage_interface::{
    db_ensure as ensure,
    state_store::{
        state_delta::StateDelta, state_update_refs::BatchedStateUpdateRefs,
        state_view::cached_state_view::ShardedStateCache,
    },
    AptosDbError, DbReader, DbWriter, LedgerSummary, MAX_REQUEST_LIMIT,
};
use aptos_types::{
    access_path::AccessPath,
    account_address::AccountAddress,
    account_config::{AccountResource, NewBlockEvent},
    block_info::BlockHeight,
    contract_event::EventWithVersion,
    epoch_state::EpochState,
    event::{EventHandle, EventKey},
    indexer::indexer_db_reader::IndexedTransactionSummary,
    ledger_info::LedgerInfoWithSignatures,
    proof::{
        accumulator::InMemoryAccumulator, position::Position, AccumulatorConsistencyProof,
        AccumulatorRangeProof, SparseMerkleProofExt, TransactionAccumulatorProof,
        TransactionAccumulatorRangeProof, TransactionAccumulatorSummary,
        TransactionInfoListWithProof, TransactionInfoWithProof,
    },
    state_proof::StateProof,
    state_store::{
        combine_sharded_state_updates,
        state_key::{prefix::StateKeyPrefix, StateKey},
        state_storage_usage::StateStorageUsage,
        state_value::{StateValue, StateValueChunkWithProof},
        table,
    },
    transaction::{
        Transaction, TransactionAuxiliaryData, TransactionInfo, TransactionListWithProof,
        TransactionOutput, TransactionOutputListWithProof, TransactionToCommit,
        TransactionWithProof, Version,
    },
    write_set::WriteSet,
};
use dashmap::DashMap;
use itertools::zip_eq;
use move_core_types::move_resource::MoveStructType;
use std::{
    borrow::Borrow,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

/// `consensus-only-perf-test` 使用的
/// [crate::state_store::buffered_state::BufferedState] 替代实现。
///
/// 它像真实 buffered state 一样在内存里保存 [StateDelta]，但不会把 state snapshot/JMT 提交到持久化
/// 存储；因此只适合共识性能测试，不提供 crash recovery 语义。
#[derive(Debug)]
pub struct FakeBufferedState {
    // 截至最新 checkpoint 的状态。
    state_until_checkpoint: Option<Box<StateDelta>>,
    // 最新 checkpoint 之后的增量状态。
    state_after_checkpoint: StateDelta,
}

impl FakeBufferedState {
    pub(crate) fn new_empty() -> Self {
        let state_after_checkpoint = StateDelta::new_at_checkpoint(
            *SPARSE_MERKLE_PLACEHOLDER_HASH,
            StateStorageUsage::zero(),
            None,
        );
        let myself = Self {
            state_until_checkpoint: None,
            state_after_checkpoint,
        };
        myself.report_latest_committed_version();
        myself
    }

    pub fn current_state(&self) -> &StateDelta {
        &self.state_after_checkpoint
    }

    pub fn current_checkpoint_version(&self) -> Option<Version> {
        self.state_after_checkpoint.base_version
    }

    fn report_latest_committed_version(&self) {
        LATEST_CHECKPOINT_VERSION.set(
            self.state_after_checkpoint
                .base_version
                .map_or(-1, |v| v as i64),
        );
    }

    pub fn update(
        &mut self,
        updates_until_next_checkpoint_since_current_option: Option<&BatchedStateUpdateRefs>,
        new_state_after_checkpoint: StateDelta,
    ) -> Result<()> {
        ensure!(
            new_state_after_checkpoint.base_version >= self.state_after_checkpoint.base_version,
            "new state base version smaller than state after checkpoint base version",
        );
        if let Some(updates_until_next_checkpoint_since_current) =
            updates_until_next_checkpoint_since_current_option
        {
            ensure!(
                new_state_after_checkpoint.base_version > self.state_after_checkpoint.base_version,
                "Diff between base and latest checkpoints provided, while they are the same.",
            );
            self.state_after_checkpoint
                .updates_since_base
                .clone_merge(updates_until_next_checkpoint_since_current);
            self.state_after_checkpoint.current = new_state_after_checkpoint.base.clone();
            self.state_after_checkpoint.current_version = new_state_after_checkpoint.base_version;
            let state_after_checkpoint = self
                .state_after_checkpoint
                .replace_with(new_state_after_checkpoint);
            if let Some(ref mut delta) = self.state_until_checkpoint {
                delta.merge(state_after_checkpoint);
            } else {
                self.state_until_checkpoint = Some(Box::new(state_after_checkpoint));
            }
        } else {
            ensure!(
                new_state_after_checkpoint.base_version == self.state_after_checkpoint.base_version,
                "Diff between base and latest checkpoints not provided.",
            );
            self.state_after_checkpoint = new_state_after_checkpoint;
        }
        self.report_latest_committed_version();
        Ok(())
    }
}

/// `consensus-only-perf-test` 使用的 [AptosDB] 替代实现。
///
/// 与使用 RocksDB 的真实 [AptosDB] 不同，`FakeAptosDB` 主要从内存结构读写数据，以降低共识性能
/// 测试中的存储成本。它只重实现共识测试需要的子集，其余能力仍透传给内部真实 [AptosDB]。
pub struct FakeAptosDB {
    inner: AptosDB,
    // transaction hash -> transaction version，用于按 hash 查找交易。
    txn_version_by_hash: Arc<DashMap<HashValue, Version>>,
    // transaction version -> Transaction。
    txn_by_version: Arc<DashMap<Version, Transaction>>,
    // transaction version -> TransactionInfo。
    txn_info_by_version: Arc<DashMap<Version, TransactionInfo>>,
    // accumulator position -> transaction hash，用于构造轻量 proof/summary。
    txn_hash_by_position: Arc<DashMap<Position, HashValue>>,
    // account address -> 已执行的最高 sequence number。
    account_seq_num: Arc<DashMap<AccountAddress, u64>>,
    // 最新 block timestamp；仅用于模拟时间相关 reader。
    latest_block_timestamp: AtomicU64,
    latest_version: Mutex<Option<Version>>,
    ledger_commit_lock: std::sync::Mutex<()>,
    buffered_state: Mutex<FakeBufferedState>,
}

impl FakeAptosDB {
    pub fn new(db: AptosDB) -> Self {
        Self {
            inner: db,
            txn_by_version: Arc::new(DashMap::new()),
            txn_version_by_hash: Arc::new(DashMap::new()),
            txn_info_by_version: Arc::new(DashMap::new()),
            txn_hash_by_position: Arc::new(DashMap::new()),
            account_seq_num: Arc::new(DashMap::new()),
            latest_block_timestamp: AtomicU64::new(0),
            latest_version: Mutex::new(None),
            ledger_commit_lock: std::sync::Mutex::new(()),
            buffered_state: Mutex::new(FakeBufferedState::new_empty()),
        }
    }

    fn save_and_compute_root_hash(
        &self,
        txns_to_commit: &[impl Borrow<TransactionInfo>],
        first_version: Version,
    ) -> Result<HashValue> {
        let txn_hashes: Vec<_> = txns_to_commit.iter().map(|t| t.borrow().hash()).collect();

        let (root_hash, writes) =
            MerkleAccumulator::<FakeAptosDB, TransactionAccumulatorHasher>::append(
                self,
                first_version, /* num_existing_leaves */
                &txn_hashes,
            )?;
        // 按 accumulator position 保存 transaction hash，用于服务
        // [DbReader::get_pre_committed_ledger_summary]。
        writes.iter().for_each(|(pos, hash)| {
            self.txn_hash_by_position.insert(*pos, *hash);
        });
        Ok(root_hash)
    }

    fn get_frozen_subtree_hashes(&self, num_transactions: u64) -> Result<Vec<HashValue>> {
        MerkleAccumulator::<FakeAptosDB, TransactionAccumulatorHasher>::get_frozen_subtree_hashes(
            self,
            num_transactions,
        )
        .map_err(Into::into)
    }

    fn save_transactions_validation(
        &self,
        txns_to_commit: &[TransactionToCommit],
        first_version: Version,
        base_state_version: Option<Version>,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        latest_in_memory_state: &StateDelta,
    ) -> Result<()> {
        let buffered_state = self.buffered_state.lock();
        ensure!(
            base_state_version == buffered_state.current_state().base_version,
            "base_state_version {:?} does not equal to the base_version {:?} in buffered state with current version {:?}",
            base_state_version,
            buffered_state.current_state().base_version,
            buffered_state.current_state().current_version,
        );

        // 确保提交请求版本连续，并且 buffered state 的版本与内存 DB 的最新版本一致。
        let next_version_in_buffered_state = buffered_state
            .current_state()
            .current_version
            .map(|version| version + 1)
            .unwrap_or(0);
        let num_transactions_in_db = self.get_synced_version()?.map_or(0, |v| v + 1);
        ensure!(num_transactions_in_db == first_version && num_transactions_in_db == next_version_in_buffered_state,
            "The first version {} passed in, the next version in buffered state {} and the next version in db {} are inconsistent.",
            first_version,
            next_version_in_buffered_state,
            num_transactions_in_db,
        );

        let num_txns = txns_to_commit.len() as u64;
        // state synchronization 提交 chunk 时 `ledger_info_with_sigs` 可能为 None，此时必须有交易可提交；
        // 普通共识路径则允许带 ledger info 的空 block。
        ensure!(
            ledger_info_with_sigs.is_some() || num_txns > 0,
            "txns_to_commit is empty while ledger_info_with_sigs is None.",
        );

        let last_version = first_version + num_txns - 1;

        if let Some(x) = ledger_info_with_sigs {
            let claimed_last_version = x.ledger_info().version();
            ensure!(
                claimed_last_version  == last_version,
                "Transaction batch not applicable: first_version {}, num_txns {}, last_version_in_ledger_info {}",
                first_version,
                num_txns,
                claimed_last_version,
            );
        }

        ensure!(
            Some(last_version) == latest_in_memory_state.current_version,
            "the last_version {:?} to commit doesn't match the current_version {:?} in latest_in_memory_state",
            last_version,
            latest_in_memory_state.current_version.expect("Must exist"),
        );

        Ok(())
    }

    fn calculate_and_commit_ledger_and_state_kv(
        &self,
        txns_to_commit: &[TransactionToCommit],
        first_version: Version,
    ) -> Result<HashValue> {
        let new_root_hash = self.save_and_compute_root_hash(
            &txns_to_commit
                .iter()
                .map(|txn_to_commit| txn_to_commit.transaction_info())
                .collect::<Vec<_>>(),
            first_version,
        )?;
        let last_version = first_version + txns_to_commit.len() as u64 - 1;

        // 遍历交易并更新所有内存索引，模拟真实 ledger DB 的提交结果。
        zip_eq(first_version..=last_version, txns_to_commit).try_for_each(
            |(ver, txn_to_commit)| -> Result<(), anyhow::Error> {
                self.txn_by_version
                    .insert(ver, txn_to_commit.transaction().clone());
                self.txn_info_by_version
                    .insert(ver, txn_to_commit.transaction_info().clone());
                self.txn_version_by_hash
                    .insert(txn_to_commit.transaction().committed_hash(), ver);

                // 用户交易还需要更新账户 sequence number 索引。
                if let Some(user_txn) = txn_to_commit.transaction().try_as_signed_user_txn() {
                    self.account_seq_num
                        .entry(user_txn.sender())
                        .and_modify(|seq_num| {
                            *seq_num = std::cmp::max(user_txn.sequence_number() + 1, *seq_num);
                        })
                        .or_insert(user_txn.sequence_number());
                }

                if let Some(txn) = txn_to_commit.transaction().try_as_block_metadata_ext() {
                    self.latest_block_timestamp
                        .fetch_max(txn.timestamp_usecs(), Ordering::Relaxed);
                } else if let Some(txn) = txn_to_commit.transaction().try_as_block_metadata() {
                    self.latest_block_timestamp
                        .fetch_max(txn.timestamp_usecs(), Ordering::Relaxed);
                }

                Ok::<(), anyhow::Error>(())
            },
        )?;

        *self.latest_version.lock() = Some(last_version);

        Ok(new_root_hash)
    }

    fn commit_and_post_commit(
        &self,
        current_li: Result<LedgerInfoWithSignatures>,
        new_root_hash: HashValue,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
    ) -> Result<()> {
        // 如果提供了预期 ledger info，则校验执行结果 root hash，并保存该 ledger info。
        if let Some(x) = ledger_info_with_sigs {
            let expected_root_hash = x.ledger_info().transaction_accumulator_hash();
            ensure!(
                new_root_hash == expected_root_hash,
                "Root hash calculated doesn't match expected. {:?} vs {:?}",
                new_root_hash,
                expected_root_hash,
            );
            let current_epoch = current_li.map_or(0, |li| li.ledger_info().next_block_epoch());
            ensure!(
                x.ledger_info().epoch() == current_epoch,
                "Gap in epoch history. Trying to put in LedgerInfo in epoch: {}, current epoch: {}",
                x.ledger_info().epoch(),
                current_epoch,
            );

            // 所有内存索引更新成功后，再发布最新 ledger info，模拟真实 writer 的提交可见性边界。
            self.inner
                .ledger_db
                .metadata_db()
                .set_latest_ledger_info(x.clone());

            LEDGER_VERSION.set(x.ledger_info().version() as i64);
            NEXT_BLOCK_EPOCH.set(x.ledger_info().next_block_epoch() as i64);
        }

        Ok(())
    }

    fn save_transactions_impl(
        &self,
        txns_to_commit: &[TransactionToCommit],
        first_version: Version,
        base_state_version: Option<Version>,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        sync_commit: bool,
        latest_in_memory_state: StateDelta,
        state_updates_until_last_checkpoint: Option<BatchedStateUpdateRefs>,
    ) -> Result<()> {
        gauged_api("save_transactions", || {
            // 不允许多个线程同时执行/提交。consensus 与 state sync 必须在所有待执行和待提交任务完成后
            // 再交接 writer 所有权。
            let _lock = self
                .ledger_commit_lock
                .try_lock()
                .expect("Concurrent committing detected.");

            // 用于 reconfig suffix：需要执行但不产生新的 signed transaction 序列。
            if ledger_info_with_sigs.is_none() && txns_to_commit.is_empty() {
                return Ok(());
            }

            self.save_transactions_validation(
                txns_to_commit,
                first_version,
                base_state_version,
                ledger_info_with_sigs,
                &latest_in_memory_state,
            )?;

            let current_li = self.get_latest_ledger_info();

            // 持久化 VM 执行 genesis transaction 产生的 writeset。benchmark 执行仍依赖 genesis 中的
            // framework 代码；启用 `consensus-only-perf-test` 时，只有 genesis transaction 会真正由 VM 执行。
            if first_version == 0 {
                self.inner.save_transactions_for_test(
                    txns_to_commit,
                    first_version,
                    base_state_version,
                    ledger_info_with_sigs,
                    sync_commit,
                    &latest_in_memory_state,
                    true,
                )?;
            }

            let new_root_hash =
                self.calculate_and_commit_ledger_and_state_kv(txns_to_commit, first_version)?;

            {
                let mut buffered_state = self.buffered_state.lock();

                self.commit_and_post_commit(current_li, new_root_hash, ledger_info_with_sigs)?;

                if !txns_to_commit.is_empty() {
                    buffered_state
                        .update(state_updates_until_last_checkpoint, latest_in_memory_state)?;
                }
            }

            Ok(())
        })
    }
}

impl DbWriter for FakeAptosDB {
    fn get_state_snapshot_receiver(
        &self,
        version: Version,
        expected_root_hash: HashValue,
    ) -> Result<Box<dyn aptos_storage_interface::StateSnapshotReceiver<StateKey, StateValue>>> {
        self.inner
            .get_state_snapshot_receiver(version, expected_root_hash)
    }

    fn finalize_state_snapshot(
        &self,
        version: Version,
        output_with_proof: TransactionOutputListWithProof,
        ledger_infos: &[LedgerInfoWithSignatures],
    ) -> Result<()> {
        self.inner
            .finalize_state_snapshot(version, output_with_proof, ledger_infos)
    }

    fn save_transactions(
        &self,
        txns_to_commit: &[TransactionToCommit],
        first_version: Version,
        base_state_version: Option<Version>,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        sync_commit: bool,
        latest_in_memory_state: StateDelta,
        state_updates_until_last_checkpoint: Option<BatchedStateUpdateRefs>,
        _sharded_state_cache: Option<&ShardedStateCache>,
    ) -> Result<()> {
        debug!(
            "save_transaction: first_version {}, len: {}, base_state_version: {:?}, li {:?}",
            first_version,
            txns_to_commit.len(),
            base_state_version,
            ledger_info_with_sigs
        );
        self.save_transactions_impl(
            txns_to_commit,
            first_version,
            base_state_version,
            ledger_info_with_sigs,
            sync_commit,
            latest_in_memory_state,
            state_updates_until_last_checkpoint,
        )
    }
}

impl DbReader for FakeAptosDB {
    fn get_epoch_ending_ledger_infos(
        &self,
        start_epoch: u64,
        end_epoch: u64,
    ) -> Result<aptos_types::epoch_change::EpochChangeProof> {
        (&self.inner as &dyn DbReader).get_epoch_ending_ledger_infos(start_epoch, end_epoch)
    }

    fn get_transactions(
        &self,
        start_version: Version,
        limit: u64,
        ledger_version: Version,
        _fetch_events: bool,
    ) -> Result<TransactionListWithProof> {
        gauged_api("get_transactions", || {
            error_if_too_many_requested(limit, MAX_REQUEST_LIMIT)?;

            if start_version > ledger_version || limit == 0 {
                return Ok(TransactionListWithProof::new_empty());
            }

            let limit = std::cmp::min(limit, ledger_version - start_version + 1);

            let (txn_info_list, txn_list) = (start_version..start_version + limit)
                .map(|version| {
                    let txn_info = self
                        .txn_info_by_version
                        .get(&version)
                        .ok_or_else(|| format_err!("No transaction info at version {}", version,))?
                        .clone();

                    let txn = self
                        .txn_by_version
                        .get(&version)
                        .ok_or_else(|| format_err!("No transaction at version {}", version))?
                        .clone();

                    Ok((txn_info, txn))
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .unzip();

            // `consensus-only-perf-test` 模式下没有消费者校验 proof，因此可以返回空 proof。
            Ok(TransactionListWithProof::new(
                txn_list,
                None,
                Some(start_version),
                TransactionInfoListWithProof::new(
                    AccumulatorRangeProof::new_empty(),
                    txn_info_list,
                ),
            ))
        })
    }

    fn get_transaction_by_hash(
        &self,
        hash: HashValue,
        ledger_version: Version,
        fetch_events: bool,
    ) -> Result<Option<TransactionWithProof>> {
        gauged_api("get_transaction_by_hash", || {
            self.txn_version_by_hash
                .get(&hash)
                .as_deref()
                .map(|version| {
                    self.get_transaction_by_version(*version, ledger_version, fetch_events)
                })
                .transpose()
        })
    }

    fn get_transaction_by_version(
        &self,
        version: Version,
        _ledger_version: Version,
        _fetch_events: bool,
    ) -> Result<TransactionWithProof> {
        gauged_api("get_transaction_by_version", || {
            let txn_info = self
                .txn_info_by_version
                .get(&version)
                .ok_or_else(|| format_err!("No transaction info at version {}", version,))?
                .clone();

            let txn = self
                .txn_by_version
                .get(&version)
                .ok_or_else(|| format_err!("No transaction at version {}", version))?
                .clone();

            let txn_info_with_proof =
                TransactionInfoWithProof::new(TransactionAccumulatorProof::new(vec![]), txn_info);

            Ok(TransactionWithProof::new(
                version,
                txn,
                None,
                txn_info_with_proof,
            ))
        })
    }

    fn get_first_txn_version(&self) -> Result<Option<Version>> {
        self.inner.get_first_txn_version()
    }

    fn get_first_viable_block(&self) -> Result<(Version, BlockHeight)> {
        self.inner.get_first_viable_block()
    }

    fn get_first_write_set_version(&self) -> Result<Option<Version>> {
        self.inner.get_first_write_set_version()
    }

    fn get_transaction_outputs(
        &self,
        start_version: Version,
        limit: u64,
        ledger_version: Version,
    ) -> Result<TransactionOutputListWithProof> {
        gauged_api("get_transactions_outputs", || {
            error_if_too_many_requested(limit, MAX_REQUEST_LIMIT)?;

            if start_version > ledger_version || limit == 0 {
                return Ok(TransactionOutputListWithProof::new_empty());
            }

            let limit = std::cmp::min(limit, ledger_version - start_version + 1);

            let (txn_infos, txns_and_outputs) = (start_version..start_version + limit)
                .map(|version| {
                    let txn_info = self
                        .txn_info_by_version
                        .get(&version)
                        .ok_or_else(|| format_err!("No transaction info at version {}", version,))?
                        .clone();
                    let events = vec![];
                    let write_set = WriteSet::default();
                    let txn = self
                        .txn_by_version
                        .get(&version)
                        .ok_or_else(|| format_err!("No transaction at version {}", version,))?
                        .clone();
                    let txn_output = TransactionOutput::new(
                        write_set,
                        events,
                        txn_info.gas_used(),
                        txn_info.status().clone().into(),
                        TransactionAuxiliaryData::None,
                    );
                    Ok((txn_info, (txn, txn_output)))
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .unzip();
            let proof = TransactionInfoListWithProof::new(
                TransactionAccumulatorRangeProof::new_empty(),
                txn_infos,
            );

            Ok(TransactionOutputListWithProof::new(
                txns_and_outputs,
                Some(start_version),
                proof,
            ))
        })
    }

    fn get_block_timestamp(&self, version: Version) -> Result<u64> {
        gauged_api("get_block_timestamp", || {
            ensure!(
                version <= self.ensure_synced_version()?,
                "version older than latest version"
            );

            let timestamp = self.latest_block_timestamp.load(Ordering::Relaxed);
            if timestamp > 0 {
                Ok(timestamp)
            } else {
                Err(AptosDbError::NotFound("NewBlockEvent".to_string()).into())
            }
        })
    }

    fn get_block_info_by_version(
        &self,
        version: Version,
    ) -> Result<(Version, Version, NewBlockEvent)> {
        self.inner.get_block_info_by_version(version)
    }

    fn get_block_info_by_height(&self, height: u64) -> Result<(Version, Version, NewBlockEvent)> {
        self.inner.get_block_info_by_height(height)
    }

    fn get_last_version_before_timestamp(
        &self,
        timestamp: u64,
        ledger_version: Version,
    ) -> Result<Version> {
        self.inner
            .get_last_version_before_timestamp(timestamp, ledger_version)
    }

    fn get_latest_epoch_state(&self) -> Result<EpochState> {
        self.inner.get_latest_epoch_state()
    }

    fn get_latest_ledger_info_option(&self) -> Result<Option<LedgerInfoWithSignatures>> {
        self.inner.get_latest_ledger_info_option()
    }

    fn get_latest_state_checkpoint_version(&self) -> Result<Option<Version>> {
        gauged_api("get_latest_state_checkpoint_version", || {
            Ok(self
                .buffered_state
                .lock()
                .state_after_checkpoint
                .current_version)
        })
    }

    fn get_state_snapshot_before(
        &self,
        next_version: Version,
    ) -> Result<Option<(Version, HashValue)>> {
        self.inner.get_state_snapshot_before(next_version)
    }

    fn get_account_transaction_summaries(
        &self,
        address: AccountAddress,
        start_version: Option<u64>,
        end_version: Option<u64>,
        limit: u64,
        ledger_version: Version,
    ) -> Result<Vec<IndexedTransactionSummary>> {
        self.inner.get_account_transaction_summaries(
            address,
            start_version,
            end_version,
            limit,
            ledger_version,
        )
    }

    fn get_state_proof_with_ledger_info(
        &self,
        known_version: u64,
        ledger_info: LedgerInfoWithSignatures,
    ) -> Result<StateProof> {
        self.inner
            .get_state_proof_with_ledger_info(known_version, ledger_info)
    }

    fn get_state_proof(&self, known_version: u64) -> Result<StateProof> {
        self.inner.get_state_proof(known_version)
    }

    fn get_state_value_by_version(
        &self,
        state_key: &StateKey,
        version: Version,
    ) -> Result<Option<StateValue>> {
        let access_path = AccessPath::try_from(state_key.clone())?;
        let account_address = access_path.address;
        let struct_tag = access_path.get_struct_tag();

        // genesis writeset 仍由真实 AptosDB 持久化，因此框架账户状态（例如访问 AptosCoin）需要透传给
        // 内部 AptosDB。内存结构只处理普通用户账户状态。
        if account_address != AccountAddress::ONE
            && struct_tag.is_some()
            && struct_tag.unwrap() == AccountResource::struct_tag()
        {
            let seq_num = match self.account_seq_num.get(&account_address).as_deref() {
                Some(seq_num) => *seq_num,
                None => {
                    let initial_seq_num = 0;
                    self.account_seq_num
                        .insert(account_address, initial_seq_num);
                    initial_seq_num
                },
            };
            let account = AccountResource::new(
                seq_num,
                vec![],
                EventHandle::new(EventKey::new(0, account_address), 0),
                EventHandle::new(EventKey::new(1, account_address), 0),
            );
            let bytes = bcs::to_bytes(&account)?;
            Ok(Some(StateValue::new_legacy(bytes.into())))
        } else {
            self.inner.get_state_value_by_version(state_key, version)
        }
    }

    fn get_state_proof_by_version_ext(
        &self,
        key_hash: &HashValue,
        version: Version,
        root_depth: usize,
    ) -> Result<SparseMerkleProofExt> {
        self.inner
            .get_state_proof_by_version_ext(key_hash, version, root_depth)
    }

    fn get_state_value_with_proof_by_version_ext(
        &self,
        key_hash: HashValue,
        version: Version,
        root_depth: usize,
    ) -> Result<(Option<StateValue>, SparseMerkleProofExt)> {
        self.inner
            .get_state_value_with_proof_by_version_ext(key_hash, version, root_depth)
    }

    fn get_pre_committed_ledger_summary(&self) -> Result<LedgerSummary> {
        // genesis 尚未执行时，需要从内部 AptosDB 取得 executed trees。因为 genesis block 会调用
        // [AptosDB::save_transactions]，该路径要求 SMT root 指针一致；从内部 DB 读取可以保证调用
        // `save_transactions` 时指针匹配。
        if self.ensure_synced_version().unwrap_or_default() == 0 {
            return self.inner.get_pre_committed_ledger_summary();
        }

        gauged_api("get_pre_committed_ledger_summary", || {
            let buffered_state = self.buffered_state.lock();
            let num_txns = buffered_state
                .current_state()
                .current_version
                .map_or(0, |v| v + 1);

            let frozen_subtrees = self.get_frozen_subtree_hashes(num_txns)?;
            let transaction_accumulator =
                Arc::new(InMemoryAccumulator::new(frozen_subtrees, num_txns)?);
            let ledger_summary = LedgerSummary::new(
                buffered_state.current_state().clone(),
                transaction_accumulator,
            );
            Ok(ledger_summary)
        })
    }

    fn get_latest_block_events(&self, num_events: usize) -> Result<Vec<EventWithVersion>> {
        self.inner.get_latest_block_events(num_events)
    }

    fn get_epoch_ending_ledger_info(&self, known_version: u64) -> Result<LedgerInfoWithSignatures> {
        self.inner.get_epoch_ending_ledger_info(known_version)
    }

    fn get_latest_version(&self) -> Result<Version> {
        gauged_api("get_latest_version", || {
            self.latest_version
                .lock()
                .ok_or_else(|| AptosDbError::NotFound("No latest version found.".to_string()))
        })
    }

    fn get_accumulator_root_hash(&self, _version: Version) -> Result<HashValue> {
        Ok(HashValue::zero())
    }

    fn get_accumulator_consistency_proof(
        &self,
        client_known_version: Option<Version>,
        ledger_version: Version,
    ) -> Result<AccumulatorConsistencyProof> {
        self.inner
            .get_accumulator_consistency_proof(client_known_version, ledger_version)
    }

    fn get_accumulator_summary(
        &self,
        ledger_version: Version,
    ) -> Result<TransactionAccumulatorSummary> {
        let num_txns = ledger_version + 1;
        let frozen_subtrees = self.get_frozen_subtree_hashes(num_txns)?;
        TransactionAccumulatorSummary::new(InMemoryAccumulator::new(frozen_subtrees, num_txns)?)
            .map_err(Into::into)
    }

    fn get_state_item_count(&self, version: Version) -> Result<usize> {
        self.inner.get_state_item_count(version)
    }

    fn get_state_value_chunk_with_proof(
        &self,
        version: Version,
        start_idx: usize,
        chunk_size: usize,
    ) -> Result<StateValueChunkWithProof> {
        self.inner
            .get_state_value_chunk_with_proof(version, start_idx, chunk_size)
    }

    fn is_state_merkle_pruner_enabled(&self) -> Result<bool> {
        self.inner.is_state_merkle_pruner_enabled()
    }

    fn get_epoch_snapshot_prune_window(&self) -> Result<usize> {
        self.inner.get_epoch_snapshot_prune_window()
    }

    fn is_ledger_pruner_enabled(&self) -> Result<bool> {
        self.inner.is_ledger_pruner_enabled()
    }

    fn get_ledger_prune_window(&self) -> Result<usize> {
        self.inner.get_ledger_prune_window()
    }

    fn get_state_storage_usage(&self, version: Option<Version>) -> Result<StateStorageUsage> {
        self.inner.get_state_storage_usage(version)
    }
}

/// 构造 [LedgerSummary] 以服务 [DbReader::get_pre_committed_ledger_summary] 请求所需的 hash reader。
impl HashReader for FakeAptosDB {
    fn get(&self, position: Position) -> anyhow::Result<HashValue> {
        self.txn_hash_by_position
            .get(&position)
            .as_deref()
            .cloned()
            .ok_or_else(|| format_err!("Position not found: {}", position))
    }
}

fn error_if_too_many_requested(num_requested: u64, max_allowed: u64) -> Result<()> {
    if num_requested > max_allowed {
        Err(AptosDbError::TooManyRequested(num_requested, max_allowed).into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::FakeAptosDB;
    use crate::{
        db::test_helper::{arb_blocks_to_commit, update_in_memory_state},
        AptosDB,
    };
    use anyhow::{anyhow, ensure, Result};
    use aptos_crypto::{hash::CryptoHash, HashValue};
    use aptos_storage_interface::{
        state_store::state_view::cached_state_view::ShardedStateCache, DbReader, DbWriter,
    };
    use aptos_temppath::TempPath;
    use aptos_types::{
        account_address::AccountAddress,
        ledger_info::LedgerInfoWithSignatures,
        transaction::{
            TransactionListWithProof, TransactionOutputListWithProof, TransactionStatus,
            TransactionToCommit, TransactionWithProof, Version,
        },
    };
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10))]

        #[test]
        fn test_save_transactions(input in arb_blocks_to_commit()) {
            let tmp_dir = TempPath::new();
            let db = FakeAptosDB::new(AptosDB::new_for_test(&tmp_dir));

            let mut in_memory_state = db
                .inner
            .get_pre_committed_ledger_summary().state;

            let mut cur_ver: Version = 0;
            for (txns_to_commit, ledger_info_with_sigs) in input.iter() {
                update_in_memory_state(&mut in_memory_state, txns_to_commit.as_slice());
                db.save_transactions(
                    txns_to_commit,
                    cur_ver,                /* first_version */
                    cur_ver.checked_sub(1), /* base_state_version */
                    Some(ledger_info_with_sigs),
                    false, /* sync_commit */
                    &in_memory_state,
                    None, // ignored
                    Some(&ShardedStateCache::default()) // ignored
                )
                .unwrap();

                assert_eq!(
                    db.get_latest_ledger_info().unwrap(),
                    *ledger_info_with_sigs
                );
                verify_committed_transactions(
                    &db,
                    txns_to_commit,
                    cur_ver,
                    ledger_info_with_sigs,
                );

                cur_ver += txns_to_commit.len() as u64;
            }
        }
    }

    fn verify_committed_transactions(
        db: &FakeAptosDB,
        txns_to_commit: &[TransactionToCommit],
        first_version: Version,
        ledger_info_with_sigs: &LedgerInfoWithSignatures,
    ) {
        let ledger_info = ledger_info_with_sigs.ledger_info();
        let ledger_version = ledger_info.version();
        assert_eq!(
            db.get_accumulator_root_hash(ledger_version).unwrap(),
            HashValue::zero(),
        );

        let mut cur_ver = first_version;
        for txn_to_commit in txns_to_commit {
            let txn_info = &*db.txn_info_by_version.get(&cur_ver).unwrap();

            // 校验 transaction hash。
            assert_eq!(
                txn_info.transaction_hash(),
                txn_to_commit.transaction().committed_hash()
            );

            if !txn_to_commit.is_state_checkpoint() {
                // 读取并校验 transaction 本体。
                let txn = txn_to_commit
                    .transaction()
                    .try_as_signed_user_txn()
                    .unwrap();
                let txn_with_proof = db
                    .get_transaction_by_hash(
                        txn_to_commit.transaction().committed_hash(),
                        ledger_version,
                        true,
                    )
                    .unwrap()
                    .unwrap();

                assert_eq!(
                    txn_with_proof.transaction.committed_hash(),
                    txn_to_commit.transaction().committed_hash()
                );

                verify_user_txn(
                    &txn_with_proof,
                    cur_ver,
                    txn.sender(),
                    txn.sequence_number(),
                )
                .unwrap();

                let txn_with_proof = db
                    .get_transaction_by_version(cur_ver, ledger_version, true)
                    .unwrap();
                verify_user_txn(
                    &txn_with_proof,
                    cur_ver,
                    txn.sender(),
                    txn.sequence_number(),
                )
                .unwrap();

                let txn_list_with_proof = db
                    .get_transactions(cur_ver, 1, ledger_version, true /* fetch_events */)
                    .unwrap();
                verify_txn_list(&txn_list_with_proof, Some(cur_ver)).unwrap();
                assert_eq!(txn_list_with_proof.transactions.len(), 1);

                let txn_output_list_with_proof = db
                    .get_transaction_outputs(cur_ver, 1, ledger_version)
                    .unwrap();
                verify_txn_outputs(&txn_output_list_with_proof, Some(cur_ver)).unwrap();
                assert_eq!(txn_output_list_with_proof.transactions_and_outputs.len(), 1);
            }
            cur_ver += 1;
        }
    }

    fn verify_user_txn(
        transaction_with_proof: &TransactionWithProof,
        version: Version,
        sender: AccountAddress,
        sequence_number: u64,
    ) -> Result<()> {
        let signed_transaction = transaction_with_proof
            .transaction
            .try_as_signed_user_txn()
            .ok_or_else(|| anyhow!("not user transaction"))?;

        ensure!(
            transaction_with_proof.version == version,
            "Version ({}) is not expected ({}).",
            transaction_with_proof.version,
            version,
        );
        ensure!(
            signed_transaction.sender() == sender,
            "Sender ({}) not expected ({}).",
            signed_transaction.sender(),
            sender,
        );
        ensure!(
            signed_transaction.sequence_number() == sequence_number,
            "Sequence number ({}) not expected ({}).",
            signed_transaction.sequence_number(),
            sequence_number,
        );

        let txn_hash = transaction_with_proof.transaction.committed_hash();
        ensure!(
            txn_hash
                == transaction_with_proof
                    .proof
                    .transaction_info()
                    .transaction_hash(),
            "Transaction hash ({}) not expected ({}).",
            txn_hash,
            transaction_with_proof
                .proof
                .transaction_info()
                .transaction_hash(),
        );

        Ok(())
    }

    fn verify_txn_outputs(
        txn_outputs_with_proof: &TransactionOutputListWithProof,
        first_transaction_output_version: Option<Version>,
    ) -> Result<()> {
        // 校验首个 transaction/output 版本一致。
        ensure!(
            txn_outputs_with_proof.get_first_output_version() == first_transaction_output_version,
            "First transaction and output version ({:?}) doesn't match given version ({:?}).",
            txn_outputs_with_proof.get_first_output_version(),
            first_transaction_output_version,
        );

        // 校验 transaction(output) 与 transaction info 数量一致。
        ensure!(
            txn_outputs_with_proof.proof.transaction_infos.len()
                == txn_outputs_with_proof.get_num_outputs(),
            "The number of TransactionInfo objects ({}) does not match the number of \
             transactions and outputs ({}).",
            txn_outputs_with_proof.proof.transaction_infos.len(),
            txn_outputs_with_proof.get_num_outputs(),
        );

        // 校验 events、status、gas used 和 transaction hash。
        itertools::zip_eq(
            &txn_outputs_with_proof.transactions_and_outputs,
            &txn_outputs_with_proof.proof.transaction_infos,
        )
        .map(|((txn, txn_output), txn_info)| {
            // 校验 transaction info 与 output 中的 gas 一致。
            ensure!(
                txn_output.gas_used() == txn_info.gas_used(),
                "The gas used in transaction output does not match the transaction info \
                     in proof. Gas used in transaction output: {}. Gas used in txn_info: {}.",
                txn_output.gas_used(),
                txn_info.gas_used(),
            );

            // 校验 transaction info 与 output 中的执行状态一致。
            ensure!(
                *txn_output.status() == TransactionStatus::Keep(txn_info.status().clone()),
                "The execution status of transaction output does not match the transaction \
                     info in proof. Status in transaction output: {:?}. Status in txn_info: {:?}.",
                txn_output.status(),
                txn_info.status(),
            );

            // 校验 transaction hash 与 transaction info 中记录的 hash 一致。
            let txn_hash = txn.committed_hash();
            ensure!(
                txn_hash == txn_info.transaction_hash(),
                "The transaction hash does not match the hash in transaction info. \
                     Transaction hash: {:x}. Transaction hash in txn_info: {:x}.",
                txn_hash,
                txn_info.transaction_hash(),
            );
            Ok(())
        })
        .collect::<Result<Vec<_>>>()?;

        Ok(())
    }

    fn verify_txn_list(
        txn_list: &TransactionListWithProof,
        first_transaction_version: Option<Version>,
    ) -> Result<()> {
        // 校验首个 transaction 版本一致。
        ensure!(
            txn_list.get_first_transaction_version() == first_transaction_version,
            "First transaction version ({:?}) doesn't match given version ({:?}).",
            txn_list.get_first_transaction_version(),
            first_transaction_version,
        );

        // 校验 transaction 与 transaction info 数量一致。
        ensure!(
            txn_list.proof.transaction_infos.len() == txn_list.get_num_transactions(),
            "The number of TransactionInfo objects ({}) does not match the number of \
             transactions ({}).",
            txn_list.proof.transaction_infos.len(),
            txn_list.get_num_transactions(),
        );

        // 校验 transaction hash 与 transaction info 中记录的 hash 一致。
        let transaction_hashes: Vec<_> =
            txn_list.transactions.iter().map(CryptoHash::hash).collect();
        itertools::zip_eq(transaction_hashes, &txn_list.proof.transaction_infos)
            .map(|(txn_hash, txn_info)| {
                ensure!(
                    txn_hash == txn_info.transaction_hash(),
                    "The hash of transaction does not match the transaction info in proof. \
                     Transaction hash: {:x}. Transaction hash in txn_info: {:x}.",
                    txn_hash,
                    txn_info.transaction_hash(),
                );
                Ok(())
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(())
    }
}
