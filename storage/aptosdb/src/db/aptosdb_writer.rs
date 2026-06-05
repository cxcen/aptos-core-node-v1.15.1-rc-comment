// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(any(test, feature = "fuzzing"))]
use crate::ledger_db::transaction_auxiliary_data_db::TransactionAuxiliaryDataDb;
use crate::{
    backup::restore_utils,
    db::{aptosdb_internal::gauged_api, AptosDB},
    ledger_db::{
        ledger_metadata_db::LedgerMetadataDb, transaction_info_db::TransactionInfoDb,
        LedgerDbSchemaBatches,
    },
    metrics::{
        COMMITTED_TXNS, LATEST_TXN_VERSION, LEDGER_VERSION, NEXT_BLOCK_EPOCH, OTHER_TIMERS_SECONDS,
    },
    pruner::PrunerManager,
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        transaction_accumulator_root_hash::TransactionAccumulatorRootHashSchema,
    },
    state_store::StateStore,
};
use aptos_crypto::HashValue;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::{
    chunk_to_commit::ChunkToCommit, db_ensure as ensure, AptosDbError, DbReader, DbWriter, Result,
    StateSnapshotReceiver,
};
#[cfg(any(test, feature = "fuzzing"))]
use aptos_types::transaction::TransactionAuxiliaryData;
use aptos_types::{
    account_config::new_block_event_key,
    ledger_info::LedgerInfoWithSignatures,
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        Transaction, TransactionInfo, TransactionOutput, TransactionOutputListWithProofV2, Version,
    },
    write_set::WriteSet,
};
use rayon::prelude::*;
use std::{iter::Iterator, time::Instant};

impl DbWriter for AptosDB {
    fn pre_commit_ledger(&self, chunk: ChunkToCommit, sync_commit: bool) -> Result<()> {
        gauged_api("pre_commit_ledger", || {
            // 允许 pre-commit 与 commit 并行，但不允许多个 pre-commit 同时运行，也不允许多个
            // commit 同时运行。consensus 与 state sync 在交接写入权之前，必须等待所有执行和提交
            // 操作完成；否则两个来源会同时推进同一条版本时间线。
            let _lock = self
                .pre_commit_lock
                .try_lock()
                .expect("Concurrent committing detected.");
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["pre_commit_ledger"]);

            chunk
                .state_summary
                .latest()
                .global_state_summary
                .log_generation("db_save");

            self.pre_commit_validation(&chunk)?;
            let _new_root_hash = self.calculate_and_commit_ledger_and_state_kv(&chunk)?;

            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["save_transactions__others"]);

            self.state_store.buffered_state().lock().update(
                chunk.result_ledger_state_with_summary(),
                chunk.hot_state_updates.clone(),
                chunk.estimated_total_state_updates(),
                sync_commit || chunk.is_reconfig,
            )?;

            Ok(())
        })
    }

    fn commit_ledger(
        &self,
        version: Version,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        chunk_opt: Option<ChunkToCommit>,
    ) -> Result<()> {
        gauged_api("commit_ledger", || {
            // 允许 commit 与正在进行的 pre-commit 重叠，但 commit 之间必须串行。这里的锁用于暴露
            // 调用方协议错误，而不是替代版本范围检查；真正的连续性由 `get_and_check_commit_range`
            // 验证。
            let _lock = self
                .commit_lock
                .try_lock()
                .expect("Concurrent committing detected.");
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_ledger"]);

            let old_committed_ver = self.get_and_check_commit_range(version)?;

            let mut ledger_batch = SchemaBatch::new();
            // 若提供 ledger info，先验证并写入确认边界。
            if let Some(li) = ledger_info_with_sigs {
                self.check_and_put_ledger_info(version, li, &mut ledger_batch)?;
            }
            // 最后写入 overall commit progress，作为重启恢复时的确认进度来源。
            ledger_batch.put::<DbMetadataSchema>(
                &DbMetadataKey::OverallCommitProgress,
                &DbMetadataValue::Version(version),
            )?;
            self.ledger_db.metadata_db().write_schemas(ledger_batch)?;

            // 元数据落盘后再通知 pruner、indexer，并更新内存中的 latest ledger info。
            self.post_commit(old_committed_ver, version, ledger_info_with_sigs, chunk_opt)
        })
    }

    fn get_state_snapshot_receiver(
        &self,
        version: Version,
        expected_root_hash: HashValue,
    ) -> Result<Box<dyn StateSnapshotReceiver<StateKey, StateValue>>> {
        gauged_api("get_state_snapshot_receiver", || {
            self.state_store
                .get_snapshot_receiver(version, expected_root_hash)
        })
    }

    fn finalize_state_snapshot(
        &self,
        version: Version,
        output_with_proof: TransactionOutputListWithProofV2,
        ledger_infos: &[LedgerInfoWithSignatures],
    ) -> Result<()> {
        let (output_with_proof, persisted_aux_info) = output_with_proof.into_parts();
        gauged_api("finalize_state_snapshot", || {
            // state snapshot finalize 只接受一个 bootstrap 输出和一个对应的 transaction info；
            // 更多输出意味着调用方传入了非预期的恢复边界。
            let num_transaction_outputs = output_with_proof.get_num_outputs();
            let num_transaction_infos = output_with_proof.proof.transaction_infos.len();
            ensure!(
                num_transaction_outputs == 1,
                "Number of transaction outputs should == 1, but got: {}",
                num_transaction_outputs
            );
            ensure!(
                num_transaction_infos == 1,
                "Number of transaction infos should == 1, but got: {}",
                num_transaction_infos
            );

            // TODO(joshlind): 将 `confirm_or_save_frozen_subtrees` 纳入下方同一个 change set。

            // 使用已验证 proof 更新 transaction accumulator 的 frozen subtrees。
            let frozen_subtrees = output_with_proof
                .proof
                .ledger_info_to_transaction_infos_proof
                .left_siblings();
            restore_utils::confirm_or_save_frozen_subtrees(
                self.ledger_db.transaction_accumulator_db_raw(),
                version,
                frozen_subtrees,
                None,
            )?;

            // 后续 ledger/state 写入聚合到同一组 batch，尽量保持恢复路径的落盘边界清晰。
            let mut ledger_db_batch = LedgerDbSchemaBatches::new();
            let mut sharded_kv_batch = self.state_kv_db.new_sharded_native_batches();
            let mut state_kv_metadata_batch = SchemaBatch::new();
            // 保存目标交易、输出、transaction info 和 events。
            let (transactions, outputs): (Vec<Transaction>, Vec<TransactionOutput>) =
                output_with_proof
                    .transactions_and_outputs
                    .into_iter()
                    .unzip();
            let events = outputs
                .clone()
                .into_iter()
                .map(|output| output.events().to_vec())
                .collect::<Vec<_>>();
            let wsets: Vec<WriteSet> = outputs
                .into_iter()
                .map(|output| output.write_set().clone())
                .collect();
            let transaction_infos = output_with_proof.proof.transaction_infos;
            // state snapshot 已经恢复了该版本的 key/value，因此这里不再重复保存状态 KV。
            restore_utils::save_transactions(
                self.state_store.clone(),
                self.ledger_db.clone(),
                version,
                &transactions,
                &persisted_aux_info,
                &transaction_infos,
                &events,
                wsets,
                Some((
                    &mut ledger_db_batch,
                    &mut sharded_kv_batch,
                    &mut state_kv_metadata_batch,
                )),
                false,
            )?;

            // 保存恢复所需的 epoch ending ledger infos。
            restore_utils::save_ledger_infos(
                self.ledger_db.metadata_db(),
                ledger_infos,
                Some(&mut ledger_db_batch.ledger_metadata_db_batches),
            )?;

            ledger_db_batch
                .ledger_metadata_db_batches
                .put::<DbMetadataSchema>(
                    &DbMetadataKey::LedgerCommitProgress,
                    &DbMetadataValue::Version(version),
                )?;
            ledger_db_batch
                .ledger_metadata_db_batches
                .put::<DbMetadataSchema>(
                    &DbMetadataKey::OverallCommitProgress,
                    &DbMetadataValue::Version(version),
                )?;

            // 将 ledger change set 原子写入 DB，然后更新内存状态。
            //
            // state KV 和 SMT 应继续使用统一提交路径；这里是 snapshot 恢复的特殊入口。
            self.ledger_db.write_schemas(ledger_db_batch)?;

            self.ledger_pruner.save_min_readable_version(version)?;
            self.state_store
                .state_pruner
                .state_merkle_pruner
                .save_min_readable_version(version)?;
            self.state_store
                .state_pruner
                .epoch_snapshot_pruner
                .save_min_readable_version(version)?;
            self.state_store
                .state_pruner
                .state_kv_pruner
                .save_min_readable_version(version)?;

            restore_utils::update_latest_ledger_info(self.ledger_db.metadata_db(), ledger_infos)?;
            self.state_store.reset();

            Ok(())
        })
    }
}

impl AptosDB {
    fn pre_commit_validation(&self, chunk: &ChunkToCommit) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["save_transactions_validation"]);

        ensure!(!chunk.is_empty(), "chunk is empty, nothing to save.");

        let next_version = self.state_store.current_state_locked().next_version();
        // pre-commit 输入必须与 buffered state 的 next version 连续。若版本跳跃，说明共识或
        // state sync 在没有 reset/finish 交接的情况下写入了不属于当前前缀的 chunk。
        ensure!(
            chunk.first_version == next_version,
            "The first version passed in ({}), and the next version expected by db ({}) are inconsistent.",
            chunk.first_version,
            next_version,
        );

        Ok(())
    }

    fn calculate_and_commit_ledger_and_state_kv(&self, chunk: &ChunkToCommit) -> Result<HashValue> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["save_transactions__work"]);

        let mut new_root_hash = HashValue::zero();
        // pre-commit 会把同一 chunk 的各类数据并行写入不同 RocksDB 实例。这里不是跨 DB 原子事务：
        // 如果任一任务 panic 或进程崩溃，重启路径需要根据各子库 progress 截断/重放到一致前缀。
        // 因此调用方不能把 pre-commit 成功之前的中间状态暴露为 committed ledger。
        THREAD_MANAGER.get_non_exe_cpu_pool().scope(|s| {
            // TODO(grao): 为下面每类 DB 单独写入 progress，并在启动时修复局部落盘后的不一致。
            //
            // TODO(grao): 必要时把并行任务错误向上传播，替代当前 `unwrap` 触发 panic 的方式。
            s.spawn(|_| {
                self.commit_events(chunk.first_version, chunk.transaction_outputs)
                    .unwrap()
            });
            s.spawn(|_| {
                self.ledger_db
                    .write_set_db()
                    .commit_write_sets(chunk.first_version, chunk.transaction_outputs)
                    .unwrap()
            });
            s.spawn(|_| {
                self.ledger_db
                    .transaction_db()
                    .commit_transactions(
                        chunk.first_version,
                        chunk.transactions,
                        true, /* skip_index */
                    )
                    .unwrap()
            });
            s.spawn(|_| {
                self.ledger_db
                    .persisted_auxiliary_info_db()
                    .commit_auxiliary_info(chunk.first_version, chunk.persisted_auxiliary_infos)
                    .unwrap()
            });
            s.spawn(|_| self.commit_state_kv_and_ledger_metadata(chunk).unwrap());
            s.spawn(|_| {
                self.commit_transaction_infos(chunk.first_version, chunk.transaction_infos)
                    .unwrap()
            });
            s.spawn(|_| {
                new_root_hash = self
                    .commit_transaction_accumulator(chunk.first_version, chunk.transaction_infos)
                    .unwrap()
            });
        });

        Ok(new_root_hash)
    }

    fn commit_state_kv_and_ledger_metadata(&self, chunk: &ChunkToCommit) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_state_kv_and_ledger_metadata"]);

        let mut ledger_metadata_batch = SchemaBatch::new();
        let mut sharded_state_kv_batches = self.state_kv_db.new_sharded_native_batches();

        self.state_store.put_state_updates(
            chunk.state,
            &chunk.state_update_refs.per_version,
            chunk.state_reads,
            &mut ledger_metadata_batch,
            &mut sharded_state_kv_batches,
        )?;

        let hot_state_kv_db = self
            .hot_state_kv_db
            .as_ref()
            .expect("hot_state_kv_db must exist on the write path");
        let mut sharded_hot_state_kv_batches = hot_state_kv_db.new_sharded_native_batches();
        StateStore::put_hot_state_updates(
            chunk.hot_state_updates,
            &mut sharded_hot_state_kv_batches,
        )?;

        // 从 `NewBlockEvent` 中提取 block index，使后续可按 block height/version 反查边界。
        for (i, txn_out) in chunk.transaction_outputs.iter().enumerate() {
            for event in txn_out.events() {
                if let Some(event_key) = event.event_key() {
                    if *event_key == new_block_event_key() {
                        let version = chunk.first_version + i as Version;
                        LedgerMetadataDb::put_block_info(
                            version,
                            event,
                            &mut ledger_metadata_batch,
                        )?;
                    }
                }
            }
        }

        ledger_metadata_batch
            .put::<DbMetadataSchema>(
                &DbMetadataKey::LedgerCommitProgress,
                &DbMetadataValue::Version(chunk.expect_last_version()),
            )
            .unwrap();

        let _timer =
            OTHER_TIMERS_SECONDS.timer_with(&["commit_state_kv_and_ledger_metadata___commit"]);
        // ledger metadata、cold state KV 和 hot state KV 仍然分属不同 DB。每个子库在自己的 batch 中
        // 写 progress，重启时 `sync_commit_progress` 会用这些 progress 找出共同前缀并清理多写数据。
        // 这里写入 `LedgerCommitProgress` 只表示 pre-commit 的 ledger 侧进度，不等同于
        // `OverallCommitProgress` 的最终确认。
        rayon::scope(|s| {
            s.spawn(|_| {
                self.ledger_db
                    .metadata_db()
                    .write_schemas(ledger_metadata_batch)
                    .unwrap();
            });
            s.spawn(|_| {
                self.state_kv_db
                    .commit(chunk.expect_last_version(), None, sharded_state_kv_batches)
                    .unwrap();
            });
            s.spawn(|_| {
                hot_state_kv_db
                    .commit(
                        chunk.expect_last_version(),
                        None,
                        sharded_hot_state_kv_batches,
                    )
                    .unwrap();
            });
        });

        Ok(())
    }

    fn commit_events(
        &self,
        first_version: Version,
        transaction_outputs: &[TransactionOutput],
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_events"]);

        let chunk_size = transaction_outputs.len() / 4 + 1;
        let batches = transaction_outputs
            .par_chunks(chunk_size)
            .enumerate()
            .map(|(chunk_idx, chunk)| {
                let mut batch = self.ledger_db.event_db().db().new_native_batch();
                let chunk_first_ver = first_version + (chunk_size * chunk_idx) as u64;
                chunk.iter().enumerate().try_for_each(|(i, txn_out)| {
                    self.ledger_db.event_db().put_events(
                        chunk_first_ver + i as Version,
                        txn_out.events(),
                        true, /* skip_index */
                        &mut batch,
                    )
                })?;
                Ok(batch)
            })
            .collect::<Result<Vec<_>>>()?;

        {
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_events___commit"]);
            for batch in batches {
                self.ledger_db.event_db().db().write_schemas(batch)?
            }
            Ok(())
        }
    }

    pub(super) fn commit_transaction_accumulator(
        &self,
        first_version: Version,
        transaction_infos: &[TransactionInfo],
    ) -> Result<HashValue> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_accumulator"]);

        let num_txns = transaction_infos.len() as Version;

        let mut batch = SchemaBatch::new();
        let root_hash = self
            .ledger_db
            .transaction_accumulator_db()
            .put_transaction_accumulator(first_version, transaction_infos, &mut batch)?;

        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_accumulator___commit"]);
        self.ledger_db
            .transaction_accumulator_db()
            .write_schemas(batch)?;

        let mut batch = SchemaBatch::new();
        let all_versions: Vec<_> = (first_version..first_version + num_txns).collect();
        THREAD_MANAGER
            .get_non_exe_cpu_pool()
            .install(|| -> Result<()> {
                let all_root_hashes = all_versions
                    .into_par_iter()
                    .with_min_len(64)
                    .map(|version| {
                        self.ledger_db
                            .transaction_accumulator_db()
                            .get_root_hash(version)
                    })
                    .collect::<Result<Vec<_>>>()?;
                all_root_hashes
                    .iter()
                    .enumerate()
                    .try_for_each(|(i, hash)| {
                        let version = first_version + i as u64;
                        batch.put::<TransactionAccumulatorRootHashSchema>(&version, hash)
                    })?;
                self.ledger_db
                    .transaction_accumulator_db()
                    .write_schemas(batch)
            })?;

        Ok(root_hash)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(super) fn commit_transaction_auxiliary_data<'a>(
        &self,
        first_version: Version,
        auxiliary_data: impl IntoIterator<Item = &'a TransactionAuxiliaryData>,
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_auxiliary_data"]);

        let mut batch = SchemaBatch::new();
        auxiliary_data
            .into_iter()
            .enumerate()
            .try_for_each(|(i, aux_data)| -> Result<()> {
                TransactionAuxiliaryDataDb::put_transaction_auxiliary_data(
                    first_version + i as Version,
                    aux_data,
                    &mut batch,
                )?;

                Ok(())
            })?;

        let _timer =
            OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_auxiliary_data___commit"]);
        self.ledger_db
            .transaction_auxiliary_data_db()
            .write_schemas(batch)
    }

    pub(super) fn commit_transaction_infos(
        &self,
        first_version: Version,
        txn_infos: &[TransactionInfo],
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_infos"]);

        let mut batch = SchemaBatch::new();
        txn_infos
            .iter()
            .enumerate()
            .try_for_each(|(i, txn_info)| -> Result<()> {
                let version = first_version + i as u64;
                TransactionInfoDb::put_transaction_info(version, txn_info, &mut batch)?;

                Ok(())
            })?;

        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transaction_infos___commit"]);
        self.ledger_db.transaction_info_db().write_schemas(batch)
    }

    fn get_and_check_commit_range(&self, version_to_commit: Version) -> Result<Option<Version>> {
        let old_committed_ver = self.ledger_db.metadata_db().get_synced_version()?;
        let pre_committed_ver = self.state_store.current_state_locked().version();
        // commit 只能把确认边界推进到已经 pre-committed 的前缀内。`old_committed_ver` 来自
        // OverallCommitProgress，是重启后仍可信的确认进度；`pre_committed_ver` 来自 buffered state，
        // 表示当前内存/DB 已准备好的上界。
        ensure!(
            old_committed_ver.is_none() || version_to_commit >= old_committed_ver.unwrap(),
            "Version too old to commit. Committed: {:?}; Trying to commit with LI: {}",
            old_committed_ver,
            version_to_commit,
        );
        ensure!(
            pre_committed_ver.is_some() && version_to_commit <= pre_committed_ver.unwrap(),
            "Version too new to commit. Pre-committed: {:?}, Trying to commit with LI: {}",
            pre_committed_ver,
            version_to_commit,
        );
        Ok(old_committed_ver)
    }

    fn check_and_put_ledger_info(
        &self,
        version: Version,
        ledger_info_with_sig: &LedgerInfoWithSignatures,
        ledger_batch: &mut SchemaBatch,
    ) -> Result<(), AptosDbError> {
        let ledger_info = ledger_info_with_sig.ledger_info();

        // ledger info 必须确认本次 commit 请求的目标版本。
        ensure!(
            ledger_info.version() == version,
            "Version in LedgerInfo doesn't match last version. {:?} vs {:?}",
            ledger_info.version(),
            version,
        );

        // ledger info 中的 transaction accumulator root 必须与 pre-commit 已写入的 root 一致。
        let db_root_hash = self
            .ledger_db
            .transaction_accumulator_db()
            .get_root_hash(version)?;
        let li_root_hash = ledger_info_with_sig
            .ledger_info()
            .transaction_accumulator_hash();
        ensure!(
            db_root_hash == li_root_hash,
            "Root hash pre-committed doesn't match LedgerInfo. pre-commited: {:?} vs in LedgerInfo: {:?}",
            db_root_hash,
            li_root_hash,
        );

        // 新 ledger info 的 epoch 必须紧接当前已知 epoch，不能跳过历史。
        let current_epoch = self
            .ledger_db
            .metadata_db()
            .get_latest_ledger_info_option()
            .map_or(0, |li| li.ledger_info().next_block_epoch());
        ensure!(
            ledger_info_with_sig.ledger_info().epoch() == current_epoch,
            "Gap in epoch history. Trying to put in LedgerInfo in epoch: {}, current epoch: {}",
            ledger_info_with_sig.ledger_info().epoch(),
            current_epoch,
        );

        // epoch 结束版本必须已经持久化 state checkpoint，否则下个 epoch 启动无法锚定状态根。
        if ledger_info_with_sig.ledger_info().ends_epoch() {
            let state_snapshot = self.state_store.get_state_snapshot_before(version + 1)?;
            ensure!(
                state_snapshot.is_some() && state_snapshot.as_ref().unwrap().0 == version,
                "State checkpoint not persisted at the end of the epoch, version {}, next_epoch {}, snapshot in db: {:?}",
                version,
                ledger_info_with_sig.ledger_info().next_block_epoch(),
                state_snapshot,
            );
        }

        // 所有校验通过后，把 ledger info 加入同一个 metadata batch。
        self.ledger_db
            .metadata_db()
            .put_ledger_info(ledger_info_with_sig, ledger_batch)?;
        Ok(())
    }

    fn post_commit(
        &self,
        old_committed_version: Option<Version>,
        version: Version,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        _chunk_opt: Option<ChunkToCommit>,
    ) -> Result<()> {
        // commit 进度前移后，再推进指标、通知订阅者并唤醒 pruner。没有新交易时不更新这些目标，
        // 避免重复通知导致裁剪线程做无意义工作。
        if old_committed_version.is_none() || version > old_committed_version.unwrap() {
            let first_version = old_committed_version.map_or(0, |v| v + 1);
            let num_txns = version + 1 - first_version;

            COMMITTED_TXNS.inc_by(num_txns);
            LATEST_TXN_VERSION.set(version as i64);
            if let Some(update_sender) = &self.update_subscriber {
                update_sender
                    .send((Instant::now(), version))
                    .map_err(|err| {
                        AptosDbError::Other(format!("Failed to send update to subscriber: {}", err))
                    })?;
            }
            // 激活 ledger pruner 与 state KV pruner。state merkle pruner 由 snapshot 异步线程在
            // 对应 state snapshot 持久化后激活，因为只有那时 stale node 才有安全裁剪边界。
            self.ledger_pruner
                .maybe_set_pruner_target_db_version(version);
            self.state_store
                .state_pruner
                .state_kv_pruner
                .maybe_set_pruner_target_db_version(version);
            if let Some(pruner) = &self.state_store.state_pruner.hot_state_kv_pruner {
                pruner.maybe_set_pruner_target_db_version(version);
            }
        }

        // 所有持久化和通知成功后，更新内存中的 latest ledger info 与指标。
        if let Some(x) = ledger_info_with_sigs {
            self.ledger_db
                .metadata_db()
                .set_latest_ledger_info(x.clone());

            LEDGER_VERSION.set(x.ledger_info().version() as i64);
            NEXT_BLOCK_EPOCH.set(x.ledger_info().next_block_epoch() as i64);
        }

        Ok(())
    }
}
