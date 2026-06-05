// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod event_store_pruner;
mod ledger_metadata_pruner;
pub(crate) mod ledger_pruner_manager;
mod persisted_auxiliary_info_pruner;
mod transaction_accumulator_pruner;
mod transaction_auxiliary_data_pruner;
mod transaction_info_pruner;
mod transaction_pruner;
mod write_set_pruner;

use crate::{
    ledger_db::LedgerDb,
    metrics::PRUNER_VERSIONS,
    pruner::{
        db_pruner::DBPruner,
        db_sub_pruner::DBSubPruner,
        ledger_pruner::{
            event_store_pruner::EventStorePruner, ledger_metadata_pruner::LedgerMetadataPruner,
            persisted_auxiliary_info_pruner::PersistedAuxiliaryInfoPruner,
            transaction_accumulator_pruner::TransactionAccumulatorPruner,
            transaction_auxiliary_data_pruner::TransactionAuxiliaryDataPruner,
            transaction_info_pruner::TransactionInfoPruner, transaction_pruner::TransactionPruner,
            write_set_pruner::WriteSetPruner,
        },
    },
    transaction_store::TransactionStore,
};
use anyhow::anyhow;
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_logger::info;
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use rayon::prelude::*;
use std::{
    cmp::min,
    sync::{atomic::Ordering, Arc},
};

pub const LEDGER_PRUNER_NAME: &str = "ledger_pruner";

/// ledger 数据裁剪器，负责状态树之外的所有账本子表。
///
/// `LedgerPruner` 由 `LedgerPrunerManager` 创建并交给 `PrunerWorker` 后台驱动。它先裁剪
/// `LedgerMetadataPruner`，再并行裁剪交易、事件、写集、交易信息和辅助数据等子 pruner；只有
/// 所有子 pruner 在同一 `[progress, target)` 范围成功后，才推进内存 progress 和指标。
pub(crate) struct LedgerPruner {
    /// pruner 需要追到的目标版本。
    ///
    /// worker 线程和提交线程都会访问该原子值；当前实现使用 `SeqCst`，让目标推进、progress 观察
    /// 和测试等待形成单一全局顺序，避免调试时出现目标已写入但 worker 观测顺序不清晰的问题。
    target_version: AtomicVersion,

    /// 已完成裁剪的版本边界。
    ///
    /// 该值与持久化 metadata progress 保持同步；`SeqCst` 用于让 manager、worker 和测试轮询以
    /// 同一顺序观察 progress，不承载 RocksDB 写入可见性的内存同步。
    progress: AtomicVersion,

    /// ledger metadata 子 pruner，负责记录全局 ledger pruner progress。
    ledger_metadata_pruner: Box<LedgerMetadataPruner>,

    /// 其他 ledger 子表 pruner；每一轮裁剪会在后台线程池中并行执行。
    sub_pruners: Vec<Box<dyn DBSubPruner + Send + Sync>>,
}

impl DBPruner for LedgerPruner {
    fn name(&self) -> &'static str {
        LEDGER_PRUNER_NAME
    }

    fn prune(&self, max_versions: usize) -> Result<Version> {
        let mut progress = self.progress();
        let target_version = self.target_version();

        while progress < target_version {
            let current_batch_target_version =
                min(progress + max_versions as Version, target_version);

            info!(
                progress = progress,
                target_version = current_batch_target_version,
                "Pruning ledger data."
            );
            self.ledger_metadata_pruner
                .prune(progress, current_batch_target_version)?;

            THREAD_MANAGER.get_background_pool().install(|| {
                self.sub_pruners.par_iter().try_for_each(|sub_pruner| {
                    sub_pruner
                        .prune(progress, current_batch_target_version)
                        .map_err(|err| anyhow!("{} failed to prune: {err}", sub_pruner.name()))
                })
            })?;

            progress = current_batch_target_version;
            self.record_progress(progress);
            info!(progress = progress, "Pruning ledger data is done.");
        }

        Ok(target_version)
    }

    fn progress(&self) -> Version {
        self.progress.load(Ordering::SeqCst)
    }

    fn set_target_version(&self, target_version: Version) {
        self.target_version.store(target_version, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "target"])
            .set(target_version as i64);
    }

    fn target_version(&self) -> Version {
        self.target_version.load(Ordering::SeqCst)
    }

    fn record_progress(&self, progress: Version) {
        self.progress.store(progress, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "progress"])
            .set(progress as i64);
    }
}

impl LedgerPruner {
    pub fn new(
        ledger_db: Arc<LedgerDb>,
        internal_indexer_db: Option<InternalIndexerDB>,
    ) -> Result<Self> {
        info!(name = LEDGER_PRUNER_NAME, "Initializing...");

        let ledger_metadata_pruner = Box::new(
            LedgerMetadataPruner::new(ledger_db.metadata_db_arc())
                .expect("Failed to initialize ledger_metadata_pruner."),
        );

        let metadata_progress = ledger_metadata_pruner.progress()?;

        info!(
            metadata_progress = metadata_progress,
            "Created ledger metadata pruner, start catching up all sub pruners."
        );

        let transaction_store = Arc::new(TransactionStore::new(Arc::clone(&ledger_db)));

        let event_store_pruner = Box::new(EventStorePruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
            internal_indexer_db.clone(),
        )?);
        let persisted_auxiliary_info_pruner = Box::new(PersistedAuxiliaryInfoPruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
        )?);
        let transaction_accumulator_pruner = Box::new(TransactionAccumulatorPruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
        )?);

        let transaction_auxiliary_data_pruner = Box::new(TransactionAuxiliaryDataPruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
        )?);

        let transaction_info_pruner = Box::new(TransactionInfoPruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
        )?);
        let transaction_pruner = Box::new(TransactionPruner::new(
            Arc::clone(&transaction_store),
            Arc::clone(&ledger_db),
            metadata_progress,
            internal_indexer_db,
        )?);
        let write_set_pruner = Box::new(WriteSetPruner::new(
            Arc::clone(&ledger_db),
            metadata_progress,
        )?);

        let pruner = LedgerPruner {
            target_version: AtomicVersion::new(metadata_progress),
            progress: AtomicVersion::new(metadata_progress),
            ledger_metadata_pruner,
            sub_pruners: vec![
                event_store_pruner,
                persisted_auxiliary_info_pruner,
                transaction_accumulator_pruner,
                transaction_auxiliary_data_pruner,
                transaction_info_pruner,
                transaction_pruner,
                write_set_pruner,
            ],
        };

        info!(
            name = pruner.name(),
            progress = metadata_progress,
            "Initialized."
        );

        Ok(pruner)
    }
}
