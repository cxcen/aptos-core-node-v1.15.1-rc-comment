// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::LedgerDb,
    metrics::{PRUNER_BATCH_SIZE, PRUNER_VERSIONS, PRUNER_WINDOW},
    pruner::{
        ledger_pruner::LedgerPruner, pruner_manager::PrunerManager, pruner_utils,
        pruner_worker::PrunerWorker,
    },
};
use aptos_config::config::LedgerPrunerConfig;
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_infallible::Mutex;
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use std::sync::{atomic::Ordering, Arc};

/// `LedgerPruner` 的 manager。
///
/// manager 持有 `AptosDB` 生命周期内的 ledger pruner worker，并在提交新版本后根据保留窗口计算
/// 可裁剪目标。它不直接删除数据，只负责维护最小可读版本、指标和 worker 唤醒。
pub(crate) struct LedgerPrunerManager {
    /// ledger 子库集合，用于 fast sync 完成时统一写入各子 pruner progress。
    ledger_db: Arc<LedgerDb>,
    /// 保留的 ledger 版本窗口，决定交易、ledger info、事件等非状态树数据至少保留多少版本。
    prune_window: Version,
    /// 后台 worker；为 `None` 表示配置未启用 ledger pruner。
    pruner_worker: Option<PrunerWorker>,
    /// 唤醒 pruner 的理想版本批次大小，避免每个提交版本都触发后台删除。
    pruning_batch_size: usize,
    /// 最近提交版本；受 mutex 保护，因为用户可见最小可行版本会和提交路径并发读取。
    latest_version: Arc<Mutex<Version>>,
    /// 展示给用户的裁剪窗口偏移，用于让用户可见边界比内部硬裁剪边界更保守。
    user_pruning_window_offset: u64,
    /// ledger 数据当前最小可读版本。
    ///
    /// 使用 `SeqCst` 读写，使提交线程、API 查询和测试轮询以同一顺序观察边界推进；实际 RocksDB
    /// 删除可见性仍由 pruner 持久化 progress 和批写入成功保证。
    min_readable_version: AtomicVersion,
}

impl PrunerManager for LedgerPrunerManager {
    type Pruner = LedgerPruner;

    fn is_pruner_enabled(&self) -> bool {
        self.pruner_worker.is_some()
    }

    fn get_prune_window(&self) -> Version {
        self.prune_window
    }

    fn get_min_readable_version(&self) -> Version {
        self.min_readable_version.load(Ordering::SeqCst)
    }

    fn get_min_viable_version(&self) -> Version {
        let min_version = self.get_min_readable_version();
        if self.is_pruner_enabled() {
            let adjusted_window = self
                .prune_window
                .saturating_sub(self.user_pruning_window_offset);
            let adjusted_cutoff = self.latest_version.lock().saturating_sub(adjusted_window);
            std::cmp::max(min_version, adjusted_cutoff)
        } else {
            min_version
        }
    }

    /// 根据最新提交版本决定是否唤醒 ledger pruner。
    ///
    /// 只有当 `latest_version` 已经超过 `min_readable_version + prune_window` 且积累了至少一个
    /// `pruning_batch_size` 的待裁剪版本时，才推进 worker 目标，避免频繁小批次删除。
    fn maybe_set_pruner_target_db_version(&self, latest_version: Version) {
        *self.latest_version.lock() = latest_version;

        let min_readable_version = self.get_min_readable_version();
        // 只有待裁剪版本数达到配置批次后才唤醒 ledger pruner，降低提交路径对后台裁剪的调度压力。
        if self.is_pruner_enabled()
            && latest_version
                >= min_readable_version + self.pruning_batch_size as u64 + self.prune_window
        {
            self.set_pruner_target_db_version(latest_version);
        }
    }

    fn save_min_readable_version(&self, min_readable_version: Version) -> Result<()> {
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "min_readable"])
            .set(min_readable_version as i64);

        self.ledger_db.write_pruner_progress(min_readable_version)
    }

    #[cfg(test)]
    fn is_pruning_pending(&self) -> bool {
        self.pruner_worker
            .as_ref()
            .is_some_and(|w| w.is_pruning_pending())
    }

    #[cfg(test)]
    fn set_worker_target_version(&self, target_version: Version) {
        self.pruner_worker
            .as_ref()
            .unwrap()
            .set_target_db_version(target_version);
    }
}

impl LedgerPrunerManager {
    /// 创建等待裁剪命令的后台 worker 线程。
    ///
    /// 线程通过 `PrunerWorker` 的唤醒 channel 接收目标推进；manager drop 时 worker 会被 join，
    /// 但未完成的裁剪范围会依赖持久化 progress 在下次启动继续。
    pub fn new(
        ledger_db: Arc<LedgerDb>,
        ledger_pruner_config: LedgerPrunerConfig,
        internal_indexer_db: Option<InternalIndexerDB>,
    ) -> Self {
        let pruner_worker = if ledger_pruner_config.enable {
            Some(Self::init_pruner(
                Arc::clone(&ledger_db),
                ledger_pruner_config,
                internal_indexer_db,
            ))
        } else {
            None
        };

        let min_readable_version =
            pruner_utils::get_ledger_pruner_progress(&ledger_db).expect("Must succeed.");

        PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "min_readable"])
            .set(min_readable_version as i64);

        Self {
            ledger_db,
            prune_window: ledger_pruner_config.prune_window,
            pruner_worker,
            pruning_batch_size: ledger_pruner_config.batch_size,
            latest_version: Arc::new(Mutex::new(min_readable_version)),
            user_pruning_window_offset: ledger_pruner_config.user_pruning_window_offset,
            min_readable_version: AtomicVersion::new(min_readable_version),
        }
    }

    fn init_pruner(
        ledger_db: Arc<LedgerDb>,
        ledger_pruner_config: LedgerPrunerConfig,
        internal_indexer_db: Option<InternalIndexerDB>,
    ) -> PrunerWorker {
        let pruner = Arc::new(
            LedgerPruner::new(ledger_db, internal_indexer_db)
                .expect("Failed to create ledger pruner."),
        );

        PRUNER_WINDOW
            .with_label_values(&["ledger_pruner"])
            .set(ledger_pruner_config.prune_window as i64);

        PRUNER_BATCH_SIZE
            .with_label_values(&["ledger_pruner"])
            .set(ledger_pruner_config.batch_size as i64);

        PrunerWorker::new(pruner, ledger_pruner_config.batch_size, "ledger")
    }

    fn set_pruner_target_db_version(&self, latest_version: Version) {
        assert!(self.pruner_worker.is_some());
        let min_readable_version = latest_version.saturating_sub(self.prune_window);
        // 先更新内存最小可读版本，读路径会立即按新边界拒绝旧请求；实际删除由 worker 异步完成，
        // 若进程在删除前退出，下次启动会从持久化 progress 继续，不会重新放宽该内存边界。
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&["ledger_pruner", "min_readable"])
            .set(min_readable_version as i64);

        self.pruner_worker
            .as_ref()
            .unwrap()
            .set_target_db_version(min_readable_version);
    }
}
