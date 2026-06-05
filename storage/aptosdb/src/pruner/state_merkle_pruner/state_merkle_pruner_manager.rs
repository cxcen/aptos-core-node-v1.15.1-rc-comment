// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! state merkle pruner 的 manager。
//!
//! 本模块由 `AptosDB` 持有，在提交新版本后根据配置窗口推进状态 Merkle 树的裁剪目标。实际删除
//! 由后台 `PrunerWorker` 执行；manager 负责维护最小可读版本和指标，并在 fast sync 完成时写入
//! 初始 progress。

use crate::{
    metrics::{PRUNER_BATCH_SIZE, PRUNER_VERSIONS, PRUNER_WINDOW},
    pruner::{
        pruner_manager::PrunerManager,
        pruner_utils,
        pruner_worker::PrunerWorker,
        state_merkle_pruner::{generics::StaleNodeIndexSchemaTrait, StateMerklePruner},
    },
    state_merkle_db::StateMerkleDb,
};
use aptos_config::config::StateMerklePrunerConfig;
use aptos_jellyfish_merkle::StaleNodeIndex;
use aptos_schemadb::schema::KeyCodec;
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use std::{
    marker::PhantomData,
    sync::{atomic::Ordering, Arc},
};

/// `StateMerklePruner` 的 manager。
///
/// 启用时构造后台 worker，并在 drop 时关闭唤醒 channel 后 join 线程。关闭不会等待所有待裁剪
/// 工作完成，因此重启后必须以数据库中的 progress metadata 为准继续清理。
pub struct StateMerklePrunerManager<S: StaleNodeIndexSchemaTrait>
where
    StaleNodeIndex: KeyCodec<S>,
{
    /// state merkle 数据库句柄，用于读取和写入 pruner progress。
    state_merkle_db: Arc<StateMerkleDb>,
    /// state merkle 数据保留版本窗口。
    prune_window: Version,
    /// 后台 worker；为 `None` 表示配置未启用该 pruner。
    pruner_worker: Option<PrunerWorker>,
    /// state merkle 数据当前最小可读版本。
    ///
    /// 使用 `SeqCst` 让提交线程、读取路径和测试等待以统一顺序观察边界推进；真实裁剪可见性由
    /// RocksDB batch 和持久化 progress 保证。
    min_readable_version: AtomicVersion,

    _phantom: PhantomData<S>,
}

impl<S: StaleNodeIndexSchemaTrait> PrunerManager for StateMerklePrunerManager<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    type Pruner = StateMerklePruner<S>;

    fn is_pruner_enabled(&self) -> bool {
        self.pruner_worker.is_some()
    }

    fn get_prune_window(&self) -> Version {
        self.prune_window
    }

    fn get_min_readable_version(&self) -> Version {
        self.min_readable_version.load(Ordering::SeqCst)
    }

    /// 根据最新提交版本决定是否唤醒 state merkle pruner。
    ///
    /// 当最新版本已经超过 `min_readable_version + prune_window` 时，manager 将最小可读版本推进到
    /// `latest_version - prune_window`，并把该目标交给 worker。
    fn maybe_set_pruner_target_db_version(&self, latest_version: Version) {
        let min_readable_version = self.get_min_readable_version();
        if self.is_pruner_enabled() && latest_version >= min_readable_version + self.prune_window {
            self.set_pruner_target_db_version(latest_version);
        }
    }

    fn save_min_readable_version(&self, min_readable_version: Version) -> Result<()> {
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&[S::name(), "min_readable"])
            .set(min_readable_version as i64);

        self.state_merkle_db
            .write_pruner_progress(&S::progress_metadata_key(None), min_readable_version)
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

impl<S: StaleNodeIndexSchemaTrait> StateMerklePrunerManager<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    /// 创建等待裁剪命令的后台 worker。
    ///
    /// worker 通过容量为 1 的 channel 被唤醒；多次目标推进可以合并，worker 会读取最新目标版本。
    pub fn new(
        state_merkle_db: Arc<StateMerkleDb>,
        state_merkle_pruner_config: StateMerklePrunerConfig,
    ) -> Self {
        let pruner_worker = if state_merkle_pruner_config.enable {
            Some(Self::init_pruner(
                Arc::clone(&state_merkle_db),
                state_merkle_pruner_config,
            ))
        } else {
            None
        };

        let min_readable_version = pruner_utils::get_state_merkle_pruner_progress(&state_merkle_db)
            .expect("Must succeed.");

        PRUNER_VERSIONS
            .with_label_values(&[S::name(), "min_readable"])
            .set(min_readable_version as i64);

        Self {
            state_merkle_db,
            prune_window: state_merkle_pruner_config.prune_window,
            pruner_worker,
            min_readable_version: AtomicVersion::new(min_readable_version),
            _phantom: PhantomData,
        }
    }

    fn init_pruner(
        state_merkle_db: Arc<StateMerkleDb>,
        state_merkle_pruner_config: StateMerklePrunerConfig,
    ) -> PrunerWorker {
        let pruner = Arc::new(
            StateMerklePruner::<S>::new(Arc::clone(&state_merkle_db))
                .expect("Failed to create state merkle pruner."),
        );

        PRUNER_WINDOW
            .with_label_values(&[S::name()])
            .set(state_merkle_pruner_config.prune_window as i64);

        PRUNER_BATCH_SIZE
            .with_label_values(&[S::name()])
            .set(state_merkle_pruner_config.batch_size as i64);

        PrunerWorker::new(
            pruner,
            state_merkle_pruner_config.batch_size,
            "state_merkle",
        )
    }

    fn set_pruner_target_db_version(&self, latest_version: Version) {
        assert!(self.pruner_worker.is_some());

        let min_readable_version = latest_version.saturating_sub(self.prune_window);
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&[S::name(), "min_readable"])
            .set(min_readable_version as i64);

        self.pruner_worker
            .as_ref()
            .unwrap()
            .set_target_db_version(min_readable_version);
    }
}
