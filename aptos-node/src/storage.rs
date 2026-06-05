// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{anyhow, Result};
use aptos_backup_service::start_backup_service;
use aptos_config::{config::NodeConfig, utils::get_genesis_txn};
use aptos_db::{fast_sync_storage_wrapper::FastSyncStorageWrapper, AptosDB};
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_executor::db_bootstrapper::maybe_bootstrap;
use aptos_indexer_grpc_table_info::internal_indexer_db_service::InternalIndexerDBService;
use aptos_logger::{debug, info};
use aptos_storage_interface::{DbReader, DbReaderWriter};
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures, transaction::Version, waypoint::Waypoint,
};
use aptos_vm::aptos_vm::AptosVMBlockExecutor;
use either::Either;
use std::{fs, path::Path, sync::Arc, time::Instant};
use tokio::{
    runtime::Runtime,
    sync::watch::{channel, Receiver as WatchReceiver},
};
pub(crate) fn maybe_apply_genesis(
    db_rw: &DbReaderWriter,
    node_config: &NodeConfig,
) -> Result<Option<LedgerInfoWithSignatures>> {
    // 优先使用 execution.storage 中的 genesis waypoint；缺失时回退到 base waypoint。
    // genesis 只应在空库或尚未完成 bootstrap 的库上应用，`maybe_bootstrap` 会负责判断
    // 是否需要真正写入。这里返回的 ledger info 代表本次启动新应用的 genesis 提交结果。
    let genesis_waypoint = node_config
        .execution
        .genesis_waypoint
        .as_ref()
        .unwrap_or(&node_config.base.waypoint)
        .genesis_waypoint();
    if let Some(genesis) = get_genesis_txn(node_config) {
        let ledger_info_opt =
            maybe_bootstrap::<AptosVMBlockExecutor>(db_rw, genesis, genesis_waypoint)
                .map_err(|err| anyhow!("DB failed to bootstrap {}", err))?;
        Ok(ledger_info_opt)
    } else {
        info ! ("Genesis txn not provided! This is fine only if you don't expect to apply it. Otherwise, the config is incorrect!");
        Ok(None)
    }
}

#[cfg(not(feature = "consensus-only-perf-test"))]
pub(crate) fn bootstrap_db(
    node_config: &NodeConfig,
) -> Result<(
    Arc<dyn DbReader>,
    DbReaderWriter,
    Option<Runtime>,
    Option<InternalIndexerDB>,
    Option<WatchReceiver<(Instant, Version)>>,
)> {
    let internal_indexer_db = InternalIndexerDBService::get_indexer_db(node_config);
    let (update_sender, update_receiver) = if internal_indexer_db.is_some() {
        let (sender, receiver) = channel::<(Instant, Version)>((Instant::now(), 0 as Version));
        (Some(sender), Some(receiver))
    } else {
        (None, None)
    };

    let (aptos_db_reader, db_rw, backup_service) = match FastSyncStorageWrapper::initialize_dbs(
        node_config,
        internal_indexer_db.clone(),
        update_sender,
    )? {
        Either::Left(db) => {
            let (db_arc, db_rw) = DbReaderWriter::wrap(db);
            let db_backup_service = start_backup_service(
                node_config.storage.backup_service_address,
                db_arc.clone(),
                node_config.storage.backup_service_runtime_threads,
            );
            maybe_apply_genesis(&db_rw, node_config)?;
            (db_arc as Arc<dyn DbReader>, db_rw, Some(db_backup_service))
        },
        Either::Right(fast_sync_db_wrapper) => {
            let temp_db = fast_sync_db_wrapper.get_temporary_db_with_genesis();
            maybe_apply_genesis(&DbReaderWriter::from_arc(temp_db), node_config)?;
            let (db_arc, db_rw) = DbReaderWriter::wrap(fast_sync_db_wrapper);
            let fast_sync_db = db_arc.get_fast_sync_db();
            // FastSyncDB 需要 epoch 0 的 ledger info 来证明临时 genesis DB 与正式 fast sync
            // DB 的来源一致。该 ledger info 只建立到 genesis 的 provenance，不代表节点已
            // 同步到最新链状态。
            let ledger_info = db_arc
                .get_temporary_db_with_genesis()
                .get_epoch_ending_ledger_info(0)
                .expect("Genesis ledger info must exist");

            if fast_sync_db
                .get_latest_ledger_info_option()
                .expect("should returns Ok results")
                .is_none()
            {
                // fast sync DB 为空时，先写入 genesis ledger info，使后续同步可以从明确的
                // epoch 0 边界开始验证。
                fast_sync_db.commit_genesis_ledger_info(&ledger_info)?;
            }
            let db_backup_service = start_backup_service(
                node_config.storage.backup_service_address,
                fast_sync_db,
                node_config.storage.backup_service_runtime_threads,
            );
            (db_arc as Arc<dyn DbReader>, db_rw, Some(db_backup_service))
        },
    };
    Ok((
        aptos_db_reader,
        db_rw,
        backup_service,
        internal_indexer_db,
        update_receiver,
    ))
}

/// consensus-only 模式下返回基于内存包装的 `FakeAptosDB`，且不启动 backup service。
///
/// 该模式用于共识性能测试，不提供完整持久化语义。底层仍打开普通 AptosDB 以复用存储
/// 接口，但通过 fake DB 隔离提交路径，调用方不能把它当作生产节点数据库。
#[cfg(feature = "consensus-only-perf-test")]
pub(crate) fn bootstrap_db(
    node_config: &NodeConfig,
) -> Result<(Arc<dyn DbReader>, DbReaderWriter, Option<Runtime>)> {
    use aptos_db::db::fake_aptosdb::FakeAptosDB;

    let aptos_db = AptosDB::open(
        node_config.storage.get_dir_paths(),
        false, /* readonly */
        node_config.storage.storage_pruner_config,
        node_config.storage.rocksdb_configs,
        node_config.storage.buffered_state_target_items,
        node_config.storage.max_num_nodes_per_lru_cache_shard,
        None,
        node_config.storage.hot_state_config,
    )
    .map_err(|err| anyhow!("DB failed to open {}", err))?;
    let (aptos_db, db_rw) = DbReaderWriter::wrap(FakeAptosDB::new(aptos_db));
    maybe_apply_genesis(&db_rw, node_config)?;
    Ok((aptos_db, db_rw, None))
}

/// 为 AptosDB、ConsensusDB 和 StateSyncDB 创建 RocksDB checkpoint，并切换工作目录。
///
/// checkpoint 会把当前数据目录复制到新的 `working_dir`，随后节点在新目录上运行，从而
/// 避免测试或本地实验修改原始数据。该能力目前只作为测试辅助使用；切换 data dir 后，
/// 后续存储、共识和 state sync metadata 都会从 checkpoint 目录打开。
fn create_rocksdb_checkpoint_and_change_working_dir(
    node_config: &mut NodeConfig,
    working_dir: impl AsRef<Path>,
) {
    // 先记录源目录，再把配置的数据目录切到 checkpoint 目录；后续打开 DB 都会使用新路径。
    let source_dir = node_config.storage.dir();
    node_config.set_data_dir(working_dir.as_ref().to_path_buf());
    let checkpoint_dir = node_config.storage.dir();
    assert!(source_dir != checkpoint_dir);

    // 创建 checkpoint 目标目录。目录存在性错误会直接 panic，避免静默覆盖或落到旧路径。
    fs::create_dir_all(&checkpoint_dir).unwrap();

    // 创建主 AptosDB checkpoint，覆盖 ledger、state merkle 和 state kv 等存储列族。
    AptosDB::create_checkpoint(&source_dir, &checkpoint_dir)
        .expect("AptosDB checkpoint creation failed.");

    // 创建 consensus DB checkpoint，保证共识持久化状态与主库版本边界一致。
    aptos_consensus::create_checkpoint(&source_dir, &checkpoint_dir)
        .expect("ConsensusDB checkpoint creation failed.");

    // 创建 state sync metadata checkpoint，保留同步 driver 的恢复进度。
    let state_sync_db =
        aptos_state_sync_driver::metadata_storage::PersistentMetadataStorage::new(&source_dir);
    state_sync_db
        .create_checkpoint(&checkpoint_dir)
        .expect("StateSyncDB checkpoint creation failed.");
}

/// 处理 checkpoint、打开存储、启动 backup service、应用 genesis，并返回启动所需 handle。
///
/// 返回的 `DbReaderWriter` 会被 execution、state sync、API、mempool 和 storage service
/// 共享；backup runtime 需要由外层持有以保持服务存活；waypoint 始终来自配置中的
/// genesis waypoint，供 state sync 和执行路径建立初始信任边界。
pub fn initialize_database_and_checkpoints(
    node_config: &mut NodeConfig,
) -> Result<(
    DbReaderWriter,
    Option<Runtime>,
    Waypoint,
    Option<InternalIndexerDB>,
    Option<WatchReceiver<(Instant, Version)>>,
)> {
    // 测试场景可要求先创建 RocksDB checkpoint 并把节点切到临时工作目录。
    if let Some(working_dir) = node_config.base.working_dir.clone() {
        create_rocksdb_checkpoint_and_change_working_dir(node_config, working_dir);
    }

    // 打开数据库并完成可能的 genesis bootstrap；该步骤必须先于 VM 配置和服务启动完成。
    let instant = Instant::now();
    let (_aptos_db, db_rw, backup_service, indexer_db_opt, update_receiver) =
        bootstrap_db(node_config)?;

    // 记录存储启动耗时，便于区分 DB 打开、genesis 和 backup service 启动导致的延迟。
    debug!(
        "Storage service started in {} ms",
        instant.elapsed().as_millis()
    );

    Ok((
        db_rw,
        backup_service,
        node_config.base.waypoint.genesis_waypoint(),
        indexer_db_opt,
        update_receiver,
    ))
}
