// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    metadata_storage::database_schema::{MetadataKey, MetadataSchema, MetadataValue},
};
use anyhow::{anyhow, Result};
use aptos_logger::prelude::*;
use aptos_schemadb::{
    batch::SchemaBatch,
    define_schema,
    schema::{KeyCodec, ValueCodec},
    ColumnFamilyName, Options, DB,
};
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc, time::Instant};

/// state sync 需要的持久化 metadata 接口。
///
/// snapshot sync 会跨多次状态值写入推进；如果节点在中途崩溃，driver 需要通过这些进度
/// 判断目标 ledger info、最后持久化的 state value index 以及 snapshot 是否已经完成。
pub trait MetadataStorageInterface {
    /// 返回指定目标的 state snapshot 是否已成功提交。
    ///
    /// 如果没有记录 snapshot 进度，返回错误而不是默认未完成，避免误判恢复状态。
    fn is_snapshot_sync_complete(
        &self,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> Result<bool, Error>;

    /// 返回指定目标 snapshot sync 最后持久化的 state value index。
    ///
    /// 如果没有记录 snapshot 进度，返回错误。
    fn get_last_persisted_state_value_index(
        &self,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> Result<u64, Error>;

    /// 返回之前启动过的 snapshot sync 目标 ledger info。
    ///
    /// 从未启动 snapshot sync 时返回 `None`。
    fn previous_snapshot_sync_target(&self) -> Result<Option<LedgerInfoWithSignatures>, Error>;

    /// 更新指定目标 snapshot sync 的最后持久化 state value index。
    fn update_last_persisted_state_value_index(
        &self,
        target_ledger_info: &LedgerInfoWithSignatures,
        last_persisted_state_value_index: u64,
        snapshot_sync_completed: bool,
    ) -> Result<(), Error>;
}

/// state sync 专用 DB 目录名。
pub const STATE_SYNC_DB_NAME: &str = "state_sync_db";

/// metadata column family 名称。
const METADATA_CF_NAME: ColumnFamilyName = "metadata";

/// 基于 RocksDB 的 metadata storage 实现。
#[derive(Clone)]
pub struct PersistentMetadataStorage {
    database: Arc<DB>,
}

impl PersistentMetadataStorage {
    pub fn new<P: AsRef<Path> + Clone>(db_root_path: P) -> Self {
        // state sync DB 可在首次启动时自动创建。
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);

        // 打开独立 state sync DB，不与 AptosDB ledger/state column family 混用。
        let state_sync_db_path = db_root_path.as_ref().join(STATE_SYNC_DB_NAME);
        let instant = Instant::now();
        let database = DB::open(
            state_sync_db_path.clone(),
            "state_sync",
            vec![METADATA_CF_NAME],
            options,
        )
        .unwrap_or_else(|error| {
            panic!(
                "Failed to open/create the state sync database at: {:?}. Error: {:?}",
                state_sync_db_path, error
            )
        });
        info!(
            "Opened the state sync database at: {:?}, in {:?} ms",
            state_sync_db_path,
            instant.elapsed().as_millis()
        );

        let database = Arc::new(database);
        Self { database }
    }

    /// 返回已有 snapshot sync 进度；没有记录时返回 `None`。
    fn get_snapshot_progress(&self) -> Result<Option<StateSnapshotProgress>, Error> {
        let metadata_key = MetadataKey::StateSnapshotSync;
        let maybe_metadata_value =
            self.database
                .get::<MetadataSchema>(&metadata_key)
                .map_err(|error| {
                    Error::StorageError(format!(
                        "Failed to read metadata value for key: {:?}. Error: {:?}",
                        metadata_key, error
                    ))
                })?;
        match maybe_metadata_value {
            Some(metadata_value) => {
                let MetadataValue::StateSnapshotSync(snapshot_progress) = metadata_value;
                Ok(Some(snapshot_progress))
            },
            None => Ok(None),
        }
    }

    /// 返回指定目标 ledger info 对应的 snapshot sync 进度。
    ///
    /// 如果进度不存在或目标不匹配，返回错误，防止不同目标之间复用恢复进度。
    fn get_snapshot_progress_at_target(
        &self,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> Result<StateSnapshotProgress, Error> {
        match self.get_snapshot_progress()? {
            Some(snapshot_progress) => {
                if &snapshot_progress.target_ledger_info != target_ledger_info {
                    Err(Error::UnexpectedError(format!(
                        "Expected a snapshot progress for target {:?}, but found {:?}!",
                        target_ledger_info, snapshot_progress.target_ledger_info
                    )))
                } else {
                    Ok(snapshot_progress)
                }
            },
            None => Err(Error::StorageError(
                "No state snapshot progress was found!".into(),
            )),
        }
    }

    /// 将 metadata key/value 原子写入 DB。
    fn commit_key_value(
        &self,
        metadata_key: MetadataKey,
        metadata_value: MetadataValue,
    ) -> Result<(), Error> {
        // metadata 通过 schema batch 写入，保持与 schemadb 编码边界一致。
        let mut batch = SchemaBatch::new();
        batch
            .put::<MetadataSchema>(&metadata_key, &metadata_value)
            .map_err(|error| {
                Error::StorageError(format!(
                    "Failed to batch put the metadata key and value. Key: {:?}, Value: {:?}. Error: {:?}", metadata_key, metadata_value, error
                ))
            })?;

        // 批次写入失败会作为 storage error 返回给 driver。
        self.database.write_schemas(batch).map_err(|error| {
            Error::StorageError(format!(
                "Failed to write the metadata schema. Error: {:?}",
                error
            ))
        })
    }

    /// 在指定目录创建 state sync DB 的物理 checkpoint。
    ///
    /// checkpoint 只覆盖 state sync metadata DB，不包含 AptosDB 的账本或状态数据。
    pub fn create_checkpoint<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let start = Instant::now();
        let state_sync_db_path = path.as_ref().join(STATE_SYNC_DB_NAME);
        std::fs::remove_dir_all(&state_sync_db_path).unwrap_or(());
        self.database.create_checkpoint(&state_sync_db_path)?;
        info!(
            path = state_sync_db_path,
            time_ms = %start.elapsed().as_millis(),
            "Made StateSyncDB checkpoint."
        );
        Ok(())
    }
}

impl MetadataStorageInterface for PersistentMetadataStorage {
    fn is_snapshot_sync_complete(&self, target: &LedgerInfoWithSignatures) -> Result<bool, Error> {
        let snapshot_progress = self.get_snapshot_progress_at_target(target)?;
        Ok(snapshot_progress.snapshot_sync_completed)
    }

    fn get_last_persisted_state_value_index(
        &self,
        target: &LedgerInfoWithSignatures,
    ) -> Result<u64, Error> {
        let snapshot_progress = self.get_snapshot_progress_at_target(target)?;
        Ok(snapshot_progress.last_persisted_state_value_index)
    }

    fn previous_snapshot_sync_target(&self) -> Result<Option<LedgerInfoWithSignatures>, Error> {
        Ok(self
            .get_snapshot_progress()?
            .map(|snapshot_progress| snapshot_progress.target_ledger_info))
    }

    fn update_last_persisted_state_value_index(
        &self,
        target_ledger_info: &LedgerInfoWithSignatures,
        last_persisted_state_value_index: u64,
        snapshot_sync_completed: bool,
    ) -> Result<(), Error> {
        // 如果已有 snapshot 进度，必须确认目标相同；不同目标之间不能共享 index 进度。
        if let Some(snapshot_progress) = self.get_snapshot_progress()? {
            if target_ledger_info != &snapshot_progress.target_ledger_info {
                return Err(Error::StorageError(format!("Failed to update the last persisted state value index! \
                The given target does not match the previously stored target. Given target: {:?}, stored target: {:?}",
                    target_ledger_info, snapshot_progress.target_ledger_info
                )));
            }
        }

        // 进度记录包含目标、最后持久化 index 和完成标志。
        let metadata_key = MetadataKey::StateSnapshotSync;
        let metadata_value = MetadataValue::StateSnapshotSync(StateSnapshotProgress {
            last_persisted_state_value_index,
            snapshot_sync_completed,
            target_ledger_info: target_ledger_info.clone(),
        });

        // 覆盖写入最新 snapshot 进度。
        self.commit_key_value(metadata_key, metadata_value)
    }
}

/// state snapshot sync 的持久化进度。
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StateSnapshotProgress {
    pub target_ledger_info: LedgerInfoWithSignatures,
    pub last_persisted_state_value_index: u64,
    pub snapshot_sync_completed: bool,
}

/// state sync metadata DB 使用的 schema 编码。
pub mod database_schema {
    use super::*;

    // 定义 metadata 的物理存储 schema。
    //
    // key 是经过 bcs 序列化的 MetadataKey。
    // value 是经过 bcs 序列化的 MetadataValue。
    //
    // |<----元数据 key---->|<--元数据 value-->|
    // |   元数据 key      | 元数据 value    |
    define_schema!(MetadataSchema, MetadataKey, MetadataValue, METADATA_CF_NAME);

    /// 可写入数据库的 metadata key。
    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[repr(u8)]
    pub enum MetadataKey {
        StateSnapshotSync, // 已启动的 state snapshot sync。
    }

    /// 可写入数据库的 metadata value。
    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[repr(u8)]
    pub enum MetadataValue {
        StateSnapshotSync(StateSnapshotProgress), // state snapshot sync 进度标记。
    }

    impl KeyCodec<MetadataSchema> for MetadataKey {
        fn encode_key(&self) -> Result<Vec<u8>> {
            bcs::to_bytes(self).map_err(|error| {
                anyhow!(
                    "Failed to encode metadata key: {:?}. Error: {:?}",
                    self,
                    error
                )
            })
        }

        fn decode_key(data: &[u8]) -> Result<Self> {
            bcs::from_bytes::<MetadataKey>(data).map_err(|error| {
                anyhow!(
                    "Failed to decode metadata key: {:?}. Error: {:?}",
                    data,
                    error
                )
            })
        }
    }

    impl ValueCodec<MetadataSchema> for MetadataValue {
        fn encode_value(&self) -> Result<Vec<u8>> {
            bcs::to_bytes(self).map_err(|error| {
                anyhow!(
                    "Failed to encode metadata value: {:?}. Error: {:?}",
                    self,
                    error
                )
            })
        }

        fn decode_value(data: &[u8]) -> Result<Self> {
            bcs::from_bytes::<MetadataValue>(data).map_err(|error| {
                anyhow!(
                    "Failed to decode metadata value: {:?}. Error: {:?}",
                    data,
                    error
                )
            })
        }
    }
}
