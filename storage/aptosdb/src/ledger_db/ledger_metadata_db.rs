// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    schema::{
        block_by_version::BlockByVersionSchema,
        block_info::BlockInfoSchema,
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        epoch_by_version::EpochByVersionSchema,
        ledger_info::LedgerInfoSchema,
        version_data::VersionDataSchema,
    },
    utils::{get_progress, iterators::EpochEndingLedgerInfoIter},
};
use anyhow::anyhow;
use aptos_schemadb::{batch::SchemaBatch, ReadOptions, DB};
use aptos_storage_interface::{block_info::BlockInfo, db_ensure as ensure, AptosDbError, Result};
use aptos_types::{
    account_config::NewBlockEvent, block_info::BlockHeight, contract_event::ContractEvent,
    epoch_state::EpochState, ledger_info::LedgerInfoWithSignatures,
    state_store::state_storage_usage::StateStorageUsage, transaction::Version,
};
use arc_swap::ArcSwap;
use std::{ops::Deref, path::Path, sync::Arc};

fn get_latest_ledger_info_in_db_impl(db: &DB) -> Result<Option<LedgerInfoWithSignatures>> {
    let mut iter = db.iter::<LedgerInfoSchema>()?;
    iter.seek_to_last();
    Ok(iter.next().transpose()?.map(|(_, v)| v))
}

#[derive(Debug)]
pub(crate) struct LedgerMetadataDb {
    db: Arc<DB>,

    /// 内存中的最新 `LedgerInfoWithSignatures` 缓存。
    ///
    /// 读路径几乎每次都需要最新 ledger info 来确定响应的证明边界，因此这里用 `ArcSwap` 做无锁
    /// 读取，避免频繁访问 RocksDB 和反序列化。每次新的 ledger info 持久化后都必须同步更新该
    /// 缓存；读取者拿到的是 `Arc` 指向对象的克隆，不会借用 `LedgerMetadataDb` 内部可变状态。
    latest_ledger_info: ArcSwap<Option<LedgerInfoWithSignatures>>,
}

impl LedgerMetadataDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        let latest_ledger_info = get_latest_ledger_info_in_db_impl(&db).expect("DB read failed.");
        let latest_ledger_info = ArcSwap::from(Arc::new(latest_ledger_info));

        Self {
            db,
            latest_ledger_info,
        }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::LedgerPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(crate) fn db(&self) -> &DB {
        &self.db
    }

    pub(super) fn db_arc(&self) -> Arc<DB> {
        Arc::clone(&self.db)
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }

    pub(crate) fn get_synced_version(&self) -> Result<Option<Version>> {
        get_progress(&self.db, &DbMetadataKey::OverallCommitProgress)
    }

    pub(crate) fn get_ledger_commit_progress(&self) -> Result<Version> {
        get_progress(&self.db, &DbMetadataKey::LedgerCommitProgress)?
            .ok_or_else(|| AptosDbError::NotFound("No LedgerCommitProgress in db.".to_string()))
    }

    pub(crate) fn get_pruner_progress(&self) -> Result<Version> {
        get_progress(&self.db, &DbMetadataKey::LedgerPrunerProgress)?
            .ok_or_else(|| AptosDbError::NotFound("No LedgerPrunerProgress in db.".to_string()))
    }
}

/// `LedgerInfo` 相关读写接口。
impl LedgerMetadataDb {
    /// 返回当前缓存的最新 ledger info；数据库尚无记录时返回 `None`。
    ///
    /// 该方法只读取 `ArcSwap`，不会触发 RocksDB IO。返回对象为克隆值，调用方可以跨线程持有。
    pub(crate) fn get_latest_ledger_info_option(&self) -> Option<LedgerInfoWithSignatures> {
        let ledger_info_ptr = self.latest_ledger_info.load();
        let ledger_info: &Option<_> = ledger_info_ptr.deref();
        ledger_info.clone()
    }

    /// 返回当前最新 ledger info；缺失时报告 `NotFound`。
    ///
    /// 上层 API 与状态同步通常需要一个明确的证明边界，不能把缺失静默解释为版本 `0`。
    pub(crate) fn get_latest_ledger_info(&self) -> Result<LedgerInfoWithSignatures> {
        self.get_latest_ledger_info_option()
            .ok_or_else(|| AptosDbError::NotFound(String::from("Genesis LedgerInfo")))
    }

    /// 返回指定 epoch 的最后一个 ledger info。
    ///
    /// `LedgerInfoSchema` 以 epoch 为 key，保存的是该 epoch 结束时的签名 ledger info；
    /// 如果 epoch 仍未结束或数据已被裁剪，则返回 `NotFound`。
    pub(crate) fn get_latest_ledger_info_in_epoch(
        &self,
        epoch: u64,
    ) -> Result<LedgerInfoWithSignatures> {
        self.db
            .get::<LedgerInfoSchema>(&epoch)?
            .ok_or_else(|| AptosDbError::NotFound(format!("Last LedgerInfo of epoch {epoch}")))
    }

    /// 返回 epoch ending ledger info 迭代器，范围为 `[start_epoch, end_epoch)`。
    ///
    /// 该范围用于状态同步证明 epoch 变更；每个元素都代表前一个 epoch 的结束和下一个 epoch
    /// validator set 的生效边界。迭代器借用数据库 handle，不能越过 `self` 生命周期。
    pub(crate) fn get_epoch_ending_ledger_info_iter(
        &self,
        start_epoch: u64,
        end_epoch: u64,
    ) -> Result<EpochEndingLedgerInfoIter<'_>> {
        self.get_epoch_ending_ledger_info_iter_with_opts(
            start_epoch,
            end_epoch,
            ReadOptions::default(),
        )
    }

    /// 与 `get_epoch_ending_ledger_info_iter()` 相同，但允许传入自定义 `ReadOptions`。
    ///
    /// 后台同步可用该入口关闭 cache fill，避免长范围 epoch 证明读取污染在线查询缓存。
    pub(crate) fn get_epoch_ending_ledger_info_iter_with_opts(
        &self,
        start_epoch: u64,
        end_epoch: u64,
        opts: ReadOptions,
    ) -> Result<EpochEndingLedgerInfoIter<'_>> {
        let mut iter = self.db.iter_with_opts::<LedgerInfoSchema>(opts)?;
        iter.seek(&start_epoch)?;
        Ok(EpochEndingLedgerInfoIter::new(iter, start_epoch, end_epoch))
    }

    /// 返回指定 epoch 生效时的 `EpochState`。
    ///
    /// epoch `N` 的状态记录在 epoch `N - 1` 的最后一个 ledger info 的 `next_epoch_state`
    /// 中，因此 `epoch` 必须大于 `0`。该函数不推导当前 epoch，只读取已结束 epoch 的证明数据。
    pub(crate) fn get_epoch_state(&self, epoch: u64) -> Result<EpochState> {
        ensure!(epoch > 0, "EpochState only queryable for epoch >= 1.",);

        let ledger_info_with_sigs =
            self.db
                .get::<LedgerInfoSchema>(&(epoch - 1))?
                .ok_or_else(|| {
                    AptosDbError::NotFound(format!("Last LedgerInfo of epoch {}", epoch - 1))
                })?;
        let latest_epoch_state = ledger_info_with_sigs
            .ledger_info()
            .next_epoch_state()
            .ok_or_else(|| {
                AptosDbError::Other(
                    "Last LedgerInfo in epoch must carry next_epoch_state.".to_string(),
                )
            })?;

        Ok(latest_epoch_state.clone())
    }

    /// 返回指定版本处的 ledger info，并确认该版本确实是 epoch 结束点。
    ///
    /// 该函数先通过版本反查 epoch，再读取该 epoch 的结束 ledger info；如果 ledger info 版本不
    /// 等于请求版本，或没有携带 `next_epoch_state`，说明该版本不是 reconfiguration 边界。
    pub(crate) fn get_epoch_ending_ledger_info(
        &self,
        version: Version,
    ) -> Result<LedgerInfoWithSignatures> {
        let epoch = self.get_epoch(version)?;
        let li = self
            .db
            .get::<LedgerInfoSchema>(&epoch)?
            .ok_or_else(|| AptosDbError::NotFound(format!("LedgerInfo for epoch {}.", epoch)))?;
        ensure!(
            li.ledger_info().version() == version,
            "Epoch {} didn't end at version {}",
            epoch,
            version,
        );
        li.ledger_info().next_epoch_state().ok_or_else(|| {
            AptosDbError::NotFound(format!("Not an epoch change at version {version}"))
        })?;

        Ok(li)
    }

    /// 更新内存中的最新 ledger info 缓存。
    ///
    /// 调用方应在 ledger info 成功持久化后调用；提前更新会让读请求看到尚未落库的证明边界。
    /// `ArcSwap::store` 让后续读者立即看到新 `Arc`，旧读者仍可安全持有旧值直到释放。
    pub(crate) fn set_latest_ledger_info(&self, ledger_info_with_sigs: LedgerInfoWithSignatures) {
        self.latest_ledger_info
            .store(Arc::new(Some(ledger_info_with_sigs)));
    }

    /// 将 `ledger_info_with_sigs` 写入 batch，并在 epoch 结束时维护版本到 epoch 的索引。
    ///
    /// 这里只组装 batch，不更新内存缓存；外层提交成功后才应调用 `set_latest_ledger_info()`。
    pub(crate) fn put_ledger_info(
        &self,
        ledger_info_with_sigs: &LedgerInfoWithSignatures,
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        let ledger_info = ledger_info_with_sigs.ledger_info();

        if ledger_info.ends_epoch() {
            // 当前版本是本 epoch 的最后版本，写入版本到 epoch 的索引，供按版本反查 epoch。
            batch.put::<EpochByVersionSchema>(&ledger_info.version(), &ledger_info.epoch())?;
        }
        batch.put::<LedgerInfoSchema>(&ledger_info.epoch(), ledger_info_with_sigs)
    }
}

/// epoch 边界查询接口。
impl LedgerMetadataDb {
    /// 返回指定版本所属的 epoch。
    ///
    /// 通过查找不大于 `version` 的最近 epoch 结束版本来推导：如果找到的结束版本小于请求版本，
    /// 请求版本属于下一个 epoch；如果相等，则请求版本正好是该 epoch 的最后版本。
    pub(crate) fn get_epoch(&self, version: Version) -> Result<u64> {
        let mut iter = self.db.iter::<EpochByVersionSchema>()?;
        // 查找不大于目标版本的最近 epoch 结束点。
        iter.seek_for_prev(&version)?;
        let (epoch_end_version, epoch) = match iter.next().transpose()? {
            Some(x) => x,
            None => {
                // 正常数据库会在 version 0 有 genesis LedgerInfo（genesis 只有一笔交易），但
                // 这里不依赖该假设；找不到任何 epoch 结束点时按 epoch 0 处理。
                return Ok(0);
            },
        };
        ensure!(
            epoch_end_version <= version,
            "DB corruption: looking for epoch for version {}, got epoch {} ends at version {}",
            version,
            epoch,
            epoch_end_version
        );
        // 找到的 epoch 若已经在请求版本之前结束，则请求版本属于下一个 epoch；否则它正好是
        // 找到的 epoch 的结束版本。
        Ok(if epoch_end_version < version {
            epoch + 1
        } else {
            epoch
        })
    }

    /// 确认给定版本是 epoch 结束版本，否则返回错误。
    ///
    /// 该检查只查询 `EpochByVersionSchema`，用于保护需要 reconfiguration 证明的调用路径。
    pub(crate) fn ensure_epoch_ending(&self, version: Version) -> Result<()> {
        self.db
            .get::<EpochByVersionSchema>(&version)?
            .ok_or_else(|| {
                AptosDbError::Other(format!("Version {version} is not epoch ending."))
            })?;

        Ok(())
    }

    /// 返回严格早于 `version` 的最近 epoch 结束点。
    ///
    /// 如果 `version` 自身就是 epoch 结束版本，也会返回再早一个结束点；该语义用于构造不包含
    /// 当前版本边界的历史证明。`version == 0` 时不存在更早的 epoch 结束点。
    pub(crate) fn get_previous_epoch_ending(
        &self,
        version: Version,
    ) -> Result<Option<(u64, Version)>> {
        if version == 0 {
            return Ok(None);
        }
        let prev_version = version - 1;

        let mut iter = self.db.iter::<EpochByVersionSchema>()?;
        // 从 `version - 1` 开始向前查找，确保结果严格早于传入版本。
        iter.seek_for_prev(&prev_version)?;
        iter.next().transpose()
    }
}

/// 区块元数据查询接口。
impl LedgerMetadataDb {
    /// 按区块高度返回 `BlockInfo`；数据库中没有该高度时返回 `None`。
    ///
    /// 区块信息来自 `NewBlockEvent`，不是所有版本都有独立区块记录。
    pub(crate) fn get_block_info(&self, block_height: u64) -> Result<Option<BlockInfo>> {
        self.db.get::<BlockInfoSchema>(&block_height)
    }

    /// 返回不大于指定版本的最近区块高度。
    ///
    /// 该查询用 `seek_for_prev` 映射交易版本到所在区块；如果相关索引已被裁剪，会返回错误而不是
    /// 猜测区块高度。
    pub(crate) fn get_block_height_by_version(&self, version: Version) -> Result<u64> {
        let mut iter = self.db.iter::<BlockByVersionSchema>()?;

        iter.seek_for_prev(&version)?;
        let (_, block_height) = iter
            .next()
            .transpose()?
            .ok_or_else(|| anyhow!("Block is not found at version {version}, maybe pruned?"))?;

        Ok(block_height)
    }

    pub(crate) fn get_block_height_at_or_after_version(
        &self,
        version: Version,
    ) -> Result<(Version, BlockHeight)> {
        let mut iter = self.db.iter::<BlockByVersionSchema>()?;
        iter.seek(&version)?;
        let (block_version, block_height) = iter
            .next()
            .transpose()?
            .ok_or_else(|| anyhow!("Block is not found at or after version {version}"))?;

        Ok((block_version, block_height))
    }

    pub(crate) fn put_block_info(
        version: Version,
        event: &ContractEvent,
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        let new_block_event = NewBlockEvent::try_from_bytes(event.event_data())?;
        let block_height = new_block_event.height();
        let block_info = BlockInfo::from_new_block_event(version, &new_block_event);
        batch.put::<BlockInfoSchema>(&block_height, &block_info)?;
        batch.put::<BlockByVersionSchema>(&version, &block_height)?;

        Ok(())
    }
}

/// 状态占用统计接口。
impl LedgerMetadataDb {
    /// 返回指定版本的状态存储占用统计。
    ///
    /// 该统计写在 `VersionDataSchema` 中，用于 API、指标和同步校验；缺失表示该版本 metadata
    /// 不完整或已被裁剪。
    pub(crate) fn get_usage(&self, version: Version) -> Result<StateStorageUsage> {
        Ok(self
            .db
            .get::<VersionDataSchema>(&version)?
            .ok_or_else(|| anyhow!("VersionData missing for version {version}"))?
            .get_state_storage_usage())
    }

    /// 写入指定版本的状态存储占用统计。
    ///
    /// 这里直接写入数据库而不是外部 batch，调用方应只在 metadata 单点更新路径使用。
    pub(crate) fn put_usage(&self, version: Version, usage: StateStorageUsage) -> Result<()> {
        self.db.put::<VersionDataSchema>(&version, &usage.into())
    }

    #[cfg(feature = "db-debugger")]
    pub(crate) fn get_usage_before_or_at(
        &self,
        version: Version,
    ) -> Result<(Version, StateStorageUsage)> {
        let mut iter = self.db.iter::<VersionDataSchema>()?;
        iter.seek_for_prev(&version)?;
        match iter.next().transpose()? {
            Some((previous_version, data)) => {
                Ok((previous_version, data.get_state_storage_usage()))
            },
            None => Err(AptosDbError::NotFound(
                "Unable to find a version before the given version with usage.".to_string(),
            )),
        }
    }
}
