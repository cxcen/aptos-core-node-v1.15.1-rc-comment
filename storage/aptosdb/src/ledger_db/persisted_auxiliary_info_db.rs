// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::OTHER_TIMERS_SECONDS,
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        persisted_auxiliary_info::PersistedAuxiliaryInfoSchema,
    },
    utils::iterators::ExpectContinuousVersions,
};
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::{batch::SchemaBatch, ReadOptions, DB};
use aptos_storage_interface::Result;
use aptos_types::transaction::{PersistedAuxiliaryInfo, Version};
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct PersistedAuxiliaryInfoDb {
    db: Arc<DB>,
}

impl PersistedAuxiliaryInfoDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::PersistedAuxiliaryInfoPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(super) fn db(&self) -> &DB {
        &self.db
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }

    pub(crate) fn get_persisted_auxiliary_info(
        &self,
        version: Version,
    ) -> Result<Option<PersistedAuxiliaryInfo>> {
        self.db.get::<PersistedAuxiliaryInfoSchema>(&version)
    }

    /// 返回从 `start_version` 开始的连续 `PersistedAuxiliaryInfo` 迭代器。
    ///
    /// 调用方必须保证请求范围不超过最新已提交版本。对于早期数据库缺少辅助信息的版本，该接口会
    /// 用 `PersistedAuxiliaryInfo::None` 补齐前缀，以保持与交易版本数量对齐。
    pub(crate) fn get_persisted_auxiliary_info_iter(
        &self,
        start_version: Version,
        num_persisted_auxiliary_info: usize,
    ) -> Result<Box<dyn Iterator<Item = Result<PersistedAuxiliaryInfo>> + '_>> {
        self.get_persisted_auxiliary_info_iter_with_opts(
            start_version,
            num_persisted_auxiliary_info,
            ReadOptions::default,
        )
    }

    /// 与 `get_persisted_auxiliary_info_iter()` 相同，但通过工厂函数提供 `ReadOptions`。
    ///
    /// 这里接收工厂闭包而不是单个 `ReadOptions`，因为函数在空库判定路径可能创建多个
    /// RocksDB iterator，而 `ReadOptions` 不是 `Clone`。每次创建 iterator 都获得独立配置。
    pub(crate) fn get_persisted_auxiliary_info_iter_with_opts(
        &self,
        start_version: Version,
        num_persisted_auxiliary_info: usize,
        read_opts_factory: impl Fn() -> ReadOptions,
    ) -> Result<Box<dyn Iterator<Item = Result<PersistedAuxiliaryInfo>> + '_>> {
        let mut iter = self
            .db
            .iter_with_opts::<PersistedAuxiliaryInfoSchema>(read_opts_factory())?;
        iter.seek(&start_version)?;
        let mut iter = iter.peekable();
        let version = if let Some(item) = iter.peek() {
            item.as_ref().map_err(|e| e.clone())?.0
        } else {
            let mut iter = self
                .db
                .iter_with_opts::<PersistedAuxiliaryInfoSchema>(read_opts_factory())?;
            iter.seek_to_last();
            if iter.next().transpose()?.is_some() {
                return Ok(Box::new(std::iter::empty()));
            }
            // 数据库完全为空时返回全 `None`，兼容早期没有持久化辅助信息的账本。调用方仍必须
            // 保证没有查询未来版本；待所有数据库都具备该列族进度后，可考虑把该分支改为错误。
            start_version + num_persisted_auxiliary_info as u64
        };
        let num_none = std::cmp::min(
            num_persisted_auxiliary_info,
            version.saturating_sub(start_version) as usize,
        );
        let none_iter = itertools::repeat_n(Ok(PersistedAuxiliaryInfo::None), num_none);
        Ok(Box::new(none_iter.chain(iter.expect_continuous_versions(
            start_version + num_none as u64,
            num_persisted_auxiliary_info - num_none,
        )?)))
    }

    pub(crate) fn commit_auxiliary_info(
        &self,
        first_version: Version,
        persisted_auxiliary_info: &[PersistedAuxiliaryInfo],
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_auxiliary_info"]);

        let mut batch = SchemaBatch::new();
        persisted_auxiliary_info.iter().enumerate().try_for_each(
            |(i, aux_info)| -> Result<()> {
                let version = first_version + i as u64;
                Self::put_persisted_auxiliary_info(version, aux_info, &mut batch)
            },
        )?;

        {
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_auxiliary_info___commit"]);
            self.write_schemas(batch)
        }
    }

    pub(crate) fn put_persisted_auxiliary_info(
        version: Version,
        persisted_info: &PersistedAuxiliaryInfo,
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        batch.put::<PersistedAuxiliaryInfoSchema>(&version, persisted_info)
    }

    /// 删除 `[begin, end)` 范围内的持久化辅助信息。
    ///
    /// 该函数只写入删除操作，不更新裁剪进度；调用方负责把它和其他 ledger 子表的裁剪放在同一
    /// 批次或同一调度轮次中。
    pub(crate) fn prune(begin: Version, end: Version, batch: &mut SchemaBatch) -> Result<()> {
        for version in begin..end {
            batch.delete::<PersistedAuxiliaryInfoSchema>(&version)?;
        }
        Ok(())
    }
}
