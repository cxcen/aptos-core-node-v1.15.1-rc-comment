// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    event_store::{EmptyReader, EventStore},
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        event::EventSchema,
        event_accumulator::EventAccumulatorSchema,
    },
    utils::iterators::EventsByVersionIter,
};
use aptos_accumulator::MerkleAccumulator;
use aptos_crypto::{
    hash::{CryptoHash, EventAccumulatorHasher},
    HashValue,
};
use aptos_db_indexer_schemas::schema::{
    event_by_key::EventByKeySchema, event_by_version::EventByVersionSchema,
};
use aptos_schemadb::{
    batch::{SchemaBatch, WriteBatch},
    ReadOptions, DB,
};
use aptos_storage_interface::{AptosDbError, Result};
use aptos_types::{
    account_config::new_block_event_key, contract_event::ContractEvent, transaction::Version,
};
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct EventDb {
    db: Arc<DB>,
    // TODO(grao): 分片迁移完成后移除该兼容入口；当前 `prune_events()` 仍通过
    // `EventStore` 清理事件 accumulator，主事件表和索引则由本文件直接维护。
    event_store: EventStore,
}

impl EventDb {
    pub(super) fn new(db: Arc<DB>, event_store: EventStore) -> Self {
        Self { db, event_store }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::EventPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(crate) fn db(&self) -> &DB {
        &self.db
    }

    pub(crate) fn db_arc(&self) -> Arc<DB> {
        Arc::clone(&self.db)
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }

    /// 返回指定交易版本产生的全部事件。
    ///
    /// 事件主表以 `(version, index)` 排序；调用者拿到的是该版本内按事件序号排列的
    /// `ContractEvent` 副本。这里不会跨版本补齐空洞，如果数据库在该版本缺少事件，
    /// 返回空向量表示交易没有事件或相关数据已被裁剪，调用方需要结合账本版本边界判断。
    pub(crate) fn get_events_by_version(&self, version: Version) -> Result<Vec<ContractEvent>> {
        let mut events = vec![];

        let mut iter = self.db.iter::<EventSchema>()?;
        // 先定位到该版本的第一个事件，然后顺序读取，直到遇到下一版本。RocksDB 迭代器
        // 的生命周期只覆盖本函数，返回值不会借用底层 iterator。
        iter.seek(&version)?;
        while let Some(((ver, _index), event)) = iter.next().transpose()? {
            if ver != version {
                break;
            }
            events.push(event);
        }

        Ok(events)
    }

    pub(crate) fn expect_new_block_event(&self, version: Version) -> Result<ContractEvent> {
        for event in self.get_events_by_version(version)? {
            if let Some(key) = event.event_key() {
                if *key == new_block_event_key() {
                    return Ok(event);
                }
            }
        }

        Err(AptosDbError::NotFound(format!(
            "NewBlockEvent at version {}",
            version,
        )))
    }

    /// 返回从 `start_version` 开始、至多覆盖 `num_versions` 个版本事件的迭代器。
    ///
    /// 迭代器按版本聚合事件，借用 `self` 中的 RocksDB handle，因此不能越过 `EventDb`
    /// 存活。结束边界使用半开区间 `[start_version, start_version + num_versions)`；若版本
    /// 加法溢出，会返回 `TooManyRequested`，避免构造无法表示的读取范围。
    pub(crate) fn get_events_by_version_iter(
        &self,
        start_version: Version,
        num_versions: usize,
    ) -> Result<EventsByVersionIter<'_>> {
        self.get_events_by_version_iter_with_opts(
            start_version,
            num_versions,
            ReadOptions::default(),
        )
    }

    /// 与 `get_events_by_version_iter()` 相同，但允许调用者传入自定义 `ReadOptions`。
    ///
    /// 常见用途是裁剪或批量同步读取时关闭 block cache 填充，避免后台任务污染前台读缓存。
    /// `ReadOptions` 的所有权被移动进 RocksDB iterator，调用方不需要在迭代期间继续持有它。
    pub(crate) fn get_events_by_version_iter_with_opts(
        &self,
        start_version: Version,
        num_versions: usize,
        opts: ReadOptions,
    ) -> Result<EventsByVersionIter<'_>> {
        let mut iter = self.db.iter_with_opts::<EventSchema>(opts)?;
        iter.seek(&start_version)?;

        Ok(EventsByVersionIter::new(
            iter,
            start_version,
            start_version.checked_add(num_versions as u64).ok_or(
                AptosDbError::TooManyRequested(num_versions as u64, Version::MAX),
            )?,
        ))
    }

    /// 返回事件库中最后一个已持久化事件所属的交易版本。
    ///
    /// 这里读取的是事件列族的最后一个 key，而不是账本最新版本；如果最近的交易没有事件，
    /// 返回值会落后于提交进度。调用者只能把它当作事件表自身的物理进度。
    pub(crate) fn latest_version(&self) -> Result<Option<Version>> {
        let mut iter = self.db.iter::<EventSchema>()?;
        iter.seek_to_last();
        if let Some(((version, _), _)) = iter.next().transpose()? {
            Ok(Some(version))
        } else {
            Ok(None)
        }
    }

    /// 将从 `first_version` 开始的一组连续交易事件写入传入的 batch。
    ///
    /// `event_vecs[i]` 必须对应 `first_version + i`，该函数只组装写入，不提交 batch。
    /// 版本加法溢出会变成错误，避免把事件写入错误版本。索引默认不会跳过，适用于正常
    /// 交易提交路径。
    pub(crate) fn put_events_multiple_versions(
        &self,
        first_version: u64,
        event_vecs: &[Vec<ContractEvent>],
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        event_vecs.iter().enumerate().try_for_each(|(idx, events)| {
            let version = first_version
                .checked_add(idx as Version)
                .ok_or_else(|| AptosDbError::Other("version overflow".to_string()))?;
            self.put_events(version, events, /*skip_index=*/ false, batch)
        })
    }

    /// 将单个交易版本产生的事件写入主表，并在需要时维护事件索引和事件 accumulator。
    ///
    /// - `skip_index = true` 用于无需索引的恢复或迁移路径，只写 `EventSchema`。
    /// - `skip_index = false` 时，`ContractEvent::V1` 会同步写入按 key 与按版本查询的索引。
    /// - 本函数只修改传入的 `WriteBatch`，提交顺序由外层账本写入流程统一控制，确保事件、
    ///   交易和 ledger metadata 在同一个提交边界内可见。
    pub(crate) fn put_events(
        &self,
        version: u64,
        events: &[ContractEvent],
        skip_index: bool,
        batch: &mut impl WriteBatch,
    ) -> Result<()> {
        // 主事件表和二级索引必须进入同一个 batch；否则按交易版本读取和按事件 key
        // 读取会在崩溃恢复后观察到不同的可见边界。
        events
            .iter()
            .enumerate()
            .try_for_each::<_, Result<_>>(|(idx, event)| {
                if let ContractEvent::V1(v1) = event {
                    if !skip_index {
                        batch.put::<EventByKeySchema>(
                            &(*v1.key(), v1.sequence_number()),
                            &(version, idx as u64),
                        )?;
                        batch.put::<EventByVersionSchema>(
                            &(*v1.key(), version, v1.sequence_number()),
                            &(idx as u64),
                        )?;
                    }
                }
                batch.put::<EventSchema>(&(version, idx as u64), event)
            })?;

        if !skip_index {
            // 事件 accumulator 只覆盖该交易内事件序列，用于构造事件证明；跳过索引时
            // 同步跳过 accumulator，避免迁移路径生成与旧布局不匹配的证明数据。
            let event_hashes: Vec<HashValue> = events.iter().map(ContractEvent::hash).collect();
            let (_root_hash, writes) =
                MerkleAccumulator::<EmptyReader, EventAccumulatorHasher>::append(
                    &EmptyReader,
                    0,
                    &event_hashes,
                )?;

            writes.into_iter().try_for_each(|(pos, hash)| {
                batch.put::<EventAccumulatorSchema>(&(version, pos), &hash)
            })?;
        }

        Ok(())
    }

    /// 删除事件二级索引，并返回每个版本的事件数量。
    ///
    /// 该函数先按 `[start, end)` 扫描事件主表，必要时把 `EventByKeySchema` 与
    /// `EventByVersionSchema` 的删除操作写入 `indices_batch`。返回的数量随后交给
    /// `prune_events()` 删除主表数据，避免对同一范围再次读取 RocksDB。调用者负责保证
    /// `start..end` 已经低于最小可读版本目标，不会删除仍需服务证明或 API 查询的数据。
    pub(crate) fn prune_event_indices(
        &self,
        start: Version,
        end: Version,
        mut indices_batch: Option<&mut SchemaBatch>,
    ) -> Result<Vec<usize>> {
        let mut ret = Vec::new();

        let mut current_version = start;

        let mut read_opts = ReadOptions::default();
        read_opts.fill_cache(false);
        let mut iter = self.db.iter_with_opts::<EventSchema>(read_opts)?;
        iter.seek(&start)?;
        let events_iter = EventsByVersionIter::new(iter, start, end);

        for events in events_iter {
            let events = events?;
            ret.push(events.len());

            if let Some(ref mut batch) = indices_batch {
                for event in events {
                    if let ContractEvent::V1(v1) = event {
                        batch.delete::<EventByKeySchema>(&(*v1.key(), v1.sequence_number()))?;
                        batch.delete::<EventByVersionSchema>(&(
                            *v1.key(),
                            current_version,
                            v1.sequence_number(),
                        ))?;
                    }
                }
            }
            current_version += 1;
        }

        Ok(ret)
    }

    /// 删除 `[start, end)` 范围内的事件主表记录和对应事件 accumulator 节点。
    ///
    /// `num_events_per_version` 必须来自同一范围的 `prune_event_indices()`，它描述每个版本
    /// 需要删除多少个 `(version, index)` key。本函数不再读取事件内容，也不会删除二级索引；
    /// 索引删除和主表删除分离是为了让裁剪调度器能够控制 batch 大小和 RocksDB 写放大。
    pub(crate) fn prune_events(
        &self,
        num_events_per_version: Vec<usize>,
        start: Version,
        end: Version,
        db_batch: &mut SchemaBatch,
    ) -> Result<()> {
        let mut current_version = start;

        for num_events in num_events_per_version {
            for idx in 0..num_events {
                db_batch.delete::<EventSchema>(&(current_version, idx as u64))?;
            }
            current_version += 1;
        }
        self.event_store
            .prune_event_accumulator(start, end, db_batch)?;
        Ok(())
    }
}
