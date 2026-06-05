// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Quorum Store batch 的内存强缓存、持久化索引和远端补取入口。
//!
//! `BatchStore` 同时服务本地 batch 生成、远端 batch 接收、执行阶段按 digest 取交易，以及过期清理。
//! 它维护的核心不变量是：digest 对应的 metadata 可以常驻 cache，payload 根据 quota 决定留在内存或只在 DB
//! 中持久化；执行器拿到 payload 前必须通过 digest 和 batch info 校验。`DashMap` 允许并发读写，但涉及
//! `db_cache` 和 `peer_quota` 的路径必须保持固定加锁顺序，避免两个索引互相等待。

use crate::{
    network::QuorumStoreSender,
    quorum_store::{
        batch_requester::BatchRequester,
        counters,
        quorum_store_db::QuorumStoreStorage,
        types::{PersistedValue, StorageMode},
        utils::TimeExpirations,
    },
};
use anyhow::bail;
use aptos_consensus_types::proof_of_store::{BatchInfo, BatchInfoExt, SignedBatchInfo, TBatchInfo};
use aptos_crypto::{CryptoMaterialError, HashValue};
use aptos_executor_types::{ExecutorError, ExecutorResult};
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_types::{transaction::SignedTransaction, validator_signer::ValidatorSigner, PeerId};
use dashmap::{
    mapref::entry::Entry::{Occupied, Vacant},
    DashMap,
};
use fail::fail_point;
use futures::{future::Shared, FutureExt};
use once_cell::sync::OnceCell;
use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::oneshot;

// `pub(crate)` 仅用于测试直接构造和断言 quota 状态。
pub(crate) struct QuotaManager {
    memory_balance: usize,
    db_balance: usize,
    batch_balance: usize,
    // 记录原始 quota，用于释放容量时断言余额不会超过配置上限。
    memory_quota: usize,
    db_quota: usize,
    batch_quota: usize,
}

impl QuotaManager {
    pub(crate) fn new(db_quota: usize, memory_quota: usize, batch_quota: usize) -> Self {
        assert!(db_quota >= memory_quota);
        Self {
            memory_balance: memory_quota,
            db_balance: db_quota,
            batch_balance: batch_quota,
            memory_quota,
            db_quota,
            batch_quota,
        }
    }

    pub(crate) fn update_quota(&mut self, num_bytes: usize) -> anyhow::Result<StorageMode> {
        if self.batch_balance == 0 {
            counters::EXCEEDED_BATCH_QUOTA_COUNT.inc();
            bail!("Batch quota exceeded ");
        }

        if self.db_balance >= num_bytes {
            self.batch_balance -= 1;
            self.db_balance -= num_bytes;

            if self.memory_balance >= num_bytes {
                self.memory_balance -= num_bytes;
                Ok(StorageMode::MemoryAndPersisted)
            } else {
                Ok(StorageMode::PersistedOnly)
            }
        } else {
            counters::EXCEEDED_STORAGE_QUOTA_COUNT.inc();
            bail!("Storage quota exceeded ");
        }
    }

    fn assert_quota(balance: usize, to_free: usize, quota: usize, kind: &str) {
        assert!(
            balance + to_free <= quota,
            "Balance {} + to_free {} more than {} quota {}",
            balance,
            to_free,
            kind,
            quota,
        );
    }

    pub(crate) fn free_quota(&mut self, num_bytes: usize, storage_mode: StorageMode) {
        Self::assert_quota(self.batch_balance, 1, self.batch_quota, "Batch");
        self.batch_balance += 1;

        Self::assert_quota(self.db_balance, num_bytes, self.db_quota, "DB");
        self.db_balance += num_bytes;

        if matches!(storage_mode, StorageMode::MemoryAndPersisted) {
            Self::assert_quota(self.memory_balance, num_bytes, self.memory_quota, "Memory");
            self.memory_balance += num_bytes;
        }
    }
}

/// 已存 batch 的强缓存和持久化访问层。
///
/// `BatchStore` 以 `Arc` 共享给 batch writer、batch reader 和执行补取路径。内存缓存保存
/// `PersistedValue`，其中 payload 可能存在也可能已被 quota 策略裁剪为 DB-only。过期清理以 certified time
/// 为安全边界，避免把执行仍可能需要的 batch 提前删除。
pub struct BatchStore {
    epoch: OnceCell<u64>,
    last_certified_time: AtomicU64,
    db_cache: DashMap<HashValue, PersistedValue<BatchInfoExt>>,
    peer_quota: DashMap<PeerId, QuotaManager>,
    expirations: Mutex<TimeExpirations<HashValue>>,
    db: Arc<dyn QuorumStoreStorage>,
    memory_quota: usize,
    db_quota: usize,
    batch_quota: usize,
    validator_signer: ValidatorSigner,
    persist_subscribers: DashMap<HashValue, Vec<oneshot::Sender<PersistedValue<BatchInfoExt>>>>,
    expiration_buffer_usecs: u64,
}

impl BatchStore {
    pub(crate) fn new(
        epoch: u64,
        is_new_epoch: bool,
        last_certified_time: u64,
        db: Arc<dyn QuorumStoreStorage>,
        memory_quota: usize,
        db_quota: usize,
        batch_quota: usize,
        validator_signer: ValidatorSigner,
        expiration_buffer_usecs: u64,
    ) -> Arc<Self> {
        let db_clone = db.clone();
        let batch_store = Arc::new(Self {
            epoch: OnceCell::with_value(epoch),
            last_certified_time: AtomicU64::new(last_certified_time),
            db_cache: DashMap::new(),
            peer_quota: DashMap::new(),
            expirations: Mutex::new(TimeExpirations::new()),
            db,
            memory_quota,
            db_quota,
            batch_quota,
            validator_signer,
            persist_subscribers: DashMap::new(),
            expiration_buffer_usecs,
        });

        if is_new_epoch {
            let bs = batch_store.clone();
            tokio::task::spawn_blocking(move || {
                Self::load_batches_from_db_v1(
                    db_clone.clone(),
                    epoch,
                    last_certified_time,
                    expiration_buffer_usecs,
                    &bs,
                );
                Self::load_batches_from_db_v2(
                    db_clone,
                    epoch,
                    last_certified_time,
                    expiration_buffer_usecs,
                    &bs,
                );
            });
        } else {
            Self::load_batches_from_db_v1(
                db_clone.clone(),
                epoch,
                last_certified_time,
                expiration_buffer_usecs,
                &batch_store,
            );
            Self::load_batches_from_db_v2(
                db_clone,
                epoch,
                last_certified_time,
                expiration_buffer_usecs,
                &batch_store,
            );
        }

        batch_store
    }

    fn load_batches_from_db(
        current_epoch: u64,
        last_certified_time: u64,
        expiration_buffer_usecs: u64,
        batch_store: &BatchStore,
        label: &str,
        db_content: HashMap<HashValue, PersistedValue<BatchInfoExt>>,
        delete_fn: impl FnOnce(Vec<HashValue>) + Send + 'static,
    ) {
        info!(
            epoch = current_epoch,
            "QS: Read {} batches from storage. Len: {}, Last Certified Time: {}",
            label,
            db_content.len(),
            last_certified_time
        );

        let mut expired_keys = Vec::new();
        let gc_timestamp = last_certified_time.saturating_sub(expiration_buffer_usecs);
        for (digest, value) in db_content {
            if value.epoch() < current_epoch || value.expiration() < gc_timestamp {
                expired_keys.push(digest);
            } else {
                batch_store
                    .insert_to_cache(&value)
                    .expect("Storage limit exceeded upon BatchReader construction");
            }
        }

        info!(
            "QS: Batch store bootstrap expired {} keys len {}",
            label,
            expired_keys.len()
        );
        tokio::task::spawn_blocking(move || {
            delete_fn(expired_keys);
        });
    }

    fn load_batches_from_db_v1(
        db: Arc<dyn QuorumStoreStorage>,
        current_epoch: u64,
        last_certified_time: u64,
        expiration_buffer_usecs: u64,
        batch_store: &BatchStore,
    ) {
        let db_content = db
            .get_all_batches()
            .expect("failed to read v1 data from db");
        let db_content = db_content.into_iter().map(|(k, v)| (k, v.into())).collect();
        Self::load_batches_from_db(
            current_epoch,
            last_certified_time,
            expiration_buffer_usecs,
            batch_store,
            "v1",
            db_content,
            move |keys| {
                db.delete_batches(keys)
                    .expect("Deletion of expired keys should not fail");
            },
        );
    }

    fn load_batches_from_db_v2(
        db: Arc<dyn QuorumStoreStorage>,
        current_epoch: u64,
        last_certified_time: u64,
        expiration_buffer_usecs: u64,
        batch_store: &BatchStore,
    ) {
        let db_content = db
            .get_all_batches_v2()
            .expect("failed to read v2 data from db");
        Self::load_batches_from_db(
            current_epoch,
            last_certified_time,
            expiration_buffer_usecs,
            batch_store,
            "v2",
            db_content,
            move |keys| {
                db.delete_batches_v2(keys)
                    .expect("Deletion of expired keys should not fail");
            },
        );
    }

    fn epoch(&self) -> u64 {
        *self.epoch.get().expect("Epoch should always be set")
    }

    fn free_quota(&self, value: PersistedValue<BatchInfoExt>) {
        let mut quota_manager = self
            .peer_quota
            .get_mut(&value.author())
            .expect("No QuotaManager for batch author");
        quota_manager.free_quota(value.num_bytes() as usize, value.payload_storage_mode());
    }

    // 将 `PersistedValue` 插入内存 `db_cache`。
    //
    // - 如果 cache 中已存在同 digest 且 expiration 更高的值，返回 `Ok(false)`，保留更新的数据。
    // - 如果没有条目或新条目延长了 expiration，成功写入后返回 `Ok(true)`。
    // - DB quota 超限会返回错误；仅内存 quota 不足时仍保留 metadata，并把 payload 留在 DB 中。
    //
    // 加锁顺序：此函数会先持有 `db_cache` 的 DashMap entry 锁，再访问 `peer_quota`。其他路径不得在持有
    // `peer_quota` 引用时访问 `db_cache`，否则两个 DashMap 分片锁可能形成死锁。需要同时访问时顺序必须是
    // `db_cache -> peer_quota`。
    pub(crate) fn insert_to_cache(
        &self,
        value: &PersistedValue<BatchInfoExt>,
    ) -> anyhow::Result<bool> {
        let digest = *value.digest();
        let author = value.author();
        let expiration_time = value.expiration();

        {
            // 获取该 digest 对应的 DashMap entry 锁；锁保护本 digest 的替换和过期比较。
            let cache_entry = self.db_cache.entry(digest);

            if let Occupied(entry) = &cache_entry {
                match entry.get().expiration().cmp(&expiration_time) {
                    std::cmp::Ordering::Equal => return Ok(false),
                    std::cmp::Ordering::Greater => {
                        debug!(
                            "QS: already have the digest with higher expiration {}",
                            digest
                        );
                        return Ok(false);
                    },
                    std::cmp::Ordering::Less => {},
                }
            };
            let value_to_be_stored = if self
                .peer_quota
                .entry(author)
                .or_insert(QuotaManager::new(
                    self.db_quota,
                    self.memory_quota,
                    self.batch_quota,
                ))
                .update_quota(value.num_bytes() as usize)?
                == StorageMode::PersistedOnly
            {
                PersistedValue::new(value.batch_info().clone(), None)
            } else {
                value.clone()
            };

            match cache_entry {
                Occupied(entry) => {
                    let (k, prev_value) = entry.replace_entry(value_to_be_stored);
                    debug_assert!(k == digest);
                    self.free_quota(prev_value);
                },
                Vacant(slot) => {
                    slot.insert(value_to_be_stored);
                },
            }
        }

        // 为插入条目记录过期时间。该步骤不需要与 cache 插入原子化：
        // 清理路径会在真正删除前重新读取最新 expiration，处理同 digest 延长过期时间的竞态。
        #[allow(clippy::unwrap_used)]
        {
            self.expirations.lock().add_item(digest, expiration_time);
        }
        Ok(true)
    }

    pub(crate) fn save(&self, value: &PersistedValue<BatchInfoExt>) -> anyhow::Result<bool> {
        let last_certified_time = self.last_certified_time();
        if value.expiration() > last_certified_time {
            fail_point!("quorum_store::save", |_| {
                // 测试注入路径：跳过 cache 和 DB 写入，用于覆盖上层对未持久化 batch 的处理。
                Ok(false)
            });
            counters::GAP_BETWEEN_BATCH_EXPIRATION_AND_CURRENT_TIME_WHEN_SAVE.observe(
                Duration::from_micros(value.expiration() - last_certified_time).as_secs_f64(),
            );

            return self.insert_to_cache(value);
        }
        counters::NUM_BATCH_EXPIRED_WHEN_SAVE.inc();
        bail!(
            "Incorrect expiration {} in epoch {}, last committed timestamp {}",
            value.expiration(),
            self.epoch(),
            last_certified_time,
        );
    }

    // `pub(crate)` 用于测试直接触发过期清理。
    #[allow(clippy::unwrap_used)]
    pub(crate) fn clear_expired_payload(&self, certified_time: u64) -> Vec<HashValue> {
        // 为帮助慢节点通过执行追上进度而不是立刻进入 state sync，batch 过期后还会保留一个缓冲窗口。
        // 这样远端 peer 在执行窗口内仍能拉取刚过期的 batch，减少短暂网络/执行延迟造成的可用性缺口。
        let expiration_time = certified_time.saturating_sub(self.expiration_buffer_usecs);
        let expired_digests = self.expirations.lock().expire(expiration_time);
        let mut ret = Vec::new();
        for h in expired_digests {
            let removed_value = match self.db_cache.entry(h) {
                Occupied(entry) => {
                    // 删除前重新检查最新 expiration。相同 digest 可能以更高 expiration 被重新接收并更新 cache，
                    // 旧的 expiration heap 条目不能删除已经延长生命周期的值。
                    if entry.get().expiration() <= expiration_time {
                        self.persist_subscribers.remove(entry.get().digest());
                        Some(entry.remove())
                    } else {
                        None
                    }
                },
                Vacant(_) => unreachable!("Expired entry not in cache"),
            };
            // 走到这里已不再持有 `db_cache` entry 锁，释放 quota 时不会违反 `db_cache -> peer_quota` 顺序。
            if let Some(value) = removed_value {
                self.free_quota(value);
                ret.push(h);
            }
        }
        ret
    }

    fn generate_signed_batch_info<T: TBatchInfo>(
        &self,
        batch_info: T,
    ) -> Result<SignedBatchInfo<T>, CryptoMaterialError> {
        fail_point!("quorum_store::create_invalid_signed_batch_info", |_| {
            Ok(SignedBatchInfo::new_with_signature(
                batch_info.clone(),
                self.validator_signer.author(),
                aptos_crypto::bls12381::Signature::dummy_signature(),
            ))
        });
        SignedBatchInfo::new(batch_info, &self.validator_signer)
    }

    fn persist_inner(
        &self,
        batch_info: BatchInfoExt,
        persist_request: PersistedValue<BatchInfoExt>,
    ) -> Option<SignedBatchInfo<BatchInfoExt>> {
        assert!(
            &batch_info == persist_request.batch_info(),
            "Provided batch info doesn't match persist request batch info"
        );
        match self.save(&persist_request) {
            Ok(needs_db) => {
                trace!("QS: sign digest {}", persist_request.digest());
                if needs_db {
                    if !batch_info.is_v2() {
                        let persist_request =
                            persist_request.try_into().expect("Must be a V1 batch");
                        #[allow(clippy::unwrap_in_result)]
                        self.db
                            .save_batch(persist_request)
                            .expect("Could not write to DB");
                    } else {
                        #[allow(clippy::unwrap_in_result)]
                        self.db
                            .save_batch_v2(persist_request)
                            .expect("Could not write to DB")
                    }
                }
                if !batch_info.is_v2() {
                    self.generate_signed_batch_info(batch_info.info().clone())
                        .ok()
                        .map(|inner| inner.into())
                } else {
                    self.generate_signed_batch_info(batch_info).ok()
                }
            },
            Err(e) => {
                debug!("QS: failed to store to cache {:?}", e);
                None
            },
        }
    }

    pub fn update_certified_timestamp(&self, certified_time: u64) {
        trace!("QS: batch reader updating time {:?}", certified_time);
        self.last_certified_time
            .fetch_max(certified_time, Ordering::SeqCst);

        let expired_keys = self.clear_expired_payload(certified_time);
        if let Err(e) = self.db.delete_batches(expired_keys.clone()) {
            debug!("Error deleting batches: {:?}", e)
        }
        if let Err(e) = self.db.delete_batches_v2(expired_keys) {
            debug!("Error deleting v2 batches: {:?}", e)
        }
    }

    fn last_certified_time(&self) -> u64 {
        self.last_certified_time.load(Ordering::Relaxed)
    }

    fn get_batch_from_db(
        &self,
        digest: &HashValue,
        is_v2: bool,
    ) -> ExecutorResult<PersistedValue<BatchInfoExt>> {
        counters::GET_BATCH_FROM_DB_COUNT.inc();

        if is_v2 {
            match self.db.get_batch_v2(digest) {
                Ok(Some(value)) => Ok(value),
                Ok(None) | Err(_) => {
                    warn!("Could not get batch from db");
                    Err(ExecutorError::CouldNotGetData)
                },
            }
        } else {
            match self.db.get_batch(digest) {
                Ok(Some(value)) => Ok(value.into()),
                Ok(None) | Err(_) => {
                    warn!("Could not get batch from db");
                    Err(ExecutorError::CouldNotGetData)
                },
            }
        }
    }

    pub(crate) fn get_batch_from_local(
        &self,
        digest: &HashValue,
    ) -> ExecutorResult<PersistedValue<BatchInfoExt>> {
        if let Some(value) = self.db_cache.get(digest) {
            if value.payload_storage_mode() == StorageMode::PersistedOnly {
                self.get_batch_from_db(digest, value.batch_info().is_v2())
            } else {
                // payload 仍在内存强缓存中，可直接克隆返回。
                Ok(value.clone())
            }
        } else {
            Err(ExecutorError::CouldNotGetData)
        }
    }

    /// 订阅某个 digest 对应 batch 被写入 `BatchStore` 的事件。
    ///
    /// 当同一个 batch 可能通过多个路径到达时很有用，例如作者直接发送 batch 与 requester 主动拉取并行发生。
    /// 订阅者只等待一次写入通知；如果 batch 已经存在，函数会立即触发通知以关闭竞态窗口。
    fn subscribe(&self, digest: HashValue) -> oneshot::Receiver<PersistedValue<BatchInfoExt>> {
        let (tx, rx) = oneshot::channel();
        self.persist_subscribers.entry(digest).or_default().push(tx);

        // 处理订阅晚于 persist 的竞态：如果本地已经有 batch，立即通知并让接收端正常完成。
        if let Ok(value) = self.get_batch_from_local(&digest) {
            self.notify_subscribers(value)
        }

        rx
    }

    fn notify_subscribers(&self, value: PersistedValue<BatchInfoExt>) {
        if let Some((_, subscribers)) = self.persist_subscribers.remove(value.digest()) {
            for subscriber in subscribers {
                subscriber.send(value.clone()).ok();
            }
        }
    }
}

impl BatchWriter for BatchStore {
    fn persist(
        &self,
        persist_requests: Vec<PersistedValue<BatchInfoExt>>,
    ) -> Vec<SignedBatchInfo<BatchInfoExt>> {
        let mut signed_infos = vec![];
        for persist_request in persist_requests.into_iter() {
            let batch_info = persist_request.batch_info().clone();
            if let Some(signed_info) = self.persist_inner(batch_info, persist_request.clone()) {
                self.notify_subscribers(persist_request);
                signed_infos.push(signed_info);
            }
        }
        signed_infos
    }
}

pub trait BatchReader: Send + Sync {
    /// 检查 digest 对应 batch 是否存在；存在时返回 batch author。
    ///
    /// 该检查可能只命中 metadata，不保证 payload 当前仍在内存；执行阶段需要交易时仍应调用 `get_batch()`。
    fn exists(&self, digest: &HashValue) -> Option<PeerId>;

    fn get_batch(
        &self,
        batch_info: BatchInfo,
        signers: Vec<PeerId>,
    ) -> Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>>;

    fn update_certified_timestamp(&self, certified_time: u64);
}

struct BatchFetchUnit {
    responders: Arc<Mutex<BTreeSet<PeerId>>>,
    fut: Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>>,
}

pub struct BatchReaderImpl<T> {
    batch_store: Arc<BatchStore>,
    batch_requester: Arc<BatchRequester<T>>,
    inflight_fetch_requests: Arc<Mutex<HashMap<HashValue, BatchFetchUnit>>>,
}

impl<T: QuorumStoreSender + Clone + Send + Sync + 'static> BatchReaderImpl<T> {
    pub(crate) fn new(batch_store: Arc<BatchStore>, batch_requester: BatchRequester<T>) -> Self {
        Self {
            batch_store,
            batch_requester: Arc::new(batch_requester),
            inflight_fetch_requests: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn get_or_fetch_batch(
        &self,
        batch_info: BatchInfo,
        responders: Vec<PeerId>,
    ) -> Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>> {
        let mut responders = responders.into_iter().collect();

        self.inflight_fetch_requests
            .lock()
            .entry(*batch_info.digest())
            .and_modify(|fetch_unit| {
                fetch_unit.responders.lock().append(&mut responders);
            })
            .or_insert_with(|| {
                let responders = Arc::new(Mutex::new(responders));
                let responders_clone = responders.clone();

                let inflight_requests_clone = self.inflight_fetch_requests.clone();
                let batch_store = self.batch_store.clone();
                let requester = self.batch_requester.clone();

                let fut = async move {
                    let batch_digest = *batch_info.digest();
                    defer!({
                        inflight_requests_clone.lock().remove(&batch_digest);
                    });
                    // TODO(ibalajiarun): 支持 V2 batch 的本地读取和远端补取。
                    if let Ok(mut value) = batch_store.get_batch_from_local(&batch_digest) {
                        Ok(value.take_payload().expect("Must have payload"))
                    } else {
                        // 本地缺失时记录 Quorum Store 补取指标，然后向签名者集合请求 payload。
                        counters::MISSED_BATCHES_COUNT.inc();
                        let subscriber_rx = batch_store.subscribe(*batch_info.digest());
                        let payload = requester
                            .request_batch(
                                batch_digest,
                                batch_info.expiration(),
                                responders,
                                subscriber_rx,
                            )
                            .await?;
                        batch_store.persist(vec![PersistedValue::new(
                            batch_info.into(),
                            Some(payload.clone()),
                        )]);
                        Ok(payload)
                    }
                }
                .boxed()
                .shared();

                tokio::spawn(fut.clone());

                BatchFetchUnit {
                    responders: responders_clone,
                    fut,
                }
            })
            .fut
            .clone()
    }
}

impl<T: QuorumStoreSender + Clone + Send + Sync + 'static> BatchReader for BatchReaderImpl<T> {
    fn exists(&self, digest: &HashValue) -> Option<PeerId> {
        self.batch_store
            .get_batch_from_local(digest)
            .map(|v| v.author())
            .ok()
    }

    fn get_batch(
        &self,
        batch_info: BatchInfo,
        responders: Vec<PeerId>,
    ) -> Shared<Pin<Box<dyn Future<Output = ExecutorResult<Vec<SignedTransaction>>> + Send>>> {
        self.get_or_fetch_batch(batch_info, responders)
    }

    fn update_certified_timestamp(&self, certified_time: u64) {
        self.batch_store.update_certified_timestamp(certified_time);
    }
}

pub trait BatchWriter: Send + Sync {
    fn persist(
        &self,
        persist_requests: Vec<PersistedValue<BatchInfoExt>>,
    ) -> Vec<SignedBatchInfo<BatchInfoExt>>;
}
