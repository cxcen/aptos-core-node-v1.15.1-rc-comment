// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state_view::hot_state_view::HotStateView;
use aptos_crypto::HashValue;
pub use aptos_types::indexer::indexer_db_reader::Order;
use aptos_types::{
    account_address::AccountAddress,
    account_config::NewBlockEvent,
    contract_event::{ContractEvent, EventWithVersion},
    epoch_change::EpochChangeProof,
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    proof::{
        AccumulatorConsistencyProof, SparseMerkleProof, SparseMerkleProofExt,
        SparseMerkleRangeProof, TransactionAccumulatorRangeProof, TransactionAccumulatorSummary,
    },
    state_proof::StateProof,
    state_store::{
        hot_state::HotStateValue,
        state_key::StateKey,
        state_storage_usage::StateStorageUsage,
        state_value::{StateValue, StateValueChunkWithProof},
    },
    transaction::{
        IndexedTransactionSummary, PersistedAuxiliaryInfo, Transaction, TransactionAuxiliaryData,
        TransactionInfo, TransactionListWithProofV2, TransactionOutputListWithProofV2,
        TransactionToCommit, TransactionWithProof, Version,
    },
    write_set::WriteSet,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

pub mod block_info;
pub mod chunk_to_commit;
pub mod errors;
mod ledger_summary;
mod metrics;
#[cfg(any(test, feature = "fuzzing"))]
pub mod mock;
pub mod state_store;

use crate::{
    chunk_to_commit::ChunkToCommit,
    state_store::{state::State, state_summary::StateSummary},
};
pub use aptos_types::block_info::BlockHeight;
pub use errors::AptosDbError;
pub use ledger_summary::LedgerSummary;

pub type Result<T, E = AptosDbError> = std::result::Result<T, E>;
// 面向外部的 API、State Sync 等入口都应先限制请求大小；这里是最后一道防线，防止大范围查询
// 直接穿透到存储层并占用 RocksDB、proof 构造和网络响应内存。
pub const MAX_REQUEST_LIMIT: u64 = 20_000;

pub trait StateSnapshotReceiver<K, V>: Send {
    fn add_chunk(&mut self, chunk: Vec<(K, V)>, proof: SparseMerkleRangeProof) -> Result<()>;

    fn finish(self) -> Result<()>;

    fn finish_box(self: Box<Self>) -> Result<()>;
}

#[derive(Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Service error: {:?}", error)]
    ServiceError { error: String },

    #[error("Serialization error: {0}")]
    SerializationError(String),
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        Self::ServiceError {
            error: format!("{}", error),
        }
    }
}

impl From<bcs::Error> for Error {
    fn from(error: bcs::Error) -> Self {
        Self::SerializationError(format!("{}", error))
    }
}

impl From<aptos_secure_net::Error> for Error {
    fn from(error: aptos_secure_net::Error) -> Self {
        Self::ServiceError {
            error: format!("{}", error),
        }
    }
}

macro_rules! delegate_read {
    ($(
        $(#[$($attr:meta)*])*
        fn $name:ident(&self $(, $arg: ident : $ty: ty)* $(,)?) -> $return_type:ty;
    )+) => {
        $(
            $(#[$($attr)*])*
            fn $name(&self, $($arg: $ty),*) -> $return_type {
                self.get_read_delegatee().$name($($arg),*)
            }
        )+
    };
}

/// Aptos 存储对客户端和内部组件暴露的只读接口集合。
///
/// 实现者通常是 `AptosDB` 或包装器。接口返回的数据必须受 ledger version、pruner 边界和 proof
/// 语义约束；调用方读取到的“synced”“pre-committed”“committed”版本可能代表不同确认阶段，
/// 不能在业务层混用。
#[allow(unused_variables)]
pub trait DbReader: Send + Sync {
    fn get_read_delegatee(&self) -> &dyn DbReader {
        unimplemented!("Implement desired method or get_delegatee().");
    }

    delegate_read!(
        /// 读取 epoch ending ledger info proof。
        ///
        /// [AptosDB::get_epoch_ending_ledger_infos]:
        /// ../aptosdb/struct.AptosDB.html#method.get_epoch_ending_ledger_infos
        fn get_epoch_ending_ledger_infos(
            &self,
            start_epoch: u64,
            end_epoch: u64,
        ) -> Result<EpochChangeProof>;

        /// 读取交易列表及证明；`ledger_version` 是证明锚点，不一定等于返回的最后交易版本。
        ///
        /// [AptosDB::get_transactions]: ../aptosdb/struct.AptosDB.html#method.get_transactions
        fn get_transactions(
            &self,
            start_version: Version,
            batch_size: u64,
            ledger_version: Version,
            fetch_events: bool,
        ) -> Result<TransactionListWithProofV2>;

        /// 按交易哈希读取交易及证明；未找到时返回 `None`，不代表 ledger proof 失败。
        ///
        /// [AptosDB::get_transaction_by_hash]: ../aptosdb/struct.AptosDB.html#method.get_transaction_by_hash
        fn get_transaction_by_hash(
            &self,
            hash: HashValue,
            ledger_version: Version,
            fetch_events: bool,
        ) -> Result<Option<TransactionWithProof>>;

        /// 按版本读取单笔交易及证明；调用方必须保证版本没有被 ledger pruner 裁剪。
        ///
        /// [AptosDB::get_transaction_by_version]: ../aptosdb/struct.AptosDB.html#method.get_transaction_by_version
        fn get_transaction_by_version(
            &self,
            version: Version,
            ledger_version: Version,
            fetch_events: bool,
        ) -> Result<TransactionWithProof>;

        fn get_transaction_auxiliary_data_by_version(
            &self,
            version: Version,
        ) -> Result<Option<TransactionAuxiliaryData>>;

        fn get_persisted_auxiliary_info_by_version(
            &self,
            version: Version,
        ) -> Result<PersistedAuxiliaryInfo>;

        /// 读取 `PersistedAuxiliaryInfo` 迭代器；迭代器借用数据库 reader，不能超过 reader 生命周期。
        ///
        /// [AptosDB::get_persisted_auxiliary_info_iterator]: ../aptosdb/struct.AptosDB.html#method.get_persisted_auxiliary_info_iterator
        fn get_persisted_auxiliary_info_iterator(
            &self,
            start_version: Version,
            num_persisted_auxiliary_info: usize,
        ) -> Result<Box<dyn Iterator<Item = Result<PersistedAuxiliaryInfo>> + '_>>;

        /// 返回当前 ledger DB 中仍可读取的第一笔交易版本。
        ///
        /// [AptosDB::get_first_txn_version]: ../aptosdb/struct.AptosDB.html#method.get_first_txn_version
        fn get_first_txn_version(&self) -> Result<Option<Version>>;

        /// 返回 pruner 后仍完整可用的第一个 block 边界。
        ///
        /// [AptosDB::get_first_viable_block]: ../aptosdb/struct.AptosDB.html#method.get_first_viable_block
        fn get_first_viable_block(&self) -> Result<(Version, BlockHeight)>;

        /// 返回仍保留 write set 的最早交易版本；早于该版本的数据可能已被裁剪。
        ///
        /// [AptosDB::get_first_write_set_version]: ../aptosdb/struct.AptosDB.html#method.get_first_write_set_version
        fn get_first_write_set_version(&self) -> Result<Option<Version>>;

        /// 读取交易输出列表及证明；State Sync 依赖它拉取已验证 chunk。
        ///
        /// [AptosDB::get_transaction_outputs]: ../aptosdb/struct.AptosDB.html#method.get_transaction_outputs
        fn get_transaction_outputs(
            &self,
            start_version: Version,
            limit: u64,
            ledger_version: Version,
        ) -> Result<TransactionOutputListWithProofV2>;

        fn get_transaction_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> Result<Box<dyn Iterator<Item = Result<Transaction>> + '_>>;

        fn get_transaction_info_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> Result<Box<dyn Iterator<Item = Result<TransactionInfo>> + '_>>;

        fn get_events_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> Result<Box<dyn Iterator<Item = Result<Vec<ContractEvent>>> + '_>>;

        fn get_write_set_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> Result<Box<dyn Iterator<Item = Result<WriteSet>> + '_>>;

        fn get_transaction_accumulator_range_proof(
            &self,
            start_version: Version,
            limit: u64,
            ledger_version: Version,
        ) -> Result<TransactionAccumulatorRangeProof>;

        /// 读取包含指定版本的 block 时间戳。
        ///
        /// [AptosDB::get_block_timestamp]:
        /// ../aptosdb/struct.AptosDB.html#method.get_block_timestamp
        fn get_block_timestamp(&self, version: Version) -> Result<u64>;

        /// 读取最近的 `NewBlockEvent`，用于按 block 维度恢复版本和时间信息。
        fn get_latest_block_events(&self, num_events: usize) -> Result<Vec<EventWithVersion>>;

        /// 返回包含输入交易版本的 block 起止版本以及 `NewBlockEvent`。
        fn get_block_info_by_version(
            &self,
            version: Version,
        ) -> Result<(Version, Version, NewBlockEvent)>;

        /// 按 block height 返回对应 block 的起止版本以及 `NewBlockEvent`。
        fn get_block_info_by_height(
            &self,
            height: u64,
        ) -> Result<(Version, Version, NewBlockEvent)>;

        /// 返回给定时间戳之前最后一笔已提交交易的版本。
        ///
        /// 调用方必须保证目标时间戳之后存在已提交 block；否则下一次提交的 block 可能仍小于请求时间，
        /// 该查询就没有稳定边界。
        fn get_last_version_before_timestamp(
            &self,
            _timestamp: u64,
            _ledger_version: Version,
        ) -> Result<Version>;

        /// 返回存储当前持有的最新 epoch state。
        fn get_latest_epoch_state(&self) -> Result<EpochState>;

        /// 返回最新已确认 ledger info；空数据库或未 bootstrap 时可能为 `None`。
        fn get_latest_ledger_info_option(&self) -> Result<Option<LedgerInfoWithSignatures>>;

        /// 返回最新 synced 交易版本；该版本可能来自 state sync 保存，但尚未形成本地 committed version。
        fn get_synced_version(&self) -> Result<Option<Version>>;

        /// 返回最新 pre-committed 交易版本。
        ///
        /// 该版本包含已经写入 DB、但还未被共识确认或被 state sync peer 的已验证
        /// `LedgerInfo` 证明的交易。节点重启时可截断这些未确认数据。
        fn get_pre_committed_version(&self) -> Result<Option<Version>>;

        /// 返回最新 state checkpoint 版本；不存在 checkpoint 时返回 `None`。
        fn get_latest_state_checkpoint_version(&self) -> Result<Option<Version>>;

        /// 返回严格小于 `next_version` 的最新 state snapshot。
        fn get_state_snapshot_before(
            &self,
            next_version: Version,
        ) -> Result<Option<(Version, HashValue)>>;

        /// 返回某个账户已提交交易的摘要列表。
        ///
        /// 每个摘要包含 sender、交易哈希、版本和 replay protector。若提供 `start_version`，
        /// 结果从该版本向后取；否则若提供 `end_version`，结果到该版本为止向前取。返回数量最多为
        /// `limit`，并始终按版本升序排列。
        fn get_account_transaction_summaries(
            &self,
            address: AccountAddress,
            start_version: Option<u64>,
            end_version: Option<u64>,
            limit: u64,
            ledger_version: Version,
        ) -> Result<Vec<IndexedTransactionSummary>>;

        /// 基于客户端已知版本和带签名 ledger info，返回可证明新状态的 state proof。
        fn get_state_proof_with_ledger_info(
            &self,
            known_version: u64,
            ledger_info: LedgerInfoWithSignatures,
        ) -> Result<StateProof>;

        /// 基于客户端已知版本，返回相对最新 ledger info 的 state proof。
        fn get_state_proof(&self, known_version: u64) -> Result<StateProof>;

        /// 读取指定版本下某个 state key 的值。
        ///
        /// [AptosDB::get_state_value_by_version]:
        /// ../aptosdb/struct.AptosDB.html#method.get_state_value_by_version
        fn get_state_value_by_version(
            &self,
            state_key: &StateKey,
            version: Version,
        ) -> Result<Option<StateValue>>;

        /// 读取不晚于指定版本的最新 state value 及其实际写入版本。
        ///
        /// [AptosDB::get_state_value_with_version_by_version]:
        /// ../aptosdb/struct.AptosDB.html#method.get_state_value_with_version_by_version
        fn get_state_value_with_version_by_version(
            &self,
            state_key: &StateKey,
            version: Version,
        ) -> Result<Option<(Version, StateValue)>>;

        /// 返回指定 state key hash 在指定版本下的 sparse merkle proof。
        fn get_state_proof_by_version_ext(
            &self,
            key_hash: &HashValue,
            version: Version,
            root_depth: usize,
            use_hot_state: bool,
        ) -> Result<SparseMerkleProofExt>;

        /// 从指定版本的状态树中读取 state value，并返回证明该状态根的 sparse merkle proof。
        ///
        /// [AptosDB::get_account_state_with_proof_by_version]:
        /// ../aptosdb/struct.AptosDB.html#method.get_account_state_with_proof_by_version
        ///
        /// 主要供 executor 内部读取状态和 proof 使用。
        fn get_state_value_with_proof_by_version_ext(
            &self,
            key_hash: HashValue,
            version: Version,
            root_depth: usize,
        ) -> Result<(Option<StateValue>, SparseMerkleProofExt)>;

        /// 返回指定版本下仍在 hot state 中的 `HotStateValue` 及其 hot state root proof。
        ///
        /// `None` 表示该 key 从未进入 hot set，或在该版本之前已被驱逐。
        fn get_hot_state_value_with_proof_by_version_ext(
            &self,
            key_hash: HashValue,
            version: Version,
            root_depth: usize,
        ) -> Result<(Option<HotStateValue>, SparseMerkleProofExt)>;

        /// 返回最新 pre-committed ledger summary，即使数据库尚未完成 bootstrap 也可调用。
        ///
        /// Db-bootstrapper 用它判断本地进度和启动边界。
        fn get_pre_committed_ledger_summary(&self) -> Result<LedgerSummary>;

        fn get_persisted_state(&self) -> Result<(Arc<dyn HotStateView>, State)>;

        fn get_persisted_state_summary(&self) -> Result<StateSummary>;

        /// 返回 `known_version` 所在 epoch 的 ending ledger info。
        fn get_epoch_ending_ledger_info(
            &self,
            known_version: u64,
        ) -> Result<LedgerInfoWithSignatures>;

        /// 返回指定 epoch 范围内的 epoch ending ledger info 迭代器。
        ///
        /// 注意：`end_epoch` 是开区间；例如范围 `[1, 5)` 会返回 epoch 1 到 4 的 ending
        /// ledger info。
        fn get_epoch_ending_ledger_info_iterator(
            &self,
            start_epoch: u64,
            end_epoch: u64,
        ) -> Result<Box<dyn Iterator<Item = Result<LedgerInfoWithSignatures>> + '_>>;

        /// 返回指定版本的 transaction accumulator root hash。
        ///
        /// 调用方必须保证版本不大于当前最新可读版本。
        fn get_accumulator_root_hash(&self, _version: Version) -> Result<HashValue>;

        /// 返回从 `client_known_version` 到 `ledger_version` 的 accumulator 一致性证明。
        ///
        /// 如果客户端已经持有 `client_known_version` 的 accumulator summary，可用该证明把本地
        /// summary 高效扩展到 `ledger_version`，并验证新旧 summary 的前缀关系一致。
        ///
        /// 若客户端首次启动且没有 summary，可传 `client_known_version = None`，含义是从
        /// pre-genesis 开始构造到目标版本的完整 accumulator summary。
        fn get_accumulator_consistency_proof(
            &self,
            _client_known_version: Option<Version>,
            _ledger_version: Version,
        ) -> Result<AccumulatorConsistencyProof>;

        /// 构造指定 `ledger_version` 的 [`TransactionAccumulatorSummary`]。
        ///
        /// 语义上近似调用 `DbReader::get_accumulator_consistency_proof(None, ledger_version)`。
        fn get_accumulator_summary(
            &self,
            ledger_version: Version,
        ) -> Result<TransactionAccumulatorSummary>;

        /// 返回指定版本 state store 中的 state item 总数。
        fn get_state_item_count(&self, version: Version) -> Result<usize>;

        /// 按状态树索引读取一段 state value 及 proof。
        fn get_state_value_chunk_with_proof(
            &self,
            version: Version,
            start_idx: usize,
            chunk_size: usize,
        ) -> Result<StateValueChunkWithProof>;

        /// 返回从指定状态树索引开始的 state key/value 迭代器。
        fn get_state_value_chunk_iter(
            &self,
            version: Version,
            first_index: usize,
            chunk_size: usize,
        ) -> Result<Box<dyn Iterator<Item = Result<(StateKey, StateValue)>> + '_>>;

        /// 为调用方提供的 state key/value chunk 构造证明。
        fn get_state_value_chunk_proof(
            &self,
            version: Version,
            first_index: usize,
            state_key_values: Vec<(StateKey, StateValue)>,
        ) -> Result<StateValueChunkWithProof>;

        /// 返回 state merkle pruner 是否启用。
        fn is_state_merkle_pruner_enabled(&self) -> Result<bool>;

        /// 返回 epoch snapshot prune window 配置值。
        fn get_epoch_snapshot_prune_window(&self) -> Result<usize>;

        /// 返回 ledger pruner 是否启用。
        fn is_ledger_pruner_enabled(&self) -> Result<bool>;

        /// 返回 ledger prune window 配置值。
        fn get_ledger_prune_window(&self) -> Result<usize>;

        /// 返回某个 epoch 结束版本的 state storage usage。
        fn get_state_storage_usage(&self, version: Option<Version>) -> Result<StateStorageUsage>;

        fn get_event_by_version_and_index(
            &self,
            version: Version,
            index: u64,
        ) -> Result<ContractEvent>;
    ); // end delegated

    /// 返回最新已确认 ledger info；未找到时转为 `AptosDbError::Other`。
    fn get_latest_ledger_info(&self) -> Result<LedgerInfoWithSignatures> {
        self.get_latest_ledger_info_option().and_then(|opt| {
            opt.ok_or_else(|| AptosDbError::Other("Latest LedgerInfo not found.".to_string()))
        })
    }

    /// 返回最新 committed version；未 bootstrap 或空库会报错。
    ///
    /// 注意：该值不同于 `get_synced_version()`，后者可能包含尚未 committed 的同步进度。
    fn get_latest_ledger_info_version(&self) -> Result<Version> {
        self.get_latest_ledger_info()
            .map(|li| li.ledger_info().version())
    }

    /// 返回最新 committed version 以及对应 block 时间戳。
    fn get_latest_commit_metadata(&self) -> Result<(Version, u64)> {
        let ledger_info_with_sig = self.get_latest_ledger_info()?;
        let ledger_info = ledger_info_with_sig.ledger_info();
        Ok((ledger_info.version(), ledger_info.timestamp_usecs()))
    }

    fn get_state_value_with_proof_by_version(
        &self,
        state_key: &StateKey,
        version: Version,
    ) -> Result<(Option<StateValue>, SparseMerkleProof)> {
        // TODO(HotState): 复核所有调用方，必要时先查询 hot state。
        self.get_state_value_with_proof_by_version_ext(
            *state_key.crypto_hash_ref(),
            version,
            /* root_depth = */ 0,
        )
        .map(|(value, proof_ext)| (value, proof_ext.into()))
    }

    fn ensure_synced_version(&self) -> Result<Version> {
        self.get_synced_version()?
            .ok_or_else(|| AptosDbError::NotFound("Synced version not found.".to_string()))
    }

    fn expect_synced_version(&self) -> Version {
        self.ensure_synced_version()
            .expect("Failed to get synced version.")
    }

    fn ensure_pre_committed_version(&self) -> Result<Version> {
        self.get_pre_committed_version()?
            .ok_or_else(|| AptosDbError::NotFound("Pre-committed version not found.".to_string()))
    }
}

/// Aptos 存储对外暴露的写入接口集合。
///
/// `DbWriter` 只定义持久化边界，不拥有执行结果本身。调用方必须按版本连续提交，并正确区分
/// state sync 的已验证 chunk、consensus 的 optimistic pre-commit、以及最终 ledger info 确认。
#[allow(unused_variables)]
pub trait DbWriter: Send + Sync {
    /// 创建有状态的 state snapshot receiver。
    ///
    /// 调用方需要先通过 `add_chunk()` 逐段写入账户状态，最后调用 `finish_box()` 完成快照。
    /// receiver 拥有恢复过程中的中间状态，drop 前未 finish 的快照不能作为可用状态根。
    fn get_state_snapshot_receiver(
        &self,
        version: Version,
        expected_root_hash: HashValue,
    ) -> Result<Box<dyn StateSnapshotReceiver<StateKey, StateValue>>> {
        unimplemented!()
    }

    /// 完成已经通过 state snapshot receiver 恢复到数据库中的快照。
    ///
    /// 该步骤用于 bootstrap transaction accumulator、写入 transaction info、保存 epoch ending
    /// ledger info 并删除 genesis 占位。调用前必须已经验证 `output_with_proof`，且 state
    /// snapshot 恢复版本必须与这里传入的版本一致。
    fn finalize_state_snapshot(
        &self,
        version: Version,
        output_with_proof: TransactionOutputListWithProofV2,
        ledger_infos: &[LedgerInfoWithSignatures],
    ) -> Result<()> {
        unimplemented!()
    }

    /// 持久化 state sync 已验证的交易 chunk。
    ///
    /// 有交易时先走 `pre_commit_ledger()` 写入底层数据，再用 `commit_ledger()` 推进 synced
    /// 或 committed 进度。空 chunk 且没有 ledger info 只表示 reconfig suffix，无需写入。
    fn save_transactions(
        &self,
        chunk: ChunkToCommit,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        sync_commit: bool,
    ) -> Result<()> {
        // reconfig suffix 可能没有交易，只需要保持接口幂等。
        if ledger_info_with_sigs.is_none() && chunk.is_empty() {
            return Ok(());
        }

        if !chunk.is_empty() {
            self.pre_commit_ledger(chunk.clone(), sync_commit)?;
        }
        let version_to_commit = if let Some(ledger_info_with_sigs) = ledger_info_with_sigs {
            ledger_info_with_sigs.ledger_info().version()
        } else {
            chunk.expect_last_version()
        };
        self.commit_ledger(version_to_commit, ledger_info_with_sigs, Some(chunk))
    }

    /// 乐观地把交易 chunk 写入 ledger。
    ///
    /// consensus 在执行结果获得最终 ledger info 前调用该接口，把 block 输出先写到底层 DB。
    /// 这些数据已经影响 pre-committed version，但还不能被视为 committed。
    ///
    /// # 恢复边界
    /// - 若这些 block 后续被确认进入 ledger，调用方必须再以 `LedgerInfoWithSignatures` 调用
    ///   `commit_ledger()`。
    /// - 若未被确认，consensus 必须 panic/reboot；重启时 DB 会截断未确认的 pre-commit 数据，
    ///   节点不能在内存中继续假装这些状态有效。
    fn pre_commit_ledger(&self, chunk: ChunkToCommit, sync_commit: bool) -> Result<()> {
        unimplemented!()
    }

    /// 将 pre-committed 交易推进为 synced 或 committed ledger 进度。
    ///
    /// 传入 `LedgerInfoWithSignatures` 时，同时推进 synced version 和 committed version；
    /// 未传入时仅推进 synced version，常用于 state sync 保存已经验证但尚未本地最终确认的进度。
    fn commit_ledger(
        &self,
        version: Version,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        chunk_opt: Option<ChunkToCommit>,
    ) -> Result<()> {
        unimplemented!()
    }
}

#[derive(Clone)]
pub struct DbReaderWriter {
    pub reader: Arc<dyn DbReader>,
    pub writer: Arc<dyn DbWriter>,
}

impl DbReaderWriter {
    pub fn new<D: 'static + DbReader + DbWriter>(db: D) -> Self {
        let reader = Arc::new(db);
        let writer = Arc::clone(&reader);

        Self { reader, writer }
    }

    pub fn from_arc<D: 'static + DbReader + DbWriter>(arc_db: Arc<D>) -> Self {
        let reader = Arc::clone(&arc_db);
        let writer = Arc::clone(&arc_db);

        Self { reader, writer }
    }

    pub fn wrap<D: 'static + DbReader + DbWriter>(db: D) -> (Arc<D>, Self) {
        let arc_db = Arc::new(db);
        (Arc::clone(&arc_db), Self::from_arc(arc_db))
    }
}

/// storage service 使用的网络请求类型。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum StorageRequest {
    GetStateValueByVersionRequest(Box<GetStateValueByVersionRequest>),
    GetStartupInfoRequest,
    SaveTransactionsRequest(Box<SaveTransactionsRequest>),
}

#[derive(Debug, PartialEq, Eq, Clone, Deserialize, Serialize)]
pub struct GetStateValueByVersionRequest {
    /// 要读取的资源访问 key。
    pub state_key: StateKey,

    /// 查询锚定的 ledger 版本。
    pub version: Version,
}

impl GetStateValueByVersionRequest {
    /// 构造按版本读取 state value 的请求。
    pub fn new(state_key: StateKey, version: Version) -> Self {
        Self { state_key, version }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct SaveTransactionsRequest {
    pub txns_to_commit: Vec<TransactionToCommit>,
    pub first_version: Version,
    pub ledger_info_with_signatures: Option<LedgerInfoWithSignatures>,
}

impl SaveTransactionsRequest {
    /// 构造通过 storage service 保存交易 chunk 的请求。
    pub fn new(
        txns_to_commit: Vec<TransactionToCommit>,
        first_version: Version,
        ledger_info_with_signatures: Option<LedgerInfoWithSignatures>,
    ) -> Self {
        SaveTransactionsRequest {
            txns_to_commit,
            first_version,
            ledger_info_with_signatures,
        }
    }
}

pub fn jmt_update_refs<K>(
    jmt_updates: &[(HashValue, Option<(HashValue, K)>)],
) -> Vec<(HashValue, Option<&(HashValue, K)>)> {
    jmt_updates.iter().map(|(x, y)| (*x, y.as_ref())).collect()
}

#[macro_export]
macro_rules! db_anyhow {
    ($($arg:tt)*) => {
        AptosDbError::Other(format!($($arg)*))
    };
}

#[macro_export]
macro_rules! db_not_found_bail {
    ($($arg:tt)*) => {
        return Err(AptosDbError::NotFound(format!($($arg)*)))
    };
}

#[macro_export]
macro_rules! db_other_bail {
    ($($arg:tt)*) => {
        return Err(AptosDbError::Other(format!($($arg)*)))
    };
}

#[macro_export]
macro_rules! db_ensure {
    ($cond:expr, $($arg:tt)*) => {
        if !$cond {
            return Err(AptosDbError::Other(format!($($arg)*)));
        }
    };
}
