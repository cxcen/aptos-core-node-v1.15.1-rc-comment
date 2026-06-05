// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error::Error, metrics};
use aptos_config::config::StorageServiceConfig;
use aptos_logger::{debug, warn};
use aptos_storage_interface::{AptosDbError, DbReader, Result as StorageResult};
use aptos_storage_service_types::{
    requests::{GetTransactionDataWithProofRequest, TransactionDataRequestType},
    responses::{
        CompleteDataRange, DataResponse, DataSummary, TransactionDataResponseType,
        TransactionDataWithProofResponse,
    },
};
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{
    contract_event::ContractEvent,
    epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures,
    proof::{
        AccumulatorRangeProof, TransactionAccumulatorRangeProof, TransactionInfoListWithProof,
    },
    state_store::{
        state_key::StateKey,
        state_value::{StateValue, StateValueChunkWithProof},
    },
    transaction::{
        PersistedAuxiliaryInfo, Transaction, TransactionAuxiliaryData, TransactionInfo,
        TransactionListWithAuxiliaryInfos, TransactionListWithProof, TransactionListWithProofV2,
        TransactionOutput, TransactionOutputListWithAuxiliaryInfos, TransactionOutputListWithProof,
        TransactionOutputListWithProofV2, Version,
    },
    write_set::WriteSet,
};
use serde::Serialize;
use std::{cmp::min, sync::Arc, time::Instant};

/// storage server 访问本地存储的抽象接口。
///
/// 实现方通常包装 AptosDB。接口返回的数据必须带足够 proof 供远端验证，同时允许因为响应大小、
/// chunk 上限或读取时间限制返回少于请求闭区间的条目；调用方需要根据返回条目数继续补请求。
pub trait StorageReaderInterface: Clone + Send + 'static {
    /// 返回本地存储当前可服务数据范围的 summary。
    ///
    /// summary 会反映 pruner 后的最低版本、最高 synced ledger info、epoch ending 范围和 state 范围。
    fn get_data_summary(&self) -> aptos_storage_service_types::Result<DataSummary, Error>;

    /// 返回相对 `proof_version` 的 transactions 和 proof。
    ///
    /// 请求范围是闭区间 `[start_version, end_version]`。实现可以因为网络 frame、chunk 上限或读取耗时
    /// 返回较短前缀；如果 `include_events` 为 true，响应还会包含对应 events。
    fn get_transactions_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error>;

    /// 返回 epoch ending ledger infos。
    ///
    /// 请求范围是闭区间 `[start_epoch, expected_end_epoch]`。例如 `0..=1` 会返回结束 epoch 0 和 1
    /// 的两个 ledger infos。响应可能因大小或 chunk 限制只返回前缀。
    fn get_epoch_ending_ledger_infos(
        &self,
        start_epoch: u64,
        expected_end_epoch: u64,
    ) -> aptos_storage_service_types::Result<EpochChangeProof, Error>;

    /// 返回相对 `proof_version` 的 transaction outputs 和 proof。
    ///
    /// 请求范围是闭区间 `[start_version, end_version]`，响应可被大小、chunk 或读取时间限制截断。
    fn get_transaction_outputs_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error>;

    /// 返回 transactions 或 outputs，并附带相对 `proof_version` 的 proof。
    ///
    /// 请求范围是闭区间 `[start_version, end_version]`。实现会优先尝试 outputs；如果 outputs 因截断
    /// 多次缩减到配置阈值以下，则回退为 transactions。`include_events` 仅对 transactions 响应生效。
    fn get_transactions_or_outputs_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_num_output_reductions: u64,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error>;

    /// 根据 v2 transaction data request 返回带 proof 的交易数据。
    ///
    /// request 内部决定返回 transactions、outputs 或二者择一的响应形态。
    fn get_transaction_data_with_proof(
        &self,
        transaction_data_with_proof_request: &GetTransactionDataWithProofRequest,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error>;

    /// 返回指定 version 的 state tree 中 state 数量。
    fn get_number_of_states(&self, version: u64)
        -> aptos_storage_service_types::Result<u64, Error>;

    /// 返回指定 version 下 state values 的 chunk 和 proof。
    ///
    /// index 范围是闭区间 `[start_index, end_index]`。响应可能因为网络 frame 或 chunk 上限返回较短前缀。
    fn get_state_value_chunk_with_proof(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
    ) -> aptos_storage_service_types::Result<StateValueChunkWithProof, Error>;
}

/// storage server 使用的 `StorageReaderInterface` 实现。
///
/// 该类型持有 storage config、底层 `DbReader` 和时间源。所有实际 DB 调用通过 `TimedStorageReader`
/// 包装，以便记录读取耗时并支持按响应大小/读取时间截断。
#[derive(Clone)]
pub struct StorageReader {
    /// storage service 配置，包含 chunk 上限、frame 大小和读取时间上限。
    config: StorageServiceConfig,

    /// 底层数据库 reader。
    storage: Arc<dyn DbReader>,

    /// 时间源，用于大小/时间感知 chunking。
    time_service: TimeService,
}

impl StorageReader {
    pub fn new(
        config: StorageServiceConfig,
        storage: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        // 用 timed wrapper 包装 DB reader，统一记录所有 storage read 延迟。
        let storage = Arc::new(TimedStorageReader::new(storage));

        Self {
            config,
            storage,
            time_service,
        }
    }

    /// 返回数据库当前持有的 state values 版本范围。
    ///
    /// 如果 state merkle pruner 未启用，则 state 范围与 transaction 范围相同。启用后，最低 state
    /// version 由 latest version 和 epoch snapshot prune window 推导。这里隐含假设：节点持有某个
    /// version 的 transaction 时，也持有该 version 的完整 state values。
    fn fetch_state_values_range(
        &self,
        latest_version: Version,
        transactions_range: &Option<CompleteDataRange<Version>>,
    ) -> aptos_storage_service_types::Result<Option<CompleteDataRange<Version>>, Error> {
        let pruner_enabled = self.storage.is_state_merkle_pruner_enabled()?;
        if !pruner_enabled {
            return Ok(*transactions_range);
        }
        let pruning_window = self.storage.get_epoch_snapshot_prune_window()?;

        if latest_version > pruning_window as Version {
            // 最低 state version = latest_version - pruning_window + 1。
            let mut lowest_state_version = latest_version
                .checked_sub(pruning_window as Version)
                .ok_or_else(|| {
                    Error::UnexpectedErrorEncountered("Lowest state version has overflown!".into())
                })?;
            lowest_state_version = lowest_state_version.checked_add(1).ok_or_else(|| {
                Error::UnexpectedErrorEncountered("Lowest state version has overflown!".into())
            })?;

            // 构造 pruner 后仍可服务的 state version 闭区间。
            let state_range = CompleteDataRange::new(lowest_state_version, latest_version)
                .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
            return Ok(Some(state_range));
        }

        // 尚未发生 state pruning，直接复用 transaction range。
        Ok(*transactions_range)
    }

    /// 返回数据库当前持有的 transaction version 范围。
    ///
    /// 最低版本来自 transaction pruner 记录；没有任何 transaction 时返回 `None`。
    fn fetch_transaction_range(
        &self,
        latest_version: Version,
    ) -> aptos_storage_service_types::Result<Option<CompleteDataRange<Version>>, Error> {
        let first_transaction_version = self.storage.get_first_txn_version()?;
        if let Some(first_transaction_version) = first_transaction_version {
            let transaction_range =
                CompleteDataRange::new(first_transaction_version, latest_version)
                    .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
            Ok(Some(transaction_range))
        } else {
            Ok(None)
        }
    }

    /// 返回数据库当前持有的 transaction output version 范围。
    ///
    /// 最低版本来自 write set/output pruner 记录；没有 output 时返回 `None`。
    fn fetch_transaction_output_range(
        &self,
        latest_version: Version,
    ) -> aptos_storage_service_types::Result<Option<CompleteDataRange<Version>>, Error> {
        let first_output_version = self.storage.get_first_write_set_version()?;
        if let Some(first_output_version) = first_output_version {
            let output_range = CompleteDataRange::new(first_output_version, latest_version)
                .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
            Ok(Some(output_range))
        } else {
            Ok(None)
        }
    }

    /// 返回受最大响应字节数限制的 epoch ending ledger info 响应。
    ///
    /// 新实现使用 iterator 逐项读取，并同时受最大 item 数、序列化大小和读取时间限制。
    fn get_epoch_ending_ledger_infos_by_size(
        &self,
        start_epoch: u64,
        expected_end_epoch: u64,
        max_response_size: u64,
        use_size_and_time_aware_chunking: bool,
    ) -> Result<EpochChangeProof, Error> {
        // 先按请求闭区间和配置 chunk 上限计算最多尝试读取的 ledger info 数。
        let expected_num_ledger_infos = inclusive_range_len(start_epoch, expected_end_epoch)?;
        let max_num_ledger_infos = self.config.max_epoch_chunk_size;
        let num_ledger_infos_to_fetch = min(expected_num_ledger_infos, max_num_ledger_infos);

        // 未启用大小/时间感知 chunking 时，走旧的递归截断逻辑。
        if !use_size_and_time_aware_chunking {
            return self.get_epoch_ending_ledger_infos_by_size_legacy(
                start_epoch,
                expected_end_epoch,
                num_ledger_infos_to_fetch,
                max_response_size,
            );
        }

        // `DbReader` 的 end epoch 是开区间上界，而 storage service request 使用闭区间。
        // 因此读取 `start_epoch..end_epoch` 才能覆盖 `expected_end_epoch`。
        let end_epoch = start_epoch
            .checked_add(num_ledger_infos_to_fetch)
            .ok_or_else(|| Error::UnexpectedErrorEncountered("End epoch has overflown!".into()))?;

        // iterator 按 epoch 顺序返回 ledger infos。
        let mut epoch_ending_ledger_info_iterator = self
            .storage
            .get_epoch_ending_ledger_info_iterator(start_epoch, end_epoch)?;

        // 保存已成功读取并允许放入响应的 ledger infos。
        let mut epoch_ending_ledger_infos = vec![];

        // tracker 同时跟踪 item 数、累计序列化大小和 storage read 时间。
        let mut response_progress_tracker = ResponseDataProgressTracker::new(
            num_ledger_infos_to_fetch,
            max_response_size,
            self.config.max_storage_read_wait_time_ms,
            self.time_service.clone(),
        );

        // 在未达到任何截断条件前持续读取。
        while !response_progress_tracker.is_response_complete() {
            match epoch_ending_ledger_info_iterator.next() {
                Some(Ok(epoch_ending_ledger_info)) => {
                    // 先估算单项序列化大小，避免响应超过网络 frame。
                    let num_serialized_bytes = get_num_serialized_bytes(&epoch_ending_ledger_info)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;

                    // tracker 允许该项后再加入响应列表。
                    if response_progress_tracker
                        .data_items_fits_in_response(true, num_serialized_bytes)
                    {
                        epoch_ending_ledger_infos.push(epoch_ending_ledger_info);
                        response_progress_tracker.add_data_item(num_serialized_bytes);
                    } else {
                        // 当前项会导致响应超限，停止继续读取。
                        break;
                    }
                },
                Some(Err(error)) => {
                    return Err(Error::StorageErrorEncountered(error.to_string()));
                },
                None => {
                    // iterator 提前结束说明底层存储没有返回预期范围的完整数据。
                    warn!(
                        "The epoch ending ledger info iterator is missing data! \
                        Start epoch: {:?}, expected end epoch: {:?}, num ledger infos to fetch: {:?}",
                        start_epoch, expected_end_epoch, num_ledger_infos_to_fetch
                    );
                    break;
                },
            }
        }

        // 用实际返回前缀创建 epoch change proof。
        let epoch_change_proof = EpochChangeProof::new(epoch_ending_ledger_infos, false);

        // 如果响应因大小、时间或 item 上限被截断，则记录指标。
        response_progress_tracker
            .update_data_truncation_metrics(DataResponse::get_epoch_ending_ledger_info_label());

        Ok(epoch_change_proof)
    }

    /// 返回受最大响应字节数限制的 epoch ending ledger info 响应。
    ///
    /// 这是旧实现：先按 item 数读取整段，再检测序列化大小；超限时递归减半请求范围。
    fn get_epoch_ending_ledger_infos_by_size_legacy(
        &self,
        start_epoch: u64,
        expected_end_epoch: u64,
        mut num_ledger_infos_to_fetch: u64,
        max_response_size: u64,
    ) -> Result<EpochChangeProof, Error> {
        while num_ledger_infos_to_fetch >= 1 {
            // `DbReader` 使用开区间上界；这里把闭区间终点转换为 `end_epoch + 1`。
            let end_epoch = start_epoch
                .checked_add(num_ledger_infos_to_fetch)
                .ok_or_else(|| {
                    Error::UnexpectedErrorEncountered("End epoch has overflown!".into())
                })?;
            let epoch_change_proof = self
                .storage
                .get_epoch_ending_ledger_infos(start_epoch, end_epoch)?;
            if num_ledger_infos_to_fetch == 1 {
                // 至少返回一个 item，即使它单独超出目标 frame 大小。
                return Ok(epoch_change_proof);
            }

            // 如果序列化后超过 frame 上限，则减半范围重试。
            let (overflow_frame, num_bytes) =
                check_overflow_network_frame(&epoch_change_proof, max_response_size)?;
            if !overflow_frame {
                return Ok(epoch_change_proof);
            } else {
                metrics::increment_chunk_truncation_counter(
                    metrics::TRUNCATION_FOR_SIZE,
                    DataResponse::EpochEndingLedgerInfos(epoch_change_proof).get_label(),
                );
                let new_num_ledger_infos_to_fetch = num_ledger_infos_to_fetch / 2;
                debug!("The request for {:?} ledger infos was too large (num bytes: {:?}, limit: {:?}). Retrying with {:?}.",
                    num_ledger_infos_to_fetch, num_bytes, max_response_size, new_num_ledger_infos_to_fetch);
                // 用一半 item 数重试，逐步找到能放入 frame 的最大前缀。
                num_ledger_infos_to_fetch = new_num_ledger_infos_to_fetch;
            }
        }

        Err(Error::UnexpectedErrorEncountered(format!(
            "Unable to serve the get_epoch_ending_ledger_infos request! Start epoch: {:?}, \
            expected end epoch: {:?}. The data cannot fit into a single network frame!",
            start_epoch, expected_end_epoch
        )))
    }

    /// 返回受最大响应字节数限制的 transaction proof 响应。
    ///
    /// 新实现用多个 DB iterator 同步推进 transactions、infos、events 和 auxiliary infos；
    /// 任一截断条件触发后，用已经读取的连续前缀构造 proof。
    fn get_transactions_with_proof_by_size(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_response_size: u64,
        use_size_and_time_aware_chunking: bool,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        // 按请求闭区间和配置 chunk 上限计算本轮最多读取的交易数。
        let expected_num_transactions = inclusive_range_len(start_version, end_version)?;
        let max_num_transactions = self.config.max_transaction_chunk_size;
        let num_transactions_to_fetch = min(expected_num_transactions, max_num_transactions);

        // 未启用大小/时间感知 chunking 时，走旧的递归截断实现。
        if !use_size_and_time_aware_chunking {
            return self.get_transactions_with_proof_by_size_legacy(
                proof_version,
                start_version,
                end_version,
                num_transactions_to_fetch,
                include_events,
                max_response_size,
            );
        }

        // 获取并行 iterator，保证每个 version 的 transaction/info/events/auxiliary info 一起推进。
        let transaction_iterator = self
            .storage
            .get_transaction_iterator(start_version, num_transactions_to_fetch)?;
        let transaction_info_iterator = self
            .storage
            .get_transaction_info_iterator(start_version, num_transactions_to_fetch)?;
        let transaction_events_iterator = if include_events {
            self.storage
                .get_events_iterator(start_version, num_transactions_to_fetch)?
        } else {
            // 不请求 events 时使用空 events iterator，保持 multizip 的 version 对齐。
            Box::new(std::iter::repeat_n(
                Ok(vec![]),
                num_transactions_to_fetch as usize,
            ))
        };
        let persisted_auxiliary_info_iterator =
            self.storage.get_persisted_auxiliary_info_iterator(
                start_version,
                num_transactions_to_fetch as usize,
            )?;

        let mut multizip_iterator = itertools::multizip((
            transaction_iterator,
            transaction_info_iterator,
            transaction_events_iterator,
            persisted_auxiliary_info_iterator,
        ));

        // 分别缓存已允许加入响应的各类数据。
        let mut transactions = vec![];
        let mut transaction_infos = vec![];
        let mut transaction_events = vec![];
        let mut persisted_auxiliary_infos = vec![];

        // tracker 控制 item 数、序列化大小和读取耗时。
        let mut response_progress_tracker = ResponseDataProgressTracker::new(
            num_transactions_to_fetch,
            max_response_size,
            self.config.max_storage_read_wait_time_ms,
            self.time_service.clone(),
        );

        // 按 version 顺序尽可能读取连续 transaction 前缀。
        while !response_progress_tracker.is_response_complete() {
            match multizip_iterator.next() {
                Some((Ok(transaction), Ok(info), Ok(events), Ok(persisted_auxiliary_info))) => {
                    // 当前 version 的所有数据都要计入响应大小。
                    let num_transaction_bytes = get_num_serialized_bytes(&transaction)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_info_bytes = get_num_serialized_bytes(&info)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_events_bytes = get_num_serialized_bytes(&events)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_auxiliary_info_bytes =
                        get_num_serialized_bytes(&persisted_auxiliary_info).map_err(|error| {
                            Error::UnexpectedErrorEncountered(error.to_string())
                        })?;

                    // 只有完整一组数据能放入响应时才加入列表，保持各列表长度一致。
                    let total_serialized_bytes = num_transaction_bytes
                        + num_info_bytes
                        + num_events_bytes
                        + num_auxiliary_info_bytes;
                    if response_progress_tracker
                        .data_items_fits_in_response(true, total_serialized_bytes)
                    {
                        transactions.push(transaction);
                        transaction_infos.push(info);
                        transaction_events.push(events);
                        persisted_auxiliary_infos.push(persisted_auxiliary_info);

                        response_progress_tracker.add_data_item(total_serialized_bytes);
                    } else {
                        // 再加入会超过截断条件，停止读取。
                        break;
                    }
                },
                Some((Err(error), _, _, _))
                | Some((_, Err(error), _, _))
                | Some((_, _, Err(error), _))
                | Some((_, _, _, Err(error))) => {
                    return Err(Error::StorageErrorEncountered(error.to_string()));
                },
                None => {
                    // iterator 提前结束说明底层存储缺少预期 version 范围的数据。
                    warn!(
                        "The iterators for transactions, transaction infos, events and \
                        persisted auxiliary infos are missing data! Start version: {:?}, \
                        end version: {:?}, num transactions to fetch: {:?}, num fetched: {:?}.",
                        start_version,
                        end_version,
                        num_transactions_to_fetch,
                        transactions.len()
                    );
                    break;
                },
            }
        }

        // 为实际返回的连续 transaction 前缀生成 accumulator range proof。
        let accumulator_range_proof = self.storage.get_transaction_accumulator_range_proof(
            start_version,
            transactions.len() as u64,
            proof_version,
        )?;
        let info_list_with_proof =
            TransactionInfoListWithProof::new(accumulator_range_proof, transaction_infos);

        // 根据请求决定是否携带 events。
        let transaction_events = if include_events {
            Some(transaction_events)
        } else {
            None
        };
        let transaction_list_with_proof = TransactionListWithProof::new(
            transactions,
            transaction_events,
            Some(start_version),
            info_list_with_proof,
        );

        // 响应被截断时记录原因。
        response_progress_tracker
            .update_data_truncation_metrics(DataResponse::get_transactions_with_proof_v2_label());

        // v2 响应会附带 persisted auxiliary infos。
        let transaction_list_with_proof_v2 =
            TransactionListWithProofV2::new(TransactionListWithAuxiliaryInfos::new(
                transaction_list_with_proof,
                persisted_auxiliary_infos,
            ));
        let response = TransactionDataWithProofResponse {
            transaction_data_response_type: TransactionDataResponseType::TransactionData,
            transaction_list_with_proof: Some(transaction_list_with_proof_v2),
            transaction_output_list_with_proof: None,
        };
        Ok(response)
    }

    /// 返回受最大响应字节数限制的 transaction proof 响应。
    ///
    /// 旧实现先调用 DB 读取完整候选 chunk，再在超出 frame 时把 item 数减半重试。
    fn get_transactions_with_proof_by_size_legacy(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        mut num_transactions_to_fetch: u64,
        include_events: bool,
        max_response_size: u64,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        while num_transactions_to_fetch >= 1 {
            let transaction_list_with_proof = self.storage.get_transactions(
                start_version,
                num_transactions_to_fetch,
                proof_version,
                include_events,
            )?;
            let response = TransactionDataWithProofResponse {
                transaction_data_response_type: TransactionDataResponseType::TransactionData,
                transaction_list_with_proof: Some(transaction_list_with_proof),
                transaction_output_list_with_proof: None,
            };
            if num_transactions_to_fetch == 1 {
                // 至少返回一个 item，即使它单独超出目标 frame 大小。
                return Ok(response);
            }

            // 如果响应超过 frame 上限，则减半范围重试。
            let (overflow_frame, num_bytes) =
                check_overflow_network_frame(&response, max_response_size)?;
            if !overflow_frame {
                return Ok(response);
            } else {
                metrics::increment_chunk_truncation_counter(
                    metrics::TRUNCATION_FOR_SIZE,
                    DataResponse::TransactionDataWithProof(response).get_label(),
                );
                let new_num_transactions_to_fetch = num_transactions_to_fetch / 2;
                debug!("The request for {:?} transactions was too large (num bytes: {:?}, limit: {:?}). Retrying with {:?}.",
                    num_transactions_to_fetch, num_bytes, max_response_size, new_num_transactions_to_fetch);
                // 用一半 item 数重试。
                num_transactions_to_fetch = new_num_transactions_to_fetch;
            }
        }

        Err(Error::UnexpectedErrorEncountered(format!(
            "Unable to serve the get_transactions_with_proof request! Proof version: {:?}, \
            start version: {:?}, end version: {:?}, include events: {:?}. The data cannot fit into \
            a single network frame!",
            proof_version, start_version, end_version, include_events,
        )))
    }

    /// 返回受最大响应字节数限制的 transaction output proof 响应。
    ///
    /// 新实现逐 version 读取 transaction、info、write set、events 和 persisted auxiliary infos，
    /// 然后在内存中组装 `TransactionOutput`。
    fn get_transaction_outputs_with_proof_by_size(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        max_response_size: u64,
        is_transaction_or_output_request: bool,
        use_size_and_time_aware_chunking: bool,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        // 按请求闭区间和配置 chunk 上限计算本轮最多读取的 output 数。
        let expected_num_outputs = inclusive_range_len(start_version, end_version)?;
        let max_num_outputs = self.config.max_transaction_output_chunk_size;
        let num_outputs_to_fetch = min(expected_num_outputs, max_num_outputs);

        // 未启用大小/时间感知 chunking 时使用旧实现。
        if !use_size_and_time_aware_chunking {
            return self.get_transaction_outputs_with_proof_by_size_legacy(
                proof_version,
                start_version,
                end_version,
                num_outputs_to_fetch,
                max_response_size,
            );
        }

        // 获取构造 output 所需的并行 iterator；所有 iterator 必须按同一 version 顺序推进。
        let transaction_iterator = self
            .storage
            .get_transaction_iterator(start_version, num_outputs_to_fetch)?;
        let transaction_info_iterator = self
            .storage
            .get_transaction_info_iterator(start_version, num_outputs_to_fetch)?;
        let transaction_write_set_iterator = self
            .storage
            .get_write_set_iterator(start_version, num_outputs_to_fetch)?;
        let transaction_events_iterator = self
            .storage
            .get_events_iterator(start_version, num_outputs_to_fetch)?;
        let persisted_auxiliary_info_iterator = self
            .storage
            .get_persisted_auxiliary_info_iterator(start_version, num_outputs_to_fetch as usize)?;
        let mut multizip_iterator = itertools::multizip((
            transaction_iterator,
            transaction_info_iterator,
            transaction_write_set_iterator,
            transaction_events_iterator,
            persisted_auxiliary_info_iterator,
        ));

        // 保存已允许加入响应的 output 相关数据。
        let mut transactions_and_outputs = vec![];
        let mut transaction_infos = vec![];
        let mut persisted_auxiliary_infos = vec![];

        // tracker 控制 item 数、序列化大小和读取耗时。
        let mut response_progress_tracker = ResponseDataProgressTracker::new(
            num_outputs_to_fetch,
            max_response_size,
            self.config.max_storage_read_wait_time_ms,
            self.time_service.clone(),
        );

        // 按 version 顺序尽可能读取连续 output 前缀。
        while !response_progress_tracker.is_response_complete() {
            match multizip_iterator.next() {
                Some((
                    Ok(transaction),
                    Ok(info),
                    Ok(write_set),
                    Ok(events),
                    Ok(persisted_auxiliary_info),
                )) => {
                    // 由 write set、events 和 execution info 组装 transaction output。
                    let output = TransactionOutput::new(
                        write_set,
                        events,
                        info.gas_used(),
                        info.status().clone().into(),
                        // auxiliary data 已不再由该响应承载。
                        TransactionAuxiliaryData::None,
                    );

                    // 当前 version 的 transaction、info、output 和 auxiliary info 都计入响应大小。
                    let num_transaction_bytes = get_num_serialized_bytes(&transaction)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_info_bytes = get_num_serialized_bytes(&info)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_output_bytes = get_num_serialized_bytes(&output)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
                    let num_auxiliary_info_bytes =
                        get_num_serialized_bytes(&persisted_auxiliary_info).map_err(|error| {
                            Error::UnexpectedErrorEncountered(error.to_string())
                        })?;

                    // 只有完整一组数据可放入响应时才加入列表。
                    let total_serialized_bytes = num_transaction_bytes
                        + num_info_bytes
                        + num_output_bytes
                        + num_auxiliary_info_bytes;
                    if response_progress_tracker.data_items_fits_in_response(
                        !is_transaction_or_output_request,
                        total_serialized_bytes,
                    ) {
                        transactions_and_outputs.push((transaction, output));
                        transaction_infos.push(info);
                        persisted_auxiliary_infos.push(persisted_auxiliary_info);

                        response_progress_tracker.add_data_item(total_serialized_bytes);
                    } else {
                        // 再加入会超过截断条件，停止读取。
                        break;
                    }
                },
                Some((Err(error), _, _, _, _))
                | Some((_, Err(error), _, _, _))
                | Some((_, _, Err(error), _, _))
                | Some((_, _, _, Err(error), _))
                | Some((_, _, _, _, Err(error))) => {
                    return Err(Error::StorageErrorEncountered(error.to_string()));
                },
                None => {
                    // iterator 提前结束说明底层存储缺少预期 version 范围的数据。
                    warn!(
                        "The iterators for transactions, transaction infos, write sets, events, \
                        auxiliary data and persisted auxiliary infos are missing data! Start version: {:?}, \
                        end version: {:?}, num outputs to fetch: {:?}, num fetched: {:?}.",
                        start_version, end_version, num_outputs_to_fetch, transactions_and_outputs.len()
                    );
                    break;
                },
            }
        }

        // 为实际返回的连续 output 前缀生成 proof；没有 output 时使用空 proof。
        let num_fetched_outputs = transactions_and_outputs.len();
        let accumulator_range_proof = if num_fetched_outputs == 0 {
            // 未读取到 output 时返回空 proof。
            AccumulatorRangeProof::new_empty()
        } else {
            self.storage.get_transaction_accumulator_range_proof(
                start_version,
                num_fetched_outputs as u64,
                proof_version,
            )?
        };
        let transaction_info_list_with_proof =
            TransactionInfoListWithProof::new(accumulator_range_proof, transaction_infos);
        let transaction_output_list_with_proof = TransactionOutputListWithProof::new(
            transactions_and_outputs,
            Some(start_version),
            transaction_info_list_with_proof,
        );

        // 响应被截断时记录原因。
        response_progress_tracker.update_data_truncation_metrics(
            DataResponse::get_transaction_outputs_with_proof_v2_label(),
        );

        // v2 output 响应会附带 persisted auxiliary infos。
        let output_list_with_proof_v2 =
            TransactionOutputListWithProofV2::new(TransactionOutputListWithAuxiliaryInfos::new(
                transaction_output_list_with_proof,
                persisted_auxiliary_infos,
            ));
        let response = TransactionDataWithProofResponse {
            transaction_data_response_type: TransactionDataResponseType::TransactionOutputData,
            transaction_list_with_proof: None,
            transaction_output_list_with_proof: Some(output_list_with_proof_v2),
        };

        Ok(response)
    }

    /// 返回受最大响应字节数限制的 transaction output proof 响应。
    ///
    /// 旧实现读取完整候选 chunk 后检查 frame 大小，超限则把 item 数减半重试。
    fn get_transaction_outputs_with_proof_by_size_legacy(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        mut num_outputs_to_fetch: u64,
        max_response_size: u64,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        while num_outputs_to_fetch >= 1 {
            let output_list_with_proof = self.storage.get_transaction_outputs(
                start_version,
                num_outputs_to_fetch,
                proof_version,
            )?;
            let response = TransactionDataWithProofResponse {
                transaction_data_response_type: TransactionDataResponseType::TransactionOutputData,
                transaction_list_with_proof: None,
                transaction_output_list_with_proof: Some(output_list_with_proof),
            };
            if num_outputs_to_fetch == 1 {
                // 至少返回一个 item，即使它单独超出目标 frame 大小。
                return Ok(response);
            }

            // 如果响应超过 frame 上限，则减半范围重试。
            let (overflow_frame, num_bytes) =
                check_overflow_network_frame(&response, max_response_size)?;
            if !overflow_frame {
                return Ok(response);
            } else {
                metrics::increment_chunk_truncation_counter(
                    metrics::TRUNCATION_FOR_SIZE,
                    DataResponse::TransactionDataWithProof(response).get_label(),
                );
                let new_num_outputs_to_fetch = num_outputs_to_fetch / 2;
                debug!("The request for {:?} outputs was too large (num bytes: {:?}, limit: {:?}). Retrying with {:?}.",
                    num_outputs_to_fetch, num_bytes, max_response_size, new_num_outputs_to_fetch);
                // 用一半 item 数重试。
                num_outputs_to_fetch = new_num_outputs_to_fetch;
            }
        }

        Err(Error::UnexpectedErrorEncountered(format!(
            "Unable to serve the get_transaction_outputs_with_proof request! Proof version: {:?}, \
            start version: {:?}, end version: {:?}. The data cannot fit into a single network frame!",
            proof_version, start_version, end_version
        )))
    }

    /// 返回受最大响应字节数限制的 transactions-or-outputs 响应。
    ///
    /// 新实现先尝试 outputs，因为 outputs 通常更小；如果 outputs 被截断导致未满足原请求，
    /// 则回退为 transactions，避免客户端拿到过短的 output 前缀后还需要额外 round trip。
    fn get_transactions_or_outputs_with_proof_by_size(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_num_output_reductions: u64,
        max_response_size: u64,
        use_size_and_time_aware_chunking: bool,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        // 计算本次 outputs 尝试的目标数量。
        let expected_num_outputs = inclusive_range_len(start_version, end_version)?;
        let max_num_outputs = self.config.max_transaction_output_chunk_size;
        let num_outputs_to_fetch = min(expected_num_outputs, max_num_outputs);

        // 未启用大小/时间感知 chunking 时使用旧实现的多轮 output 缩减策略。
        if !use_size_and_time_aware_chunking {
            return self.get_transactions_or_outputs_with_proof_by_size_legacy(
                proof_version,
                start_version,
                end_version,
                num_outputs_to_fetch,
                include_events,
                max_num_output_reductions,
                max_response_size,
            );
        }

        // 先尝试 output 响应。
        let response = self.get_transaction_outputs_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            max_response_size,
            // transactions-or-outputs 请求允许 output 响应返回 0 项后回退为 transactions。
            true,
            use_size_and_time_aware_chunking,
        )?;

        // output 响应完整覆盖请求前缀时，直接返回 output。
        if let Some(output_list_with_proof) = response.transaction_output_list_with_proof.as_ref() {
            if num_outputs_to_fetch == output_list_with_proof.get_num_outputs() as u64 {
                return Ok(response);
            }
        }

        // output 被截断时，改返回尽可能多的 transactions。
        self.get_transactions_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            include_events,
            max_response_size,
            use_size_and_time_aware_chunking,
        )
    }

    /// 返回受最大响应字节数限制的 transactions-or-outputs 响应。
    ///
    /// 旧实现会多次缩减 output 请求数量；超过允许缩减次数后回退为 transactions。
    fn get_transactions_or_outputs_with_proof_by_size_legacy(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        mut num_outputs_to_fetch: u64,
        include_events: bool,
        max_num_output_reductions: u64,
        max_response_size: u64,
    ) -> Result<TransactionDataWithProofResponse, Error> {
        let mut num_output_reductions = 0;
        while num_output_reductions <= max_num_output_reductions {
            let output_list_with_proof = self.storage.get_transaction_outputs(
                start_version,
                num_outputs_to_fetch,
                proof_version,
            )?;
            let response = TransactionDataWithProofResponse {
                transaction_data_response_type: TransactionDataResponseType::TransactionOutputData,
                transaction_list_with_proof: None,
                transaction_output_list_with_proof: Some(output_list_with_proof),
            };

            let (overflow_frame, num_bytes) =
                check_overflow_network_frame(&response, max_response_size)?;

            if !overflow_frame {
                return Ok(response);
            } else if num_outputs_to_fetch == 1 {
                // output 无法再缩减，回退为 transactions。
                break;
            } else {
                metrics::increment_chunk_truncation_counter(
                    metrics::TRUNCATION_FOR_SIZE,
                    DataResponse::TransactionDataWithProof(response).get_label(),
                );
                let new_num_outputs_to_fetch = num_outputs_to_fetch / 2;
                debug!("The request for {:?} outputs was too large (num bytes: {:?}, limit: {:?}). Current number of data reductions: {:?}",
                    num_outputs_to_fetch, num_bytes, max_response_size, num_output_reductions);
                // 用一半 output 数重试。
                num_outputs_to_fetch = new_num_outputs_to_fetch;
                num_output_reductions += 1;
            }
        }

        // output 多轮缩减仍无法满足时，只返回 transactions。
        self.get_transactions_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            include_events,
            max_response_size,
            self.config.enable_size_and_time_aware_chunking,
        )
    }

    /// 返回受最大响应字节数限制的 state value chunk proof 响应。
    ///
    /// 新实现逐 state value 读取，并在达到 item 数、序列化大小或读取时间限制时截断。
    fn get_state_value_chunk_with_proof_by_size(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
        max_response_size: u64,
        use_size_and_time_aware_chunking: bool,
    ) -> Result<StateValueChunkWithProof, Error> {
        // 按请求闭区间和配置 chunk 上限计算最多读取的 state value 数。
        let expected_num_state_values = inclusive_range_len(start_index, end_index)?;
        let max_num_state_values = self.config.max_state_chunk_size;
        let num_state_values_to_fetch = min(expected_num_state_values, max_num_state_values);

        // 未启用大小/时间感知 chunking 时使用旧实现。
        if !use_size_and_time_aware_chunking {
            return self.get_state_value_chunk_with_proof_by_size_legacy(
                version,
                start_index,
                end_index,
                num_state_values_to_fetch,
                max_response_size,
            );
        }

        // iterator 从 start index 开始按 state key 顺序读取指定数量。
        let mut state_value_iterator = self.storage.get_state_value_chunk_iter(
            version,
            start_index as usize,
            num_state_values_to_fetch as usize,
        )?;

        // 保存已允许加入响应的 state key/value。
        let mut state_values = vec![];

        // tracker 控制 item 数、序列化大小和读取耗时。
        let mut response_progress_tracker = ResponseDataProgressTracker::new(
            num_state_values_to_fetch,
            max_response_size,
            self.config.max_storage_read_wait_time_ms,
            self.time_service.clone(),
        );

        // 尽可能读取连续 state value 前缀。
        while !response_progress_tracker.is_response_complete() {
            match state_value_iterator.next() {
                Some(Ok(state_value)) => {
                    // 先估算单个 state value 的序列化大小。
                    let num_serialized_bytes = get_num_serialized_bytes(&state_value)
                        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;

                    // tracker 允许该项后再加入响应列表。
                    if response_progress_tracker
                        .data_items_fits_in_response(true, num_serialized_bytes)
                    {
                        state_values.push(state_value);
                        response_progress_tracker.add_data_item(num_serialized_bytes);
                    } else {
                        // 再加入会超过截断条件，停止读取。
                        break;
                    }
                },
                Some(Err(error)) => {
                    return Err(Error::StorageErrorEncountered(error.to_string()));
                },
                None => {
                    // iterator 提前结束说明底层存储未返回预期 index 范围。
                    warn!(
                        "The state value iterator is missing data! Version: {:?}, \
                        start index: {:?}, end index: {:?}, num state values to fetch: {:?}",
                        version, start_index, end_index, num_state_values_to_fetch
                    );
                    break;
                },
            }
        }

        // 为实际返回的 state value 前缀生成 proof。
        let state_value_chunk_with_proof = self.storage.get_state_value_chunk_proof(
            version,
            start_index as usize,
            state_values,
        )?;

        // 响应被截断时记录原因。
        response_progress_tracker
            .update_data_truncation_metrics(DataResponse::get_state_value_chunk_with_proof_label());

        Ok(state_value_chunk_with_proof)
    }

    /// 返回受最大响应字节数限制的 state value chunk proof 响应。
    ///
    /// 旧实现读取完整候选 chunk 后检查 frame 大小，超限则把 item 数减半重试。
    fn get_state_value_chunk_with_proof_by_size_legacy(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
        mut num_state_values_to_fetch: u64,
        max_response_size: u64,
    ) -> Result<StateValueChunkWithProof, Error> {
        while num_state_values_to_fetch >= 1 {
            let state_value_chunk_with_proof = self.storage.get_state_value_chunk_with_proof(
                version,
                start_index as usize,
                num_state_values_to_fetch as usize,
            )?;
            if num_state_values_to_fetch == 1 {
                // 至少返回一个 item，即使它单独超出目标 frame 大小。
                return Ok(state_value_chunk_with_proof);
            }

            // 如果响应超过 frame 上限，则减半范围重试。
            let (overflow_frame, num_bytes) =
                check_overflow_network_frame(&state_value_chunk_with_proof, max_response_size)?;
            if !overflow_frame {
                return Ok(state_value_chunk_with_proof);
            } else {
                metrics::increment_chunk_truncation_counter(
                    metrics::TRUNCATION_FOR_SIZE,
                    DataResponse::StateValueChunkWithProof(state_value_chunk_with_proof)
                        .get_label(),
                );
                let new_num_state_values_to_fetch = num_state_values_to_fetch / 2;
                debug!("The request for {:?} state values was too large (num bytes: {:?}, limit: {:?}). Retrying with {:?}.",
                    num_state_values_to_fetch, num_bytes, max_response_size, new_num_state_values_to_fetch);
                // 用一半 item 数重试。
                num_state_values_to_fetch = new_num_state_values_to_fetch;
            }
        }

        Err(Error::UnexpectedErrorEncountered(format!(
            "Unable to serve the get_state_value_chunk_with_proof request! Version: {:?}, \
            start index: {:?}, end index: {:?}. The data cannot fit into a single network frame!",
            version, start_index, end_index
        )))
    }
}

impl StorageReaderInterface for StorageReader {
    fn get_data_summary(&self) -> aptos_storage_service_types::Result<DataSummary, Error> {
        // 最新 ledger info 决定本节点广告的最高同步版本和 epoch。
        let latest_ledger_info_with_sigs = self.storage.get_latest_ledger_info()?;

        // 计算可服务的 epoch ending ledger info 范围。
        let latest_ledger_info = latest_ledger_info_with_sigs.ledger_info();
        let epoch_ending_ledger_infos = if latest_ledger_info.ends_epoch() {
            let highest_ending_epoch = latest_ledger_info.epoch();
            Some(CompleteDataRange::from_genesis(highest_ending_epoch))
        } else if latest_ledger_info.epoch() > 0 {
            let highest_ending_epoch =
                latest_ledger_info.epoch().checked_sub(1).ok_or_else(|| {
                    Error::UnexpectedErrorEncountered("Highest ending epoch overflowed!".into())
                })?;
            Some(CompleteDataRange::from_genesis(highest_ending_epoch))
        } else {
            // 尚未发生 epoch change。
            None
        };

        // 读取 pruner 后仍可服务的 transaction/output 范围。
        let latest_version = latest_ledger_info.version();
        let transactions = self.fetch_transaction_range(latest_version)?;
        let transaction_outputs = self.fetch_transaction_output_range(latest_version)?;

        // state 范围可能受 state merkle pruner 影响。
        let states = self.fetch_state_values_range(latest_version, &transactions)?;

        // summary 会被 data client 和 request moderator 用于可服务性判断。
        let data_summary = DataSummary {
            synced_ledger_info: Some(latest_ledger_info_with_sigs),
            epoch_ending_ledger_infos,
            transactions,
            transaction_outputs,
            states,
        };

        Ok(data_summary)
    }

    fn get_transactions_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error> {
        self.get_transactions_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            include_events,
            self.config.max_network_chunk_bytes,
            self.config.enable_size_and_time_aware_chunking,
        )
    }

    fn get_epoch_ending_ledger_infos(
        &self,
        start_epoch: u64,
        expected_end_epoch: u64,
    ) -> aptos_storage_service_types::Result<EpochChangeProof, Error> {
        self.get_epoch_ending_ledger_infos_by_size(
            start_epoch,
            expected_end_epoch,
            self.config.max_network_chunk_bytes,
            self.config.enable_size_and_time_aware_chunking,
        )
    }

    fn get_transaction_outputs_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error> {
        self.get_transaction_outputs_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            self.config.max_network_chunk_bytes,
            false,
            self.config.enable_size_and_time_aware_chunking,
        )
    }

    fn get_transactions_or_outputs_with_proof(
        &self,
        proof_version: u64,
        start_version: u64,
        end_version: u64,
        include_events: bool,
        max_num_output_reductions: u64,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error> {
        self.get_transactions_or_outputs_with_proof_by_size(
            proof_version,
            start_version,
            end_version,
            include_events,
            max_num_output_reductions,
            self.config.max_network_chunk_bytes,
            self.config.enable_size_and_time_aware_chunking,
        )
    }

    fn get_transaction_data_with_proof(
        &self,
        transaction_data_with_proof_request: &GetTransactionDataWithProofRequest,
    ) -> aptos_storage_service_types::Result<TransactionDataWithProofResponse, Error> {
        // 从 v2 请求中提取 proof 和数据版本闭区间。
        let proof_version = transaction_data_with_proof_request.proof_version;
        let start_version = transaction_data_with_proof_request.start_version;
        let end_version = transaction_data_with_proof_request.end_version;

        // 客户端请求的响应大小上限不能超过本地配置上限。
        let max_response_bytes = min(
            transaction_data_with_proof_request.max_response_bytes,
            self.config.max_network_chunk_bytes_v2,
        );

        // 根据请求类型选择 transactions、outputs 或二者择一的读取路径。
        match transaction_data_with_proof_request.transaction_data_request_type {
            TransactionDataRequestType::TransactionData(request) => {
                // 返回 transactions with proof。
                self.get_transactions_with_proof_by_size(
                    proof_version,
                    start_version,
                    end_version,
                    request.include_events,
                    max_response_bytes,
                    self.config.enable_size_and_time_aware_chunking,
                )
            },
            TransactionDataRequestType::TransactionOutputData => {
                // 返回 transaction outputs with proof。
                self.get_transaction_outputs_with_proof_by_size(
                    proof_version,
                    start_version,
                    end_version,
                    max_response_bytes,
                    false,
                    self.config.enable_size_and_time_aware_chunking,
                )
            },
            TransactionDataRequestType::TransactionOrOutputData(request) => {
                // 优先尝试 outputs；如果无法完整满足，则回退为 transactions。
                self.get_transactions_or_outputs_with_proof_by_size(
                    proof_version,
                    start_version,
                    end_version,
                    request.include_events,
                    // v2 请求要求 outputs 完整，否则返回 transactions。
                    0,
                    max_response_bytes,
                    self.config.enable_size_and_time_aware_chunking,
                )
            },
        }
    }

    fn get_number_of_states(
        &self,
        version: u64,
    ) -> aptos_storage_service_types::Result<u64, Error> {
        let number_of_states = self.storage.get_state_item_count(version)?;
        Ok(number_of_states as u64)
    }

    fn get_state_value_chunk_with_proof(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
    ) -> aptos_storage_service_types::Result<StateValueChunkWithProof, Error> {
        self.get_state_value_chunk_with_proof_by_size(
            version,
            start_index,
            end_index,
            self.config.max_network_chunk_bytes,
            self.config.enable_size_and_time_aware_chunking,
        )
    }
}

// 用计时器包装每个 storage read 调用的宏。
//
// 宏只改变错误包装和指标记录，不改变底层 `DbReader` 的读取语义；所有读取仍同步执行。
macro_rules! timed_read {
    ($(
        $(#[$($attr:meta)*])*
        fn $name:ident(&self $(, $arg: ident : $ty: ty $(,)?)*) -> $return_type:ty;
    )+) => {
        $(
            $(#[$($attr)*])*
            fn $name(&self, $($arg: $ty),*) -> $return_type {
                let read_operation = || {
                    self.storage.$name($($arg),*).map_err(|e| e.into())
                };
                let result = crate::utils::execute_and_time_duration(
                    &crate::metrics::STORAGE_DB_READ_LATENCY,
                    None,
                    Some(stringify!($name).into()),
                    read_operation,
                    None,
                );
                result.map_err(|e| AptosDbError::Other(e.to_string()))
            }
        )+
    };
}

/// 对 `DbReader` 的计时包装。
///
/// storage service 通过该 wrapper 记录 DB read latency。wrapper 不缓存数据，也不改变所有权或
/// iterator 生命周期；返回的 iterator 仍直接来自底层 storage。
pub struct TimedStorageReader {
    /// 被包装的底层 DB reader。
    storage: Arc<dyn DbReader>,
}

impl TimedStorageReader {
    pub fn new(storage: Arc<dyn DbReader>) -> Self {
        Self { storage }
    }
}

impl DbReader for TimedStorageReader {
    timed_read!(
        fn is_state_merkle_pruner_enabled(&self) -> StorageResult<bool>;

        fn get_epoch_snapshot_prune_window(&self) -> StorageResult<usize>;

        fn get_first_txn_version(&self) -> StorageResult<Option<Version>>;

        fn get_first_write_set_version(&self) -> StorageResult<Option<Version>>;

        fn get_latest_ledger_info(&self) -> StorageResult<LedgerInfoWithSignatures>;

        fn get_transactions(
            &self,
            start_version: Version,
            batch_size: u64,
            ledger_version: Version,
            fetch_events: bool,
        ) -> StorageResult<TransactionListWithProofV2>;

        fn get_epoch_ending_ledger_infos(
            &self,
            start_epoch: u64,
            end_epoch: u64,
        ) -> StorageResult<EpochChangeProof>;

        fn get_transaction_outputs(
            &self,
            start_version: Version,
            limit: u64,
            ledger_version: Version,
        ) -> StorageResult<TransactionOutputListWithProofV2>;

        fn get_state_item_count(&self, version: Version) -> StorageResult<usize>;

        fn get_state_value_chunk_with_proof(
            &self,
            version: Version,
            start_idx: usize,
            chunk_size: usize,
        ) -> StorageResult<StateValueChunkWithProof>;

        fn get_epoch_ending_ledger_info_iterator(
            &self,
            start_epoch: u64,
            end_epoch: u64,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<LedgerInfoWithSignatures>> + '_>>;

        fn get_transaction_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<Transaction>> + '_>>;

        fn get_transaction_info_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<TransactionInfo>> + '_>>;

        fn get_events_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<Vec<ContractEvent>>> + '_>>;

        fn get_write_set_iterator(
            &self,
            start_version: Version,
            limit: u64,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<WriteSet>> + '_>>;

        fn get_transaction_accumulator_range_proof(
            &self,
            start_version: Version,
            limit: u64,
            ledger_version: Version,
        ) -> StorageResult<TransactionAccumulatorRangeProof>;

        fn get_state_value_chunk_iter(
            &self,
            version: Version,
            first_index: usize,
            chunk_size: usize,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<(StateKey, StateValue)>> + '_>>;

        fn get_state_value_chunk_proof(
            &self,
            version: Version,
            first_index: usize,
            state_key_values: Vec<(StateKey, StateValue)>,
        ) -> StorageResult<StateValueChunkWithProof>;

        fn get_persisted_auxiliary_info_iterator(
            &self,
            start_version: Version,
            num_persisted_auxiliary_info: usize,
        ) -> StorageResult<Box<dyn Iterator<Item = StorageResult<PersistedAuxiliaryInfo>> + '_>>;
    );
}

/// 单个响应构造过程的进度跟踪器。
///
/// storage service 用它同时限制返回 item 数、累计序列化大小和读取耗时。这样可以避免单个 peer 请求
/// 产生过大的网络 frame，或在 DB 上占用过长时间。
pub struct ResponseDataProgressTracker {
    /// 本次最多尝试读取的 item 数。
    num_items_to_fetch: u64,

    /// 响应允许的最大序列化大小。
    max_response_size: u64,

    /// 单个响应构造允许等待 storage read 的最长时间。
    max_storage_read_wait_time_ms: u64,

    /// 时间源，用于测试中控制读取耗时。
    time_service: TimeService,

    /// 已加入响应的 item 数。
    num_items_fetched: u64,

    /// 已加入响应数据的累计序列化大小。
    serialized_data_size: u64,

    /// 本次响应构造开始读取 storage 的时间。
    storage_read_start_time: Instant,
}

impl ResponseDataProgressTracker {
    pub fn new(
        num_items_to_fetch: u64,
        max_response_size: u64,
        max_storage_read_wait_time_ms: u64,
        time_service: TimeService,
    ) -> Self {
        let storage_read_start_time = time_service.now();
        Self {
            num_items_to_fetch,
            max_response_size,
            max_storage_read_wait_time_ms,
            time_service,
            num_items_fetched: 0,
            serialized_data_size: 0,
            storage_read_start_time,
        }
    }

    /// 记录一个 data item 已加入响应。
    ///
    /// 调用方必须先通过 `data_items_fits_in_response()` 判断该 item 可以加入；本函数只更新计数。
    pub fn add_data_item(&mut self, serialized_data_size: u64) {
        self.num_items_fetched += 1;
        self.serialized_data_size += serialized_data_size;
    }

    /// 判断给定 data item 是否还能放入当前响应。
    ///
    /// `always_allow_first_item` 为 true 时，第一个 item 总是允许加入，即使它单独超过最大响应大小。
    /// 这样可以保证请求至少能前进一个 item，避免超大单项导致无限重试。
    pub fn data_items_fits_in_response(
        &self,
        always_allow_first_item: bool,
        serialized_data_size: u64,
    ) -> bool {
        if always_allow_first_item && self.num_items_fetched == 0 {
            // 至少包含一个 item，保证客户端可以继续推进。
            true
        } else {
            let new_serialized_data_size = self
                .serialized_data_size
                .saturating_add(serialized_data_size);
            new_serialized_data_size < self.max_response_size
        }
    }

    /// 根据 item 数、累计序列化大小和读取耗时判断响应是否应停止追加数据。
    pub fn is_response_complete(&self) -> bool {
        // 已读取到本次目标 item 数，响应完成。
        if self.num_items_fetched >= self.num_items_to_fetch {
            return true;
        }

        // 累计响应大小达到上限，停止追加。
        if self.serialized_data_size >= self.max_response_size {
            return true;
        }

        // storage 读取耗时超过上限，停止追加。
        if self.overflowed_storage_read_duration() {
            return true;
        }

        // 仍可继续读取。
        false
    }

    /// 判断 storage read 已用时间是否超过最大等待时间。
    fn overflowed_storage_read_duration(&self) -> bool {
        let time_now = self.time_service.now();
        let time_elapsed_ms = time_now
            .duration_since(self.storage_read_start_time)
            .as_millis() as u64;

        time_elapsed_ms >= self.max_storage_read_wait_time_ms
    }

    /// 如果响应被截断，则更新日志和指标。
    fn update_data_truncation_metrics(&self, data_response_label: &str) {
        // 完整读取目标 item 数时无需记录截断。
        if self.num_items_fetched >= self.num_items_to_fetch {
            return;
        }

        // 根据实际触发的截断原因选择指标 label。
        let truncation_reason = if self.overflowed_storage_read_duration() {
            debug!(
                "Truncated data response for {:?} by time, after fetching {:?} out of {:?} \
                items (time waited: {:?} ms, maximum wait time: {:?}).",
                data_response_label,
                self.num_items_fetched,
                self.num_items_to_fetch,
                self.storage_read_start_time.elapsed().as_millis(),
                self.max_storage_read_wait_time_ms,
            );

            metrics::TRUNCATION_FOR_TIME
        } else {
            debug!(
                "Truncated data response for {:?} by size, after fetching {:?} out of {:?} \
                items (response size: {:?} bytes, maximum size: {:?}).",
                data_response_label,
                self.num_items_fetched,
                self.num_items_to_fetch,
                self.serialized_data_size,
                self.max_response_size,
            );

            metrics::TRUNCATION_FOR_SIZE
        };
        metrics::increment_chunk_truncation_counter(truncation_reason, data_response_label);
    }
}

/// 计算闭区间 `(start..=end)` 的长度。
///
/// `end < start` 或 `end == u64::MAX` 会导致无效范围或加一溢出，因此返回请求错误。
fn inclusive_range_len(start: u64, end: u64) -> aptos_storage_service_types::Result<u64, Error> {
    // len = end - start + 1。
    let len = end.checked_sub(start).ok_or_else(|| {
        Error::InvalidRequest(format!("end ({}) must be >= start ({})", end, start))
    })?;
    let len = len
        .checked_add(1)
        .ok_or_else(|| Error::InvalidRequest(format!("end ({}) must not be u64::MAX", end)))?;
    Ok(len)
}

/// 序列化数据并判断是否会超过最大网络 frame 大小。
///
/// 同时返回序列化字节数，供截断日志记录。该 helper 用于旧实现的“先读取再检测”路径。
fn check_overflow_network_frame<T: ?Sized + Serialize>(
    data: &T,
    max_network_frame_bytes: u64,
) -> aptos_storage_service_types::Result<(bool, u64), Error> {
    let num_serialized_bytes = bcs::to_bytes(&data)
        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?
        .len() as u64;
    let overflow_frame = num_serialized_bytes >= max_network_frame_bytes;
    Ok((overflow_frame, num_serialized_bytes))
}

/// 返回给定数据的 BCS 序列化字节数。
///
/// 新的大小感知 chunking 在真正构造响应前用它估算每个 item 的大小。
fn get_num_serialized_bytes<T: ?Sized + Serialize>(
    data: &T,
) -> aptos_storage_service_types::Result<u64, Error> {
    let num_serialized_bytes = bcs::serialized_size(data)
        .map_err(|error| Error::UnexpectedErrorEncountered(error.to_string()))?;
    Ok(num_serialized_bytes as u64)
}
