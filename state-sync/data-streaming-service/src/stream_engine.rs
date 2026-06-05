// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_notification::{
        DataClientRequest,
        DataClientRequest::{
            EpochEndingLedgerInfos, NewTransactionOutputsWithProof,
            NewTransactionsOrOutputsWithProof, NewTransactionsWithProof, NumberOfStates,
            StateValuesWithProof, SubscribeTransactionOutputsWithProof,
            SubscribeTransactionsOrOutputsWithProof, SubscribeTransactionsWithProof,
            TransactionOutputsWithProof, TransactionsOrOutputsWithProof, TransactionsWithProof,
        },
        DataNotification, DataPayload, EpochEndingLedgerInfosRequest,
        NewTransactionOutputsWithProofRequest, NewTransactionsOrOutputsWithProofRequest,
        NewTransactionsWithProofRequest, NumberOfStatesRequest, StateValuesWithProofRequest,
        SubscribeTransactionOutputsWithProofRequest,
        SubscribeTransactionsOrOutputsWithProofRequest, SubscribeTransactionsWithProofRequest,
        TransactionOutputsWithProofRequest, TransactionsOrOutputsWithProofRequest,
        TransactionsWithProofRequest,
    },
    error::Error,
    logging::{LogEntry, LogEvent, LogSchema},
    metrics,
    streaming_client::{
        Epoch, GetAllEpochEndingLedgerInfosRequest, GetAllStatesRequest, StreamRequest,
    },
};
use aptos_config::config::DataStreamingServiceConfig;
use aptos_data_client::{
    global_summary::{AdvertisedData, GlobalDataSummary},
    interface::ResponsePayload,
};
use aptos_id_generator::{IdGenerator, U64IdGenerator};
use aptos_logger::prelude::*;
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use enum_dispatch::enum_dispatch;
use std::{cmp, cmp::min, sync::Arc};

macro_rules! invalid_client_request {
    ($client_request:expr, $stream_engine:expr) => {
        return Err(Error::UnexpectedErrorEncountered(format!(
            "Invalid client request {:?} found for the data stream engine {:?}",
            $client_request, $stream_engine
        )))
    };
}

macro_rules! invalid_response_type {
    ($client_response:expr) => {
        return Err(Error::UnexpectedErrorEncountered(format!(
            "The client response is type mismatched: {:?}",
            $client_response
        )))
    };
}

macro_rules! invalid_stream_request {
    ($stream_request:expr) => {
        return Err(Error::UnexpectedErrorEncountered(format!(
            "Invalid stream request found {:?}",
            format!("{:?}", $stream_request)
        )))
    };
}

/// 每类 data stream engine 暴露给 `DataStream` 的统一接口。
///
/// engine 只维护某一种 stream 的进度状态：哪些范围已经发出网络请求、哪些范围已经交给
/// listener、当前是否被 epoch 边界或订阅请求阻塞。外层 `DataStream` 负责并发请求、timeout
/// 和 notification channel；engine 负责根据请求和响应推进这些单调游标。
#[enum_dispatch]
pub trait DataStreamEngine {
    /// 创建一批可发送给 Aptos data client 的请求，用来推进 stream。
    ///
    /// 返回数量受 `max_number_of_requests`、`max_in_flight_requests` 和当前 in-flight 数共同限制。
    /// 调用成功后，engine 会把对应“已请求”游标向前推进，因此调用方必须要么发送这些请求，
    /// 要么在更外层通过重试和错误处理恢复；否则 stream 会认为这些范围已经在途。
    fn create_data_client_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
        global_data_summary: &GlobalDataSummary,
        unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Vec<DataClientRequest>, Error>;

    /// 判断当前剩余 stream 范围是否仍被给定 advertised data 覆盖。
    ///
    /// 这里检查的是“下一段需要发送给 listener 的数据”是否可由网络提供，不会主动推进游标。
    /// 外层用它在创建 stream 或 progress check 时尽早发现数据不可达。
    fn is_remaining_data_available(&self, advertised_data: &AdvertisedData) -> Result<bool, Error>;

    /// 判断 stream 是否已经把目标范围内的全部数据交给 listener。
    ///
    /// 对无固定目标的连续 stream，只有在请求携带 target ledger info 时才可能返回 true。
    fn is_stream_complete(&self) -> bool;

    /// 通知 engine：发送 optimistic fetch 或 subscription 请求时遇到错误。
    ///
    /// 只有连续交易类 stream 会发出这两种“等待新数据”的请求。其它 engine 收到该通知说明
    /// 外层请求归属有误，因此默认实现返回错误，避免错误地重置普通批量请求游标。
    fn notify_new_data_request_error(
        &mut self,
        client_request: &DataClientRequest,
        request_error: aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        Err(Error::UnexpectedErrorEncountered(format!(
            "Received a new data request error notification but no request was sent! Reported error: {:?}, request: {:?}",
            request_error, client_request
        )))
    }

    /// 将某个已发送请求的 data client 响应转换成要推给 stream listener 的 notification。
    ///
    /// 该调用会校验响应类型、响应范围和本地游标是否匹配，并在成功后推进“已发送”游标。
    /// 返回 `None` 表示响应只更新内部状态，例如收到了 epoch ending ledger info，还没有可交付给
    /// listener 的 payload。
    fn transform_client_response_into_notification(
        &mut self,
        client_request: &DataClientRequest,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Option<DataNotification>, Error>;
}

/// data stream engine 的具体实现集合。
///
/// `enum_dispatch` 让 `DataStream` 可以用一个 `StreamEngine` 值持有不同 stream 类型，同时保留
/// 各实现自己的状态机字段和校验逻辑。
#[enum_dispatch(DataStreamEngine)]
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum StreamEngine {
    ContinuousTransactionStreamEngine,
    EpochEndingStreamEngine,
    StateStreamEngine,
    TransactionStreamEngine,
}

impl StreamEngine {
    pub fn new(
        data_stream_config: DataStreamingServiceConfig,
        stream_request: &StreamRequest,
        advertised_data: &AdvertisedData,
    ) -> Result<Self, Error> {
        match stream_request {
            StreamRequest::ContinuouslyStreamTransactionOutputs(_) => Ok(
                ContinuousTransactionStreamEngine::new(data_stream_config, stream_request)?.into(),
            ),
            StreamRequest::ContinuouslyStreamTransactions(_) => Ok(
                ContinuousTransactionStreamEngine::new(data_stream_config, stream_request)?.into(),
            ),
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => Ok(
                ContinuousTransactionStreamEngine::new(data_stream_config, stream_request)?.into(),
            ),
            StreamRequest::GetAllStates(request) => Ok(StateStreamEngine::new(request)?.into()),
            StreamRequest::GetAllEpochEndingLedgerInfos(request) => {
                Ok(EpochEndingStreamEngine::new(request, advertised_data)?.into())
            },
            StreamRequest::GetAllTransactionOutputs(_) => {
                Ok(TransactionStreamEngine::new(stream_request)?.into())
            },
            StreamRequest::GetAllTransactions(_) => {
                Ok(TransactionStreamEngine::new(stream_request)?.into())
            },
            StreamRequest::GetAllTransactionsOrOutputs(_) => {
                Ok(TransactionStreamEngine::new(stream_request)?.into())
            },
            _ => Err(Error::UnsupportedRequestEncountered(format!(
                "Stream request not supported: {:?}",
                stream_request
            ))),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StateStreamEngine {
    /// 客户端原始 state 请求。
    ///
    /// 该请求固定 version 和起始 state index，后续 `StateValuesWithProof` 请求都从它派生。
    pub request: GetAllStatesRequest,

    /// 是否已经发出 `NumberOfStates` 请求。
    ///
    /// state stream 必须先知道该 version 的 state 总数，才能把 index 范围切成批量请求。
    /// 为 true 且 `number_of_states` 仍为空时，engine 不会重复发起相同阻塞请求。
    pub state_num_requested: bool,

    /// 目标 version 下需要拉取的 state 总数。
    ///
    /// `None` 表示仍在等待 `NumberOfStates` 响应；一旦设置，后续请求游标不得越过该上界。
    pub number_of_states: Option<u64>,

    /// 下一个要发送给 stream listener 的 state index。
    ///
    /// 该游标之前的 state 已经转换成 notification；响应到达时必须从这个 index 开始，
    /// 否则说明 data client 响应和本地顺序状态不一致。
    pub next_stream_index: u64,

    /// 下一个要向网络请求的 state index。
    ///
    /// 该游标之前的 state 已经有请求在途或已完成。它和 `next_stream_index` 分离，
    /// 允许外层保持多个 in-flight 请求，同时按顺序向 listener 交付。
    pub next_request_index: u64,

    /// 是否已经把全部 state 数据发送到 stream。
    ///
    /// 只有收到覆盖最后一个 state index 的有效响应后才会设置，不能仅凭请求已发出判断完成。
    pub stream_is_complete: bool,
}

impl StateStreamEngine {
    fn new(request: &GetAllStatesRequest) -> Result<Self, Error> {
        Ok(StateStreamEngine {
            request: request.clone(),
            state_num_requested: false,
            number_of_states: None,
            next_stream_index: request.start_index,
            next_request_index: request.start_index,
            stream_is_complete: false,
        })
    }

    fn update_request_tracking(
        &mut self,
        client_requests: &[DataClientRequest],
    ) -> Result<(), Error> {
        for client_request in client_requests {
            match client_request {
                StateValuesWithProof(request) => {
                    self.next_request_index =
                        request.end_index.checked_add(1).ok_or_else(|| {
                            Error::IntegerOverflow("Next request index has overflown!".into())
                        })?;
                },
                request => invalid_client_request!(request, self),
            }
        }
        Ok(())
    }

    fn get_number_of_states(&self) -> Result<u64, Error> {
        self.number_of_states.ok_or_else(|| {
            Error::UnexpectedErrorEncountered("Number of states is not initialized!".into())
        })
    }
}

impl DataStreamEngine for StateStreamEngine {
    fn create_data_client_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
        global_data_summary: &GlobalDataSummary,
        _unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Vec<DataClientRequest>, Error> {
        // 已发出 state 总数请求但尚未收到响应时，不能继续创建 state value 请求。
        if self.number_of_states.is_none() && self.state_num_requested {
            return Ok(vec![]);
        }

        // 已知 state 总数后，按当前 request 游标和并发窗口创建下一批 state value 请求。
        if let Some(number_of_states) = self.number_of_states {
            // 只填充剩余 in-flight 空位，避免单个 stream 占满外层请求队列。
            let num_requests_to_send = calculate_num_requests_to_send(
                max_number_of_requests,
                max_in_flight_requests,
                num_in_flight_requests,
            );

            // state index 是闭区间，因此总数为 N 时最后一个合法 index 是 N - 1。
            let end_state_index = number_of_states
                .checked_sub(1)
                .ok_or_else(|| Error::IntegerOverflow("End state index has overflown!".into()))?;

            // 按 optimal chunk size 拆分请求；成功后 `next_request_index` 会前移。
            let client_requests = create_data_client_request_batch(
                self.next_request_index,
                end_state_index,
                num_requests_to_send,
                global_data_summary.optimal_chunk_sizes.state_chunk_size,
                self.clone().into(),
            )?;

            // 记录已经创建的请求范围，外层随后负责实际发送。
            self.update_request_tracking(&client_requests)?;
            return Ok(client_requests);
        }

        // 首次进入 state stream 时先请求该 version 的 state 总数。
        info!(
            (LogSchema::new(LogEntry::AptosDataClient)
                .event(LogEvent::Pending)
                .message(&format!(
                    "Requested the number of states at version: {:?}",
                    self.request.version
                )))
        );

        // 标记阻塞请求已在途，避免 progress check 循环重复发送。
        self.state_num_requested = true;
        Ok(vec![DataClientRequest::NumberOfStates(
            NumberOfStatesRequest {
                version: self.request.version,
            },
        )])
    }

    fn is_remaining_data_available(&self, advertised_data: &AdvertisedData) -> Result<bool, Error> {
        Ok(AdvertisedData::contains_range(
            self.request.version,
            self.request.version,
            &advertised_data.states,
        ))
    }

    fn is_stream_complete(&self) -> bool {
        self.stream_is_complete
    }

    fn transform_client_response_into_notification(
        &mut self,
        client_request: &DataClientRequest,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Option<DataNotification>, Error> {
        // 先记录响应大小，再根据请求类型推进状态机。
        update_response_chunk_size_metrics(client_request, &client_response_payload);

        // 响应类型必须和原请求匹配，否则会破坏 index 游标的单调性。
        match client_request {
            StateValuesWithProof(request) => {
                // 确保响应对应的请求正好从当前待交付 index 开始。
                verify_client_request_indices(
                    self.next_stream_index,
                    request.start_index,
                    request.end_index,
                )?;

                // 计算本次响应实际覆盖到的最后一个 state index，并限制在请求闭区间内。
                let last_received_index = match &client_response_payload {
                    ResponsePayload::StateValuesWithProof(state_values_with_proof) => {
                        // 空 state 响应无法推进游标，视为 data client 返回了无效 payload。
                        if state_values_with_proof.raw_values.is_empty() {
                            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                                "Received an empty state values response! Request: {:?}",
                                client_request
                            )));
                        }

                        // `last_index` 由响应携带，代表该 chunk 中最后一个 state 的全局 index。
                        state_values_with_proof.last_index
                    },
                    _ => invalid_response_type!(client_response_payload),
                };
                let last_received_index =
                    bound_by_range(last_received_index, request.start_index, request.end_index);

                // 将待交付游标移动到响应之后；checked_add 防止边界版本溢出。
                self.next_stream_index = last_received_index.checked_add(1).ok_or_else(|| {
                    Error::IntegerOverflow("Next stream index has overflown!".into())
                })?;

                // 如果本次响应覆盖最后一个 state index，stream 后续不再创建请求。
                let last_stream_index = self
                    .get_number_of_states()?
                    .checked_sub(1)
                    .ok_or_else(|| Error::IntegerOverflow("End index has overflown!".into()))?;
                if last_received_index >= last_stream_index {
                    self.stream_is_complete = true;
                }

                // 把响应包装成唯一 notification，交由外层按 channel 背压发送。
                let data_notification = create_data_notification(
                    notification_id_generator,
                    client_response_payload,
                    None,
                    self.clone().into(),
                )?;
                return Ok(Some(data_notification));
            },
            NumberOfStates(request) => {
                if let ResponsePayload::NumberOfStates(number_of_states) = client_response_payload {
                    info!(
                        (LogSchema::new(LogEntry::ReceivedDataResponse)
                            .event(LogEvent::Success)
                            .message(&format!(
                                "Received number of states at version: {:?}. Total states: {:?}",
                                request.version, number_of_states
                            )))
                    );
                    self.state_num_requested = false;

                    // 保存总数前做一致性检查：如果总数小于已请求起点，后续没有可拉取数据。
                    if number_of_states < self.next_request_index {
                        return Err(Error::NoDataToFetch(format!(
                            "The next state index to fetch is higher than the \
                            total number of states. Next index: {:?}, total states: {:?}",
                            self.next_request_index, number_of_states
                        )));
                    } else {
                        self.number_of_states = Some(number_of_states);
                    }
                }
            },
            request => invalid_client_request!(request, self),
        }
        Ok(None)
    }
}

#[derive(Clone, Debug)]
pub struct ContinuousTransactionStreamEngine {
    /// data streaming service 配置快照。
    ///
    /// continuous stream 需要读取 subscription 开关、动态 prefetch 参数和连续订阅上限；
    /// 配置在 engine 创建时复制，之后不会随外部配置变化。
    pub data_streaming_config: DataStreamingServiceConfig,

    /// 客户端原始 continuous stream 请求。
    ///
    /// 该字段保留请求类型、是否包含 events，以及可选 target ledger info。后续所有请求和
    /// notification payload 都必须与这个 stream 类型保持一致。
    pub request: StreamRequest,

    /// 当前正在同步到的目标 ledger info。
    ///
    /// 为 `None` 时表示 engine 需要从 advertised data 选择新目标，或在没有目标时发起
    /// optimistic fetch / subscription 来等待新数据。
    pub current_target_ledger_info: Option<LedgerInfoWithSignatures>,

    /// 是否已经发出 epoch ending ledger info 请求。
    ///
    /// 这是阻塞状态：跨 epoch 前必须先拿到边界 ledger info，期间不会再创建普通交易请求。
    pub end_of_epoch_requested: bool,

    /// 是否已经发出 optimistic fetch 请求。
    ///
    /// 当没有固定目标且 subscription streaming 关闭时，只允许一个 optimistic fetch 在途，
    /// 防止 progress check 循环不断向网络发送重复“新数据”请求。
    pub optimistic_fetch_requested: bool,

    /// 当前活跃的 subscription stream。
    ///
    /// 存在时，engine 会优先扩展该订阅流并按 subscription index 发送请求；错误或达到最大连续请求数后会清空。
    active_subscription_stream: Option<SubscriptionStream>,

    /// 下一个要发送给 stream listener 的 `(version, epoch)`。
    ///
    /// 该游标之前的版本已经交付。epoch 会在收到覆盖 epoch ending 版本的响应后前移，
    /// 用于校验后续新数据请求的 known epoch。
    pub next_stream_version_and_epoch: (Version, Epoch),

    /// 下一个要向网络请求的 `(version, epoch)`。
    ///
    /// 该游标之前的版本已经创建请求。它可以领先于 stream 游标，从而支持多请求预取；
    /// 但跨 epoch 时必须等待 epoch ending 响应更新目标后才能继续。
    pub next_request_version_and_epoch: (Version, Epoch),

    /// 是否已经把目标范围内的连续数据全部发送给 listener。
    ///
    /// 无 target 的 continuous stream 语义上是开放尾部，通常不会完成；只有请求携带最终
    /// target ledger info 且响应已经覆盖该版本时才会置 true。
    pub stream_is_complete: bool,
}

impl ContinuousTransactionStreamEngine {
    fn new(
        data_streaming_config: DataStreamingServiceConfig,
        stream_request: &StreamRequest,
    ) -> Result<Self, Error> {
        // 从请求中提取目标版本，并把客户端已知版本转换为下一待同步版本。
        let (target_version, next_version, next_epoch) = match stream_request {
            StreamRequest::ContinuouslyStreamTransactions(request) => {
                let target_version = Self::get_target_version(&request.target);
                let (next_version, next_epoch) = Self::calculate_next_version_and_epoch(
                    request.known_version,
                    request.known_epoch,
                )?;
                (target_version, next_version, next_epoch)
            },
            StreamRequest::ContinuouslyStreamTransactionOutputs(request) => {
                let target_version = Self::get_target_version(&request.target);
                let (next_version, next_epoch) = Self::calculate_next_version_and_epoch(
                    request.known_version,
                    request.known_epoch,
                )?;
                (target_version, next_version, next_epoch)
            },
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                let target_version = Self::get_target_version(&request.target);
                let (next_version, next_epoch) = Self::calculate_next_version_and_epoch(
                    request.known_version,
                    request.known_epoch,
                )?;
                (target_version, next_version, next_epoch)
            },
            request => invalid_stream_request!(request),
        };

        // 固定目标不能落在 next version 之前，否则 stream 没有可同步范围。
        if let Some(target_version) = target_version {
            if target_version < next_version {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Invalid stream request found! Target version ({}) is < next version ({})! No data can be fetched!",
                    target_version, next_version
                )));
            }
        }

        // 初始化时两个游标都指向同一个起点，后续请求游标可能因预取而领先。
        Ok(ContinuousTransactionStreamEngine {
            data_streaming_config,
            request: stream_request.clone(),
            current_target_ledger_info: None,
            end_of_epoch_requested: false,
            optimistic_fetch_requested: false,
            active_subscription_stream: None,
            next_stream_version_and_epoch: (next_version, next_epoch),
            next_request_version_and_epoch: (next_version, next_epoch),
            stream_is_complete: false,
        })
    }

    fn get_target_version(target: &Option<LedgerInfoWithSignatures>) -> Option<Version> {
        target
            .as_ref()
            .map(|ledger_info_with_signatures| ledger_info_with_signatures.ledger_info().version())
    }

    fn calculate_next_version_and_epoch(
        known_version: Version,
        known_epoch: Epoch,
    ) -> Result<(Version, Epoch), Error> {
        let next_version = known_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next version has overflown!".into()))?;
        Ok((next_version, known_epoch))
    }

    fn select_target_ledger_info(
        &self,
        advertised_data: &AdvertisedData,
    ) -> Result<Option<LedgerInfoWithSignatures>, Error> {
        // 如果请求自带最终 target，始终优先同步到该 target。
        match &self.request {
            StreamRequest::ContinuouslyStreamTransactions(request) => {
                if let Some(target) = &request.target {
                    return Ok(Some(target.clone()));
                }
            },
            StreamRequest::ContinuouslyStreamTransactionOutputs(request) => {
                if let Some(target) = &request.target {
                    return Ok(Some(target.clone()));
                }
            },
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                if let Some(target) = &request.target {
                    return Ok(Some(target.clone()));
                }
            },
            request => invalid_stream_request!(request),
        };

        // 没有固定目标时，选择当前 advertised 最高 synced ledger info 推进有限批次。
        if let Some(highest_synced_ledger_info) = advertised_data.highest_synced_ledger_info() {
            let (next_request_version, _) = self.next_request_version_and_epoch;
            if next_request_version > highest_synced_ledger_info.ledger_info().version() {
                // 已追到最高广告版本，暂时没有确定目标，需要等待新数据路径。
                Ok(None)
            } else {
                Ok(Some(highest_synced_ledger_info))
            }
        } else {
            Err(Error::DataIsUnavailable(
                "Unable to find the highest synced ledger info!".into(),
            ))
        }
    }

    fn get_target_ledger_info(&self) -> Result<&LedgerInfoWithSignatures, Error> {
        self.current_target_ledger_info.as_ref().ok_or_else(|| {
            Error::UnexpectedErrorEncountered("No current target ledger info found!".into())
        })
    }

    fn create_notification_for_continuous_data(
        &mut self,
        request_start_version: Version,
        request_end_version: Version,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<DataNotification, Error> {
        // 校验连续数据响应至少包含一个版本，否则无法推进 stream 游标。
        let num_received_versions = match &client_response_payload {
            ResponsePayload::TransactionsWithProof(transactions_with_proof) => {
                transactions_with_proof.get_num_transactions()
            },
            ResponsePayload::TransactionOutputsWithProof(outputs_with_proof) => {
                outputs_with_proof.get_num_outputs()
            },
            _ => invalid_response_type!(client_response_payload),
        };
        if num_received_versions == 0 {
            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                "Received an empty continuous data response! Request: {:?}",
                self.request
            )));
        }

        // 响应可能少于请求上限，按实际条数计算最后版本并限制在请求闭区间内。
        let last_received_version = request_start_version
            .checked_add(num_received_versions as u64)
            .and_then(|version| version.checked_sub(1))
            .ok_or_else(|| Error::IntegerOverflow("Last received version has overflown!".into()))?;
        let last_received_version = bound_by_range(
            last_received_version,
            request_start_version,
            request_end_version,
        );

        // 根据最后收到版本更新交付游标；若覆盖 epoch ending 版本则同时推进 epoch。
        let target_ledger_info = self.get_target_ledger_info()?.clone();
        self.update_stream_version_and_epoch(
            request_start_version,
            request_end_version,
            &target_ledger_info,
            last_received_version,
        )?;

        // continuous 批量响应必须携带 target ledger info，listener 用它验证 proof 上界。
        let data_notification = create_data_notification(
            notification_id_generator,
            client_response_payload,
            Some(target_ledger_info),
            self.clone().into(),
        )?;
        Ok(data_notification)
    }

    /// 为“新交易/新输出”响应创建 notification。
    ///
    /// `first_version` 来自 optimistic fetch 的 known version + 1，或当前 subscription stream 的
    /// request 游标。该函数会同时推进请求游标和交付游标，因为新数据响应代表一段已经确定的链上范围。
    fn create_notification_for_new_data(
        &mut self,
        first_version: u64,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<DataNotification, Error> {
        // 从响应中取出新增版本数和用于 proof 验证的目标 ledger info。
        let (num_versions, target_ledger_info) =
            extract_new_versions_and_target(&client_response_payload)?;

        // 计算本次新增数据覆盖的最后版本：`first_version + num_versions - 1`。
        let last_version = first_version
            .checked_add(num_versions as u64)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| Error::IntegerOverflow("Last version has overflown!".into()))?;

        // 新数据响应会让请求游标和交付游标都跨过这段版本范围。
        self.update_request_version_and_epoch(last_version, &target_ledger_info)?;
        self.update_stream_version_and_epoch(
            first_version,
            last_version,
            &target_ledger_info,
            last_version,
        )?;

        // 构造 notification 时保留 target ledger info，供下游执行 proof 检查。
        let data_notification = create_data_notification(
            notification_id_generator,
            client_response_payload,
            Some(target_ledger_info.clone()),
            self.clone().into(),
        )?;

        Ok(data_notification)
    }

    fn create_notification_for_optimistic_fetch_data(
        &mut self,
        known_version: Version,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<DataNotification, Error> {
        // optimistic fetch 请求以 known version 表示调用方已拥有的最后版本。
        let first_version = known_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("First version has overflown!".into()))?;

        // 剩余逻辑与 subscription 新数据响应一致。
        self.create_notification_for_new_data(
            first_version,
            client_response_payload,
            notification_id_generator,
        )
    }

    /// 将 subscription data 响应转换为 notification。
    ///
    /// subscription 请求按同一 stream id 携带递增 index。达到该订阅流允许的最后 index 后，
    /// engine 会终止当前 active subscription，让后续 progress check 重新选择目标或创建新订阅流。
    fn create_notification_for_subscription_data(
        &mut self,
        subscription_stream_index: u64,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<DataNotification, Error> {
        // 如果这是当前 active subscription 的最后一个预期响应，先释放订阅状态。
        if let Some(active_subscription_stream) = &self.active_subscription_stream {
            if subscription_stream_index
                >= active_subscription_stream.get_max_subscription_stream_index()
            {
                // 终止订阅并记录原因；后续如果仍无目标，可重新创建新的 subscription stream。
                self.active_subscription_stream = None;
                update_terminated_subscription_metrics(metrics::MAX_CONSECUTIVE_REQUESTS_LABEL);
            }
        }

        // subscription 响应从当前 request 游标开始，因为请求创建时已经绑定 known version。
        let (first_version, _) = self.next_request_version_and_epoch;

        // 新数据 notification 会推进 request 和 stream 两个游标。
        self.create_notification_for_new_data(
            first_version,
            client_response_payload,
            notification_id_generator,
        )
    }

    /// 为当前 continuous stream 状态创建 optimistic fetch 请求。
    ///
    /// 该请求只在没有明确 target 且 subscription streaming 未启用时使用；请求携带 known version/epoch，
    /// data client 会在有更新数据时返回，否则可能超时并由 error 路径重置 in-flight 标记。
    fn create_optimistic_fetch_request(&mut self) -> Result<DataClientRequest, Error> {
        let (known_version, known_epoch) = self.get_known_version_and_epoch()?;
        let data_client_request = match &self.request {
            StreamRequest::ContinuouslyStreamTransactions(request) => {
                NewTransactionsWithProof(NewTransactionsWithProofRequest {
                    known_version,
                    known_epoch,
                    include_events: request.include_events,
                })
            },
            StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                NewTransactionOutputsWithProof(NewTransactionOutputsWithProofRequest {
                    known_version,
                    known_epoch,
                })
            },
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                NewTransactionsOrOutputsWithProof(NewTransactionsOrOutputsWithProofRequest {
                    known_version,
                    known_epoch,
                    include_events: request.include_events,
                })
            },
            request => invalid_stream_request!(request),
        };

        Ok(data_client_request)
    }

    /// 扩展当前 active subscription stream，创建一批 subscription 请求。
    ///
    /// 每个请求共享同一个 subscription stream id，但使用递增 index 区分先后。dynamic prefetching
    /// 启用时会覆盖普通 in-flight 上限，避免订阅流过窄或过宽。
    fn create_subscription_stream_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
    ) -> Result<Vec<DataClientRequest>, Error> {
        // 取出 active subscription 以便在本函数内原地推进其 index。
        let mut active_subscription_stream = match self.active_subscription_stream.take() {
            Some(active_subscription_stream) => active_subscription_stream,
            None => {
                // 没有 active subscription 时创建订阅请求属于状态机错误。
                return Err(Error::UnexpectedErrorEncountered(
                    "No active subscription stream found! Unable to create requests!".into(),
                ));
            },
        };

        // subscription 请求必须固定使用创建该 stream 时的 known version/epoch。
        let (known_version, known_epoch) =
            active_subscription_stream.get_known_version_and_epoch_at_stream_start();

        // TODO(joshlind): 后续需要找到不在这里覆盖通用 in-flight 上限的方式。
        // 计算 subscription 专用 in-flight 上限；动态预取启用时使用配置里的订阅窗口。
        let prefetching_config = &self.data_streaming_config.dynamic_prefetching;
        let max_in_flight_requests = if prefetching_config.enable_dynamic_prefetching {
            // 使用动态预取配置中的订阅请求上限。
            prefetching_config.max_in_flight_subscription_requests
        } else {
            // 否则沿用外层按普通 stream 计算的 in-flight 上限。
            max_in_flight_requests
        };

        // 本轮最多填满剩余订阅 in-flight 空位。
        let num_requests_to_send = calculate_num_requests_to_send(
            max_number_of_requests,
            max_in_flight_requests,
            num_in_flight_requests,
        );

        // 创建 subscription stream 请求；达到最大 index 后停止扩展。
        let mut subscription_stream_requests = vec![];
        for _ in 0..num_requests_to_send {
            // 当前 request 使用的 stream id 和 index 一起定位响应归属。
            let subscription_stream_id = active_subscription_stream.get_subscription_stream_id();
            let subscription_stream_index =
                active_subscription_stream.get_next_subscription_stream_index();

            // 超过最大 index 后不再创建新请求；最后一个响应到达时会终止 active subscription。
            if subscription_stream_index
                > active_subscription_stream.get_max_subscription_stream_index()
            {
                break;
            }

            // 按原始 stream 类型选择订阅请求和 payload 形态。
            let data_client_request = match &self.request {
                StreamRequest::ContinuouslyStreamTransactions(request) => {
                    SubscribeTransactionsWithProof(SubscribeTransactionsWithProofRequest {
                        known_version,
                        known_epoch,
                        include_events: request.include_events,
                        subscription_stream_id,
                        subscription_stream_index,
                    })
                },
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    SubscribeTransactionOutputsWithProof(
                        SubscribeTransactionOutputsWithProofRequest {
                            known_version,
                            known_epoch,
                            subscription_stream_id,
                            subscription_stream_index,
                        },
                    )
                },
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                    SubscribeTransactionsOrOutputsWithProof(
                        SubscribeTransactionsOrOutputsWithProofRequest {
                            known_version,
                            known_epoch,
                            include_events: request.include_events,
                            subscription_stream_id,
                            subscription_stream_index,
                        },
                    )
                },
                request => invalid_stream_request!(request),
            };

            // 请求创建后立即推进 index，避免下一轮 progress check 复用同一 index。
            active_subscription_stream.increment_subscription_stream_index();

            // 请求返回给外层发送，响应仍通过 stream id/index 回到当前 engine。
            subscription_stream_requests.push(data_client_request);
        }

        // 保存推进后的 active subscription 状态。
        self.active_subscription_stream = Some(active_subscription_stream);

        // 外层负责把这些请求提交给 data client。
        Ok(subscription_stream_requests)
    }

    fn handle_epoch_ending_response(
        &mut self,
        response_payload: ResponsePayload,
    ) -> Result<(), Error> {
        if let ResponsePayload::EpochEndingLedgerInfos(epoch_ending_ledger_infos) = response_payload
        {
            match &epoch_ending_ledger_infos[..] {
                [target_ledger_info] => {
                    info!(
                        (LogSchema::new(LogEntry::ReceivedDataResponse)
                            .event(LogEvent::Success)
                            .message(&format!(
                                "Received an epoch ending ledger info for epoch: {:?}. \
                                        Setting new target version: {:?}",
                                target_ledger_info.ledger_info().epoch(),
                                target_ledger_info.ledger_info().version()
                            )))
                    );
                    self.current_target_ledger_info = Some(target_ledger_info.clone());
                    Ok(())
                },
                response_payload => {
                    // TODO(joshlind): 后续应把坏响应反馈给 data client，用于 peer 质量统计。
                    Err(Error::AptosDataClientResponseIsInvalid(format!(
                        "Received an incorrect number of epoch ending ledger infos. Response: {:?}",
                        response_payload
                    )))
                },
            }
        } else {
            // TODO(joshlind): 后续应把类型不匹配的坏响应反馈给 data client。
            Err(Error::AptosDataClientResponseIsInvalid(format!(
                "Expected an epoch ending ledger response but got: {:?}",
                response_payload
            )))
        }
    }

    /// 返回当前 stream 的 known version 和 known epoch。
    ///
    /// `next_request_version` 指向下一待请求版本，因此 known version 是它的前一个版本。
    /// 该计算只用于“等待新数据”请求，调用方必须保证 request 游标已经大于 0。
    fn get_known_version_and_epoch(&mut self) -> Result<(u64, Epoch), Error> {
        let (next_request_version, known_epoch) = self.next_request_version_and_epoch;
        let known_version = next_request_version
            .checked_sub(1)
            .ok_or_else(|| Error::IntegerOverflow("Last version has overflown!".into()))?;

        Ok((known_version, known_epoch))
    }

    /// 处理 optimistic fetch 请求错误。
    ///
    /// 错误只会在 optimistic fetch in-flight 时合法出现。处理后会清除 in-flight 标记，
    /// 允许后续 progress check 再次尝试等待新数据。
    fn handle_optimistic_fetch_error(
        &mut self,
        client_request: &DataClientRequest,
        request_error: aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        // 只有确实发送过 optimistic fetch，错误通知才和当前状态机匹配。
        if !self.optimistic_fetch_requested {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Received an optimistic fetch notification error but no request is in-flight! Error: {:?}, request: {:?}",
                request_error, client_request
            )));
        }

        // 重置阻塞标记，否则 stream 会永久停止创建新请求。
        self.optimistic_fetch_requested = false;

        // 按原始 stream 类型校验请求种类并记录错误。
        if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactions(_)
        ) && matches!(
            client_request,
            DataClientRequest::NewTransactionsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Optimistic fetch error for new transactions: {:?}",
                    request_error
                )))
            );
        } else if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactionOutputs(_)
        ) && matches!(
            client_request,
            DataClientRequest::NewTransactionOutputsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Optimistic fetch error for new transaction outputs: {:?}",
                    request_error
                )))
            );
        } else if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_)
        ) && matches!(
            client_request,
            DataClientRequest::NewTransactionsOrOutputsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Optimistic fetch error for new transactions or outputs: {:?}",
                    request_error
                )))
            );
        } else {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Received an optimistic fetch error but the request did not match the expected type for the stream! \
                Error: {:?}, request: {:?}, stream: {:?}", request_error, client_request, self.request
            )));
        }

        Ok(())
    }

    /// 处理 subscription 请求错误。
    ///
    /// subscription 任一请求失败时，当前 active subscription stream 会整体失效；后续可重新选择目标或重新订阅，
    /// 但不能继续沿用原 stream id/index，因为 data client 端的订阅语义已经被打断。
    fn handle_subscription_error(
        &mut self,
        client_request: &DataClientRequest,
        request_error: aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        // 没有 active subscription 时收到错误说明外层请求归属和 engine 状态不一致。
        if self.active_subscription_stream.is_none() {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Received a subscription notification error but no active subscription stream exists! Error: {:?}, request: {:?}",
                request_error, client_request
            )));
        }

        // 终止当前订阅并记录原因，允许下一轮 progress check 重新建立订阅。
        self.active_subscription_stream = None;
        update_terminated_subscription_metrics(request_error.get_label());

        // 按原始 stream 类型校验 subscription 请求种类。
        if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactions(_)
        ) && matches!(
            client_request,
            DataClientRequest::SubscribeTransactionsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Subscription error for new transactions: {:?}",
                    request_error
                )))
            );
        } else if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactionOutputs(_)
        ) && matches!(
            client_request,
            DataClientRequest::SubscribeTransactionOutputsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Subscription error for new transaction outputs: {:?}",
                    request_error
                )))
            );
        } else if matches!(
            self.request,
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_)
        ) && matches!(
            client_request,
            DataClientRequest::SubscribeTransactionsOrOutputsWithProof(_)
        ) {
            info!(
                (LogSchema::new(LogEntry::RequestError).message(&format!(
                    "Subscription error for new transactions or outputs: {:?}",
                    request_error
                )))
            );
        } else {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Received a subscription request error but the request did not match the expected type for the stream! \
                Error: {:?}, request: {:?}, stream: {:?}", request_error, client_request, self.request
            )));
        }

        Ok(())
    }

    /// 启动新的 active subscription stream。
    ///
    /// 新 stream 以当前 known version/epoch 为锚点，并分配全局唯一 id。已有 active subscription
    /// 未结束前禁止再次启动，避免两个订阅流同时更新同一组 request/stream 游标。
    fn start_active_subscription_stream(
        &mut self,
        unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<(), Error> {
        // active subscription 必须单实例，否则响应顺序和 index 归属会变得不确定。
        if self.active_subscription_stream.is_some() {
            return Err(Error::UnexpectedErrorEncountered(
                "Unable to start a new subscription stream when one is already active!".into(),
            ));
        }

        // 订阅从当前已知最高版本和 epoch 开始等待新数据。
        let (known_version, known_epoch) = self.get_known_version_and_epoch()?;

        // 创建并保存订阅状态；请求会在后续 `create_subscription_stream_requests()` 中生成。
        let subscription_stream = SubscriptionStream::new(
            self.data_streaming_config,
            unique_id_generator,
            known_version,
            known_epoch,
        );
        self.active_subscription_stream = Some(subscription_stream);

        // 记录订阅流创建次数，便于观察动态预取和网络等待行为。
        metrics::CREATE_SUBSCRIPTION_STREAM.inc();

        Ok(())
    }

    fn update_stream_version_and_epoch(
        &mut self,
        request_start_version: Version,
        request_end_version: Version,
        target_ledger_info: &LedgerInfoWithSignatures,
        last_received_version: Version,
    ) -> Result<(), Error> {
        // 响应必须从当前待交付版本开始，否则会破坏 listener 看到的顺序。
        let (next_stream_version, mut next_stream_epoch) = self.next_stream_version_and_epoch;
        verify_client_request_indices(
            next_stream_version,
            request_start_version,
            request_end_version,
        )?;

        // 如果响应覆盖 epoch ending 版本，交付游标的 epoch 也随之推进。
        if last_received_version == target_ledger_info.ledger_info().version()
            && target_ledger_info.ledger_info().ends_epoch()
        {
            next_stream_epoch = next_stream_epoch
                .checked_add(1)
                .ok_or_else(|| Error::IntegerOverflow("Next stream epoch has overflown!".into()))?;
        }
        let next_stream_version = last_received_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next stream version has overflown!".into()))?;
        self.next_stream_version_and_epoch = (next_stream_version, next_stream_epoch);

        // 只有带固定 target 的请求才会因为覆盖 target version 而完成。
        let stream_request_target = match &self.request {
            StreamRequest::ContinuouslyStreamTransactions(request) => request.target.clone(),
            StreamRequest::ContinuouslyStreamTransactionOutputs(request) => request.target.clone(),
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                request.target.clone()
            },
            request => invalid_stream_request!(request),
        };
        if let Some(target) = stream_request_target {
            if last_received_version >= target.ledger_info().version() {
                self.stream_is_complete = true;
            }
        }

        // 当前批次已同步到目标 ledger info 时，清空目标以便后续重新选择或等待新数据。
        if last_received_version >= target_ledger_info.ledger_info().version() {
            self.current_target_ledger_info = None;
        }

        Ok(())
    }

    fn update_request_version_and_epoch(
        &mut self,
        request_end_version: Version,
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        // 根据请求覆盖范围计算下一次请求应携带的 epoch。
        let (_, mut next_request_epoch) = self.next_request_version_and_epoch;
        if request_end_version == target_ledger_info.ledger_info().version()
            && target_ledger_info.ledger_info().ends_epoch()
        {
            // 请求覆盖了 epoch ending 版本，下一次请求应进入下一个 epoch。
            next_request_epoch = next_request_epoch.checked_add(1).ok_or_else(|| {
                Error::IntegerOverflow("Next request epoch has overflown!".into())
            })?;
        }

        // 请求游标前移到本批次之后；该游标代表“已经创建请求”的边界。
        let next_request_version = request_end_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next request version has overflown!".into()))?;
        self.next_request_version_and_epoch = (next_request_version, next_request_epoch);

        Ok(())
    }

    fn update_request_tracking(
        &mut self,
        client_requests: &[DataClientRequest],
        target_ledger_info: &LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        match &self.request {
            StreamRequest::ContinuouslyStreamTransactions(_) => {
                for client_request in client_requests {
                    match client_request {
                        DataClientRequest::TransactionsWithProof(request) => {
                            self.update_request_version_and_epoch(
                                request.end_version,
                                target_ledger_info,
                            )?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                for client_request in client_requests {
                    match client_request {
                        DataClientRequest::TransactionOutputsWithProof(request) => {
                            self.update_request_version_and_epoch(
                                request.end_version,
                                target_ledger_info,
                            )?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                for client_request in client_requests {
                    match client_request {
                        DataClientRequest::TransactionsOrOutputsWithProof(request) => {
                            self.update_request_version_and_epoch(
                                request.end_version,
                                target_ledger_info,
                            )?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            request => invalid_stream_request!(request),
        }

        Ok(())
    }
}

impl DataStreamEngine for ContinuousTransactionStreamEngine {
    fn create_data_client_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
        global_data_summary: &GlobalDataSummary,
        unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Vec<DataClientRequest>, Error> {
        // 正在等待 epoch ending 或 optimistic fetch 时，不能再创建普通请求。
        if self.end_of_epoch_requested || self.optimistic_fetch_requested {
            return Ok(vec![]);
        }

        // active subscription 优先扩展，避免在订阅流未终止时混用其它等待新数据机制。
        if self.active_subscription_stream.is_some() {
            return self.create_subscription_stream_requests(
                max_number_of_requests,
                max_in_flight_requests,
                num_in_flight_requests,
            );
        }

        // 没有当前目标时，先从 advertised data 中选一个可证明的同步上界。
        let (next_request_version, next_request_epoch) = self.next_request_version_and_epoch;
        if self.current_target_ledger_info.is_none() {
            // 选择新的 ledger info；如果已追到最高广告版本，返回 None 进入等待新数据路径。
            if let Some(target_ledger_info) =
                self.select_target_ledger_info(&global_data_summary.advertised_data)?
            {
                if target_ledger_info.ledger_info().epoch() > next_request_epoch {
                    // 目标跨越 epoch，必须先请求当前 epoch 的 ending ledger info。
                    info!(
                        (LogSchema::new(LogEntry::AptosDataClient)
                            .event(LogEvent::Pending)
                            .message(&format!(
                                "Requested an epoch ending ledger info for epoch: {:?}",
                                next_request_epoch
                            )))
                    );
                    self.end_of_epoch_requested = true;
                    return Ok(vec![DataClientRequest::EpochEndingLedgerInfos(
                        EpochEndingLedgerInfosRequest {
                            start_epoch: next_request_epoch,
                            end_epoch: next_request_epoch,
                        },
                    )]);
                } else {
                    debug!(
                        (LogSchema::new(LogEntry::ReceivedDataResponse)
                            .event(LogEvent::Success)
                            .message(&format!(
                                "Setting new target ledger info. Version: {:?}, Epoch: {:?}",
                                target_ledger_info.ledger_info().version(),
                                target_ledger_info.ledger_info().epoch()
                            )))
                    );
                    self.current_target_ledger_info = Some(target_ledger_info);
                }
            }
        }

        // 基于当前目标创建下一批请求；没有目标时进入 optimistic fetch 或 subscription。
        let maybe_target_ledger_info = self.current_target_ledger_info.clone();
        let client_requests = if let Some(target_ledger_info) = maybe_target_ledger_info {
            // 请求游标已越过目标时，说明仍在等待响应转换为 notification。
            if next_request_version > target_ledger_info.ledger_info().version() {
                return Ok(vec![]);
            }

            // 只创建当前并发窗口还能容纳的请求数量。
            let num_requests_to_send = calculate_num_requests_to_send(
                max_number_of_requests,
                max_in_flight_requests,
                num_in_flight_requests,
            );

            // 按 stream 类型选择 chunk size，并把目标版本作为 proof 上界。
            let optimal_chunk_sizes = match &self.request {
                StreamRequest::ContinuouslyStreamTransactions(_) => {
                    global_data_summary
                        .optimal_chunk_sizes
                        .transaction_chunk_size
                },
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    global_data_summary
                        .optimal_chunk_sizes
                        .transaction_output_chunk_size
                },
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                    global_data_summary
                        .optimal_chunk_sizes
                        .transaction_output_chunk_size
                },
                request => invalid_stream_request!(request),
            };
            let client_requests = create_data_client_request_batch(
                next_request_version,
                target_ledger_info.ledger_info().version(),
                num_requests_to_send,
                optimal_chunk_sizes,
                self.clone().into(),
            )?;
            self.update_request_tracking(&client_requests, &target_ledger_info)?;
            client_requests
        } else {
            // 没有目标时，只能等待新数据：启用订阅则建 subscription，否则发 optimistic fetch。
            if self.data_streaming_config.enable_subscription_streaming {
                // 建立新 subscription stream 并立即发送首批订阅请求。
                self.start_active_subscription_stream(unique_id_generator)?;
                self.create_subscription_stream_requests(
                    max_number_of_requests,
                    max_in_flight_requests,
                    num_in_flight_requests,
                )?
            } else {
                // optimistic fetch 每次只允许一个请求在途。
                let optimistic_fetch_request = self.create_optimistic_fetch_request()?;
                self.optimistic_fetch_requested = true;
                vec![optimistic_fetch_request]
            }
        };

        // 返回给外层发送；engine 状态已经反映这些请求处于在途状态。
        Ok(client_requests)
    }

    fn is_remaining_data_available(&self, advertised_data: &AdvertisedData) -> Result<bool, Error> {
        let advertised_ranges = match &self.request {
            StreamRequest::ContinuouslyStreamTransactions(_) => &advertised_data.transactions,
            StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                &advertised_data.transaction_outputs
            },
            StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                &advertised_data.transaction_outputs
            },
            request => invalid_stream_request!(request),
        };

        // 只要下一个待请求版本仍被广告范围覆盖，stream 就还有可继续推进的数据。
        let (next_request_version, _) = self.next_request_version_and_epoch;
        Ok(AdvertisedData::contains_range(
            next_request_version,
            next_request_version,
            advertised_ranges,
        ))
    }

    fn is_stream_complete(&self) -> bool {
        self.stream_is_complete
    }

    fn notify_new_data_request_error(
        &mut self,
        client_request: &DataClientRequest,
        request_error: aptos_data_client::error::Error,
    ) -> Result<(), Error> {
        // 启用 subscription 时等待新数据错误应归属订阅；否则归属 optimistic fetch。
        if self.data_streaming_config.enable_subscription_streaming {
            self.handle_subscription_error(client_request, request_error)
        } else {
            self.handle_optimistic_fetch_error(client_request, request_error)
        }
    }

    fn transform_client_response_into_notification(
        &mut self,
        client_request: &DataClientRequest,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Option<DataNotification>, Error> {
        // 收到阻塞请求响应后先重置 pending 标记，避免恶意或异常响应让 stream 永久卡住。
        // epoch ending 与 optimistic fetch 互斥，且任一时刻最多只有一个请求在途。
        if self.end_of_epoch_requested {
            self.end_of_epoch_requested = false;
        } else if self.optimistic_fetch_requested {
            self.optimistic_fetch_requested = false;
        }

        // 记录响应 chunk 大小，后续 match 会校验请求与 stream 类型。
        update_response_chunk_size_metrics(client_request, &client_response_payload);

        // 根据原请求类型推进目标选择、订阅、新数据或普通连续同步路径。
        match client_request {
            EpochEndingLedgerInfos(_) => {
                self.handle_epoch_ending_response(client_response_payload)?;
                Ok(None)
            },
            NewTransactionsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactions(_) => {
                    let data_notification = self.create_notification_for_optimistic_fetch_data(
                        request.known_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            NewTransactionOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    let data_notification = self.create_notification_for_optimistic_fetch_data(
                        request.known_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            NewTransactionsOrOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                    let data_notification = self.create_notification_for_optimistic_fetch_data(
                        request.known_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            SubscribeTransactionOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    let data_notification = self.create_notification_for_subscription_data(
                        request.subscription_stream_index,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            SubscribeTransactionsOrOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                    let data_notification = self.create_notification_for_subscription_data(
                        request.subscription_stream_index,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            SubscribeTransactionsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactions(_) => {
                    let data_notification = self.create_notification_for_subscription_data(
                        request.subscription_stream_index,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            TransactionsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactions(_) => {
                    let data_notification = self.create_notification_for_continuous_data(
                        request.start_version,
                        request.end_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            TransactionOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    let data_notification = self.create_notification_for_continuous_data(
                        request.start_version,
                        request.end_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            TransactionsOrOutputsWithProof(request) => match &self.request {
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(_) => {
                    let data_notification = self.create_notification_for_continuous_data(
                        request.start_version,
                        request.end_version,
                        client_response_payload,
                        notification_id_generator,
                    )?;
                    Ok(Some(data_notification))
                },
                request => invalid_stream_request!(request),
            },
            request => invalid_client_request!(request, self),
        }
    }
}

#[derive(Clone, Debug)]
pub struct EpochEndingStreamEngine {
    /// 客户端原始 epoch ending ledger infos 请求。
    ///
    /// 字段主要保留用于调试和错误上下文；实际结束 epoch 会在创建时根据 advertised data 收紧。
    #[allow(dead_code)]
    pub request: GetAllEpochEndingLedgerInfosRequest,

    /// 本 stream 会发送给 listener 的最后一个 epoch ending ledger info 的 epoch。
    ///
    /// 它由网络当前广告的最高 epoch ending ledger info 决定，避免请求尚未广告的数据。
    pub end_epoch: Epoch,

    /// 下一个要发送给 listener 的 epoch。
    ///
    /// 该 epoch 之前的 ending ledger info 已经交付，响应必须从这里开始才能保持顺序。
    pub next_stream_epoch: Epoch,

    /// 下一个要向网络请求的 epoch。
    ///
    /// 该 epoch 之前的 ending ledger info 已经有请求在途或完成，允许请求游标领先于交付游标。
    pub next_request_epoch: Epoch,

    /// 是否已经把 `end_epoch` 之前的所有目标数据发送给 listener。
    pub stream_is_complete: bool,
}

impl EpochEndingStreamEngine {
    fn new(
        request: &GetAllEpochEndingLedgerInfosRequest,
        advertised_data: &AdvertisedData,
    ) -> Result<Self, Error> {
        let end_epoch = advertised_data
            .highest_epoch_ending_ledger_info()
            .ok_or_else(|| {
                Error::DataIsUnavailable(format!(
                    "Unable to find any epoch ending ledger info in the network: {:?}",
                    advertised_data
                ))
            })?;

        if end_epoch < request.start_epoch {
            return Err(Error::DataIsUnavailable(format!(
                "The epoch to start syncing from is higher than the highest epoch ending ledger info! Highest: {:?}, start: {:?}",
                end_epoch, request.start_epoch
            )));
        }
        info!(
            (LogSchema::new(LogEntry::ReceivedDataResponse)
                .event(LogEvent::Success)
                .message(&format!(
                    "Setting the highest epoch ending ledger info for the stream at: {:?}",
                    end_epoch
                )))
        );

        Ok(EpochEndingStreamEngine {
            request: request.clone(),
            end_epoch,
            next_stream_epoch: request.start_epoch,
            next_request_epoch: request.start_epoch,
            stream_is_complete: false,
        })
    }

    fn update_request_tracking(
        &mut self,
        client_requests: &[DataClientRequest],
    ) -> Result<(), Error> {
        for client_request in client_requests {
            match client_request {
                EpochEndingLedgerInfos(request) => {
                    self.next_request_epoch =
                        request.end_epoch.checked_add(1).ok_or_else(|| {
                            Error::IntegerOverflow("Next request epoch has overflown!".into())
                        })?;
                },
                request => invalid_client_request!(request, self),
            }
        }

        Ok(())
    }
}

impl DataStreamEngine for EpochEndingStreamEngine {
    fn create_data_client_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
        global_data_summary: &GlobalDataSummary,
        _unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Vec<DataClientRequest>, Error> {
        // 根据当前 in-flight 窗口计算本轮可创建的 epoch ending 请求数。
        let num_requests_to_send = calculate_num_requests_to_send(
            max_number_of_requests,
            max_in_flight_requests,
            num_in_flight_requests,
        );

        // 从 `next_request_epoch` 开始按 optimal chunk size 切分闭区间请求。
        let client_requests = create_data_client_request_batch(
            self.next_request_epoch,
            self.end_epoch,
            num_requests_to_send,
            global_data_summary.optimal_chunk_sizes.epoch_chunk_size,
            self.clone().into(),
        )?;

        // 记录已请求 epoch 范围，外层随后负责发送。
        self.update_request_tracking(&client_requests)?;
        Ok(client_requests)
    }

    fn is_remaining_data_available(&self, advertised_data: &AdvertisedData) -> Result<bool, Error> {
        let start_epoch = self.next_stream_epoch;
        let end_epoch = self.end_epoch;
        Ok(AdvertisedData::contains_range(
            start_epoch,
            end_epoch,
            &advertised_data.epoch_ending_ledger_infos,
        ))
    }

    fn is_stream_complete(&self) -> bool {
        self.stream_is_complete
    }

    fn transform_client_response_into_notification(
        &mut self,
        client_request: &DataClientRequest,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Option<DataNotification>, Error> {
        // 记录响应大小，再校验响应能否推进 epoch stream。
        update_response_chunk_size_metrics(client_request, &client_response_payload);

        // epoch ending stream 只接受 epoch ending ledger info 响应。
        match client_request {
            EpochEndingLedgerInfos(request) => {
                // 响应请求必须正好从当前待交付 epoch 开始。
                verify_client_request_indices(
                    self.next_stream_epoch,
                    request.start_epoch,
                    request.end_epoch,
                )?;

                // 读取响应中的最后 epoch，并限制在原请求闭区间内。
                let last_received_epoch = match &client_response_payload {
                    ResponsePayload::EpochEndingLedgerInfos(ledger_infos) => {
                        // 空响应无法推进 epoch 游标，视为坏响应。
                        if ledger_infos.is_empty() {
                            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                                "Received an empty epoch ending ledger info response! Request: {:?}",
                                client_request
                            )));
                        }

                        // ledger info 内部记录了其结束的 epoch。
                        ledger_infos
                            .last()
                            .map(|ledger_info| ledger_info.ledger_info().epoch())
                            .unwrap_or(request.start_epoch)
                    },
                    _ => invalid_response_type!(client_response_payload),
                };
                let last_received_epoch =
                    bound_by_range(last_received_epoch, request.start_epoch, request.end_epoch);

                // 推进待交付 epoch 游标。
                self.next_stream_epoch = last_received_epoch.checked_add(1).ok_or_else(|| {
                    Error::IntegerOverflow("Next stream epoch has overflown!".into())
                })?;

                // 覆盖创建时确定的最后 epoch 后，stream 完成。
                if last_received_epoch >= self.end_epoch {
                    self.stream_is_complete = true;
                }

                // 将 ledger infos 打包为 notification 交给 listener。
                let data_notification = create_data_notification(
                    notification_id_generator,
                    client_response_payload,
                    None,
                    self.clone().into(),
                )?;
                Ok(Some(data_notification))
            },
            request => invalid_client_request!(request, self),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransactionStreamEngine {
    /// 客户端原始有限交易类 stream 请求。
    ///
    /// 该请求固定 start/end version、proof version 和 payload 类型；engine 后续所有 data client 请求
    /// 都必须与这个类型一致。
    pub request: StreamRequest,

    /// 下一个要发送给 stream listener 的 version。
    ///
    /// 该 version 之前的数据已经转成 notification。响应处理时必须从该版本开始，保证 listener 看到连续范围。
    pub next_stream_version: Version,

    /// 下一个要向网络请求的 version。
    ///
    /// 该 version 之前的数据已经被创建为请求，允许外层维护多个 in-flight chunk。
    pub next_request_version: Version,

    /// 是否已经把请求闭区间内的所有版本发送给 listener。
    pub stream_is_complete: bool,
}

impl TransactionStreamEngine {
    fn new(stream_request: &StreamRequest) -> Result<Self, Error> {
        match stream_request {
            StreamRequest::GetAllTransactions(request) => Ok(TransactionStreamEngine {
                request: stream_request.clone(),
                next_stream_version: request.start_version,
                next_request_version: request.start_version,
                stream_is_complete: false,
            }),
            StreamRequest::GetAllTransactionOutputs(request) => Ok(TransactionStreamEngine {
                request: stream_request.clone(),
                next_stream_version: request.start_version,
                next_request_version: request.start_version,
                stream_is_complete: false,
            }),
            StreamRequest::GetAllTransactionsOrOutputs(request) => Ok(TransactionStreamEngine {
                request: stream_request.clone(),
                next_stream_version: request.start_version,
                next_request_version: request.start_version,
                stream_is_complete: false,
            }),
            request => invalid_stream_request!(request),
        }
    }

    fn update_stream_version(
        &mut self,
        request_start_version: Version,
        request_end_version: Version,
        stream_end_version: Version,
        client_response_payload: &ResponsePayload,
    ) -> Result<(), Error> {
        // 响应请求必须从当前待交付版本开始，防止乱序交付。
        verify_client_request_indices(
            self.next_stream_version,
            request_start_version,
            request_end_version,
        )?;

        // 响应必须至少包含一个版本，否则无法推进 stream 游标。
        let num_received_versions = match client_response_payload {
            ResponsePayload::TransactionsWithProof(transactions_with_proof) => {
                transactions_with_proof.get_num_transactions()
            },
            ResponsePayload::TransactionOutputsWithProof(outputs_with_proof) => {
                outputs_with_proof.get_num_outputs()
            },
            _ => invalid_response_type!(client_response_payload),
        };
        if num_received_versions == 0 {
            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                "Received an empty response! Request: {:?}",
                self.request
            )));
        }

        // 按实际返回数量计算最后版本，并限制在请求闭区间内。
        let last_received_version = request_start_version
            .checked_add(num_received_versions as u64)
            .and_then(|version| version.checked_sub(1))
            .ok_or_else(|| Error::IntegerOverflow("Last received version has overflown!".into()))?;
        let last_received_version = bound_by_range(
            last_received_version,
            request_start_version,
            request_end_version,
        );

        // 推进待交付版本游标。
        self.next_stream_version = last_received_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next stream version has overflown!".into()))?;

        // 覆盖原始请求结束版本后，有限交易 stream 完成。
        if last_received_version >= stream_end_version {
            self.stream_is_complete = true;
        }

        Ok(())
    }

    fn update_request_version(&mut self, request_end_version: Version) -> Result<(), Error> {
        self.next_request_version = request_end_version
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next request version has overflown!".into()))?;
        Ok(())
    }

    fn update_request_tracking(
        &mut self,
        client_requests: &[DataClientRequest],
    ) -> Result<(), Error> {
        match &self.request {
            StreamRequest::GetAllTransactions(_) => {
                for client_request in client_requests.iter() {
                    match client_request {
                        TransactionsWithProof(request) => {
                            self.update_request_version(request.end_version)?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            StreamRequest::GetAllTransactionOutputs(_) => {
                for client_request in client_requests.iter() {
                    match client_request {
                        TransactionOutputsWithProof(request) => {
                            self.update_request_version(request.end_version)?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            StreamRequest::GetAllTransactionsOrOutputs(_) => {
                for client_request in client_requests.iter() {
                    match client_request {
                        TransactionsOrOutputsWithProof(request) => {
                            self.update_request_version(request.end_version)?;
                        },
                        request => invalid_client_request!(request, self),
                    }
                }
            },
            request => invalid_stream_request!(request),
        }

        Ok(())
    }
}

impl DataStreamEngine for TransactionStreamEngine {
    fn create_data_client_requests(
        &mut self,
        max_number_of_requests: u64,
        max_in_flight_requests: u64,
        num_in_flight_requests: u64,
        global_data_summary: &GlobalDataSummary,
        _unique_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Vec<DataClientRequest>, Error> {
        // 读取有限请求的结束版本和对应 payload 类型的 optimal chunk size。
        let (request_end_version, optimal_chunk_sizes) = match &self.request {
            StreamRequest::GetAllTransactions(request) => (
                request.end_version,
                global_data_summary
                    .optimal_chunk_sizes
                    .transaction_chunk_size,
            ),
            StreamRequest::GetAllTransactionOutputs(request) => (
                request.end_version,
                global_data_summary
                    .optimal_chunk_sizes
                    .transaction_output_chunk_size,
            ),
            StreamRequest::GetAllTransactionsOrOutputs(request) => (
                request.end_version,
                global_data_summary
                    .optimal_chunk_sizes
                    .transaction_output_chunk_size,
            ),
            request => invalid_stream_request!(request),
        };

        // 本轮只创建 in-flight 窗口还能容纳的请求。
        let num_requests_to_send = calculate_num_requests_to_send(
            max_number_of_requests,
            max_in_flight_requests,
            num_in_flight_requests,
        );

        // 从 request 游标开始按 chunk size 切分闭区间请求。
        let client_requests = create_data_client_request_batch(
            self.next_request_version,
            request_end_version,
            num_requests_to_send,
            optimal_chunk_sizes,
            self.clone().into(),
        )?;

        // 记录已创建请求，外层负责实际提交给 data client。
        self.update_request_tracking(&client_requests)?;
        Ok(client_requests)
    }

    fn is_remaining_data_available(&self, advertised_data: &AdvertisedData) -> Result<bool, Error> {
        let (request_end_version, advertised_ranges) = match &self.request {
            StreamRequest::GetAllTransactions(request) => {
                (request.end_version, &advertised_data.transactions)
            },
            StreamRequest::GetAllTransactionOutputs(request) => {
                (request.end_version, &advertised_data.transaction_outputs)
            },
            StreamRequest::GetAllTransactionsOrOutputs(request) => {
                (request.end_version, &advertised_data.transaction_outputs)
            },
            request => invalid_stream_request!(request),
        };
        Ok(AdvertisedData::contains_range(
            self.next_stream_version,
            request_end_version,
            advertised_ranges,
        ))
    }

    fn is_stream_complete(&self) -> bool {
        self.stream_is_complete
    }

    fn transform_client_response_into_notification(
        &mut self,
        client_request: &DataClientRequest,
        client_response_payload: ResponsePayload,
        notification_id_generator: Arc<U64IdGenerator>,
    ) -> Result<Option<DataNotification>, Error> {
        // 记录响应大小，然后校验请求和 stream 类型的匹配关系。
        update_response_chunk_size_metrics(client_request, &client_response_payload);

        // 从原始 stream 请求和实际 client 请求中取出版本范围。
        let (stream_end_version, request_start_version, request_end_version) = match &self.request {
            StreamRequest::GetAllTransactions(stream_request) => match client_request {
                TransactionsWithProof(request) => (
                    stream_request.end_version,
                    request.start_version,
                    request.end_version,
                ),
                request => invalid_client_request!(request, self),
            },
            StreamRequest::GetAllTransactionOutputs(stream_request) => match client_request {
                TransactionOutputsWithProof(request) => (
                    stream_request.end_version,
                    request.start_version,
                    request.end_version,
                ),
                request => invalid_client_request!(request, self),
            },
            StreamRequest::GetAllTransactionsOrOutputs(stream_request) => match client_request {
                TransactionsOrOutputsWithProof(request) => (
                    stream_request.end_version,
                    request.start_version,
                    request.end_version,
                ),
                request => invalid_client_request!(request, self),
            },
            request => invalid_stream_request!(request),
        };

        // 根据响应实际覆盖范围推进交付游标。
        self.update_stream_version(
            request_start_version,
            request_end_version,
            stream_end_version,
            &client_response_payload,
        )?;

        // 构造有限交易类 notification；这类响应不需要额外 target ledger info。
        let data_notification = create_data_notification(
            notification_id_generator,
            client_response_payload,
            None,
            self.clone().into(),
        )?;
        Ok(Some(data_notification))
    }
}

/// 记录单个 subscription stream 的本地状态。
///
/// subscription stream 以 `(stream_id, stream_index)` 标识请求序列。所有请求共享创建时的
/// known version/epoch，index 单调递增；达到最大 index 后，最后一个响应会触发订阅终止。
#[derive(Clone, Debug)]
struct SubscriptionStream {
    /// 创建 subscription stream 时已知的最高交易版本。
    known_version_at_stream_start: u64,

    /// 创建 subscription stream 时已知的最高 epoch。
    known_epoch_at_stream_start: u64,

    /// subscription stream 的唯一 id。
    ///
    /// data client 和响应处理用它区分不同订阅生命周期，不能在 active stream 之间复用。
    subscription_stream_id: u64,

    /// 下一个要发送的 subscription request index。
    ///
    /// index 在请求创建时立即递增，保证后续请求不会重复同一 `(id, index)`。
    next_subscription_stream_index: u64,

    /// 当前 subscription stream 允许发送的最大 request index。
    ///
    /// 达到该上界后不再创建新请求，等待最后一个响应来关闭 active subscription。
    max_subscription_stream_index: u64,
}

impl SubscriptionStream {
    pub fn new(
        data_streaming_config: DataStreamingServiceConfig,
        unique_id_generator: Arc<U64IdGenerator>,
        known_version_at_stream_start: u64,
        known_epoch_at_stream_start: u64,
    ) -> Self {
        // 为本次订阅生命周期生成唯一 id。
        let subscription_stream_id = unique_id_generator.next();

        // 记录创建事件，便于排查 subscription churn。
        debug!(
            (LogSchema::new(LogEntry::CreatedSubscriptionStream).message(&format!(
                "Created new subscription stream. Stream ID: {:?}",
                subscription_stream_id
            )))
        );

        // 请求 index 从 0 开始，因此最大 index 是连续订阅数量上限减一。
        let max_subscription_stream_index = data_streaming_config
            .max_num_consecutive_subscriptions
            .saturating_sub(1);

        Self {
            known_version_at_stream_start,
            known_epoch_at_stream_start,
            subscription_stream_id,
            next_subscription_stream_index: 0,
            max_subscription_stream_index,
        }
    }

    /// 返回订阅创建时的 known version 和 epoch。
    ///
    /// 所有属于同一 subscription stream 的请求都使用这组锚点，避免请求间因本地游标推进而改变语义。
    pub fn get_known_version_and_epoch_at_stream_start(&self) -> (u64, u64) {
        (
            self.known_version_at_stream_start,
            self.known_epoch_at_stream_start,
        )
    }

    /// 返回当前 subscription stream 允许发送的最大 request index。
    pub fn get_max_subscription_stream_index(&self) -> u64 {
        self.max_subscription_stream_index
    }

    /// 返回下一个要发送的 subscription request index。
    pub fn get_next_subscription_stream_index(&self) -> u64 {
        self.next_subscription_stream_index
    }

    /// 返回当前 subscription stream id。
    pub fn get_subscription_stream_id(&self) -> u64 {
        self.subscription_stream_id
    }

    /// 推进 subscription request index。
    ///
    /// 调用方应在创建请求后立即调用，避免重试或下一轮 progress check 复用同一 index。
    pub fn increment_subscription_stream_index(&mut self) {
        self.next_subscription_stream_index += 1;
    }
}

/// 将数值限制在闭区间 `[min, max]` 内。
///
/// 响应可能因为 peer 分片、chunk size 或边界条件少于请求上限；stream 游标只应推进到请求范围内的有效位置。
pub(crate) fn bound_by_range(number: u64, min: u64, max: u64) -> u64 {
    number.clamp(min, max)
}

/// 校验 client 请求范围与本地 stream 游标一致。
///
/// `expected_next_index` 是 engine 认为下一段必须开始的位置。`start_index` 不匹配表示响应乱序或请求归属错误；
/// `end_index` 小于起点表示请求闭区间非法。
fn verify_client_request_indices(
    expected_next_index: u64,
    start_index: u64,
    end_index: u64,
) -> Result<(), Error> {
    if start_index != expected_next_index {
        return Err(Error::UnexpectedErrorEncountered(format!(
            "The start index did not match the expected next index! Given: {:?}, expected: {:?}",
            start_index, expected_next_index
        )));
    }

    if end_index < expected_next_index {
        return Err(Error::UnexpectedErrorEncountered(format!(
            "The end index was less than the expected next index! Given: {:?}, expected: {:?}",
            end_index, expected_next_index
        )));
    }

    Ok(())
}

/// 根据剩余 in-flight 空位和本轮上限计算可发送请求数量。
///
/// 使用 `saturating_sub` 处理外层统计短暂超过上限的情况，此时返回 0，而不是让 stream 继续扩大并发。
fn calculate_num_requests_to_send(
    max_number_of_requests: u64,
    max_in_flight_requests: u64,
    num_in_flight_requests: u64,
) -> u64 {
    // 剩余空位为 0 时，本轮不会创建新请求。
    let remaining_in_flight_slots = max_in_flight_requests.saturating_sub(num_in_flight_requests);

    // 同时受全局 in-flight 窗口和本轮最大创建数量限制。
    min(remaining_in_flight_slots, max_number_of_requests)
}

/// 为给定 stream engine 创建一批 data client 请求。
///
/// 输入范围是闭区间，函数按 `optimal_chunk_size` 切分，并在达到本轮最大请求数后停止。
/// 返回空列表表示起点已经越过终点，调用方无需特殊处理。
fn create_data_client_request_batch(
    start_index: u64,
    end_index: u64,
    max_number_of_requests: u64,
    optimal_chunk_size: u64,
    stream_engine: StreamEngine,
) -> Result<Vec<DataClientRequest>, Error> {
    if start_index > end_index {
        return Ok(vec![]);
    }

    // 闭区间长度为 `end_index - start_index + 1`，全部用 checked 运算防止边界溢出。
    let mut total_items_to_fetch = end_index
        .checked_sub(start_index)
        .and_then(|e| e.checked_add(1)) // = end_index - start_index + 1
        .ok_or_else(|| Error::IntegerOverflow("Total items to fetch has overflown!".into()))?;

    // 循环直到请求完整个范围，或本轮请求数达到上限。
    let mut data_client_requests = vec![];
    let mut num_requests_made = 0;
    let mut next_index_to_request = start_index;
    while total_items_to_fetch > 0 && num_requests_made < max_number_of_requests {
        // 每个请求最多拉取一个 optimal chunk，最后一段可能更短。
        let num_items_to_fetch = cmp::min(total_items_to_fetch, optimal_chunk_size);

        // 当前请求同样使用闭区间。
        let request_start_index = next_index_to_request;
        let request_end_index = request_start_index
            .checked_add(num_items_to_fetch)
            .and_then(|e| e.checked_sub(1)) // = request_start_index + num_items_to_fetch - 1
            .ok_or_else(|| Error::IntegerOverflow("End index to fetch has overflown!".into()))?;

        // 按具体 engine 类型创建匹配的 data client request。
        let data_client_request =
            create_data_client_request(request_start_index, request_end_index, &stream_engine)?;
        data_client_requests.push(data_client_request);

        // 推进局部循环状态；真正的 engine 游标由调用方在成功后更新。
        next_index_to_request = request_end_index
            .checked_add(1)
            .ok_or_else(|| Error::IntegerOverflow("Next index to request has overflown!".into()))?;
        total_items_to_fetch = total_items_to_fetch
            .checked_sub(num_items_to_fetch)
            .ok_or_else(|| Error::IntegerOverflow("Total items to fetch has overflown!".into()))?;
        num_requests_made = num_requests_made.checked_add(1).ok_or_else(|| {
            Error::IntegerOverflow("Number of payload requests has overflown!".into())
        })?;
    }

    Ok(data_client_requests)
}

/// 使用给定起止 index 为 stream engine 创建单个 data client request。
///
/// 不同 engine 对同一 index 含义不同：state 使用 state index，epoch stream 使用 epoch，
/// transaction stream 使用 version。调用方必须保证 index 已按对应语义计算好。
fn create_data_client_request(
    start_index: u64,
    end_index: u64,
    stream_engine: &StreamEngine,
) -> Result<DataClientRequest, Error> {
    let data_client_request = match stream_engine {
        StreamEngine::StateStreamEngine(stream_engine) => {
            StateValuesWithProof(StateValuesWithProofRequest {
                version: stream_engine.request.version,
                start_index,
                end_index,
            })
        },
        StreamEngine::ContinuousTransactionStreamEngine(stream_engine) => {
            let target_ledger_info_version = stream_engine
                .get_target_ledger_info()?
                .ledger_info()
                .version();
            match &stream_engine.request {
                StreamRequest::ContinuouslyStreamTransactions(request) => {
                    TransactionsWithProof(TransactionsWithProofRequest {
                        start_version: start_index,
                        end_version: end_index,
                        proof_version: target_ledger_info_version,
                        include_events: request.include_events,
                    })
                },
                StreamRequest::ContinuouslyStreamTransactionOutputs(_) => {
                    TransactionOutputsWithProof(TransactionOutputsWithProofRequest {
                        start_version: start_index,
                        end_version: end_index,
                        proof_version: target_ledger_info_version,
                    })
                },
                StreamRequest::ContinuouslyStreamTransactionsOrOutputs(request) => {
                    TransactionsOrOutputsWithProof(TransactionsOrOutputsWithProofRequest {
                        start_version: start_index,
                        end_version: end_index,
                        proof_version: target_ledger_info_version,
                        include_events: request.include_events,
                    })
                },
                request => invalid_stream_request!(request),
            }
        },
        StreamEngine::EpochEndingStreamEngine(_) => {
            EpochEndingLedgerInfos(EpochEndingLedgerInfosRequest {
                start_epoch: start_index,
                end_epoch: end_index,
            })
        },
        StreamEngine::TransactionStreamEngine(stream_engine) => match &stream_engine.request {
            StreamRequest::GetAllTransactions(request) => {
                TransactionsWithProof(TransactionsWithProofRequest {
                    start_version: start_index,
                    end_version: end_index,
                    proof_version: request.proof_version,
                    include_events: request.include_events,
                })
            },
            StreamRequest::GetAllTransactionOutputs(request) => {
                TransactionOutputsWithProof(TransactionOutputsWithProofRequest {
                    start_version: start_index,
                    end_version: end_index,
                    proof_version: request.proof_version,
                })
            },
            StreamRequest::GetAllTransactionsOrOutputs(request) => {
                TransactionsOrOutputsWithProof(TransactionsOrOutputsWithProofRequest {
                    start_version: start_index,
                    end_version: end_index,
                    proof_version: request.proof_version,
                    include_events: request.include_events,
                })
            },
            request => invalid_stream_request!(request),
        },
    };
    Ok(data_client_request)
}

/// 为 data client 响应创建新的 data notification。
///
/// 该函数消耗 `ResponsePayload` 并把它转换为面向 listener 的 `DataPayload`。continuous 普通批量响应需要额外
/// `target_ledger_info` 作为 proof 上界；有限 stream 响应则直接沿用 payload。
fn create_data_notification(
    notification_id_generator: Arc<U64IdGenerator>,
    client_response: ResponsePayload,
    target_ledger_info: Option<LedgerInfoWithSignatures>,
    stream_engine: StreamEngine,
) -> Result<DataNotification, Error> {
    // notification id 在整个 streaming service 内唯一，用于客户端 feedback 回指原响应。
    let notification_id = notification_id_generator.next();

    // 根据响应类型和 stream engine 类型选择对外暴露的 payload 形态。
    let client_response_type = client_response.get_label();
    let data_payload = match client_response {
        ResponsePayload::StateValuesWithProof(states_chunk) => {
            DataPayload::StateValuesWithProof(states_chunk)
        },
        ResponsePayload::EpochEndingLedgerInfos(ledger_infos) => {
            DataPayload::EpochEndingLedgerInfos(ledger_infos)
        },
        ResponsePayload::NewTransactionsWithProof((transactions_chunk, target_ledger_info)) => {
            match stream_engine {
                StreamEngine::ContinuousTransactionStreamEngine(_) => {
                    DataPayload::ContinuousTransactionsWithProof(
                        target_ledger_info,
                        transactions_chunk,
                    )
                },
                _ => invalid_response_type!(client_response_type),
            }
        },
        ResponsePayload::NewTransactionOutputsWithProof((
            transactions_output_chunk,
            target_ledger_info,
        )) => match stream_engine {
            StreamEngine::ContinuousTransactionStreamEngine(_) => {
                DataPayload::ContinuousTransactionOutputsWithProof(
                    target_ledger_info,
                    transactions_output_chunk.clone(),
                )
            },
            _ => invalid_response_type!(client_response_type),
        },
        ResponsePayload::TransactionsWithProof(transactions_chunk) => match stream_engine {
            StreamEngine::ContinuousTransactionStreamEngine(_) => {
                let target_ledger_info = target_ledger_info.ok_or_else(|| {
                    Error::UnexpectedErrorEncountered(
                        "The target ledger info was not provided".into(),
                    )
                })?;
                DataPayload::ContinuousTransactionsWithProof(target_ledger_info, transactions_chunk)
            },
            StreamEngine::TransactionStreamEngine(_) => {
                DataPayload::TransactionsWithProof(transactions_chunk)
            },
            _ => invalid_response_type!(client_response_type),
        },
        ResponsePayload::TransactionOutputsWithProof(transactions_output_chunk) => {
            match stream_engine {
                StreamEngine::ContinuousTransactionStreamEngine(_) => {
                    let target_ledger_info = target_ledger_info.ok_or_else(|| {
                        Error::UnexpectedErrorEncountered(
                            "The target ledger info was not provided".into(),
                        )
                    })?;
                    DataPayload::ContinuousTransactionOutputsWithProof(
                        target_ledger_info,
                        transactions_output_chunk,
                    )
                },
                StreamEngine::TransactionStreamEngine(_) => {
                    DataPayload::TransactionOutputsWithProof(transactions_output_chunk)
                },
                _ => invalid_response_type!(client_response_type),
            }
        },
        _ => invalid_response_type!(client_response_type),
    };

    // 把唯一 id 和 payload 组合成 listener 可接收的 notification。
    let data_notification = DataNotification::new(notification_id, data_payload);
    Ok(data_notification)
}

/// 从新数据响应中提取新增版本数和目标 ledger info。
///
/// 该 helper 只接受 optimistic fetch/subscription 返回的新交易或新输出响应。空 payload 无法推进
/// continuous stream，因此会被视为无效响应。
fn extract_new_versions_and_target(
    client_response_payload: &ResponsePayload,
) -> Result<(usize, LedgerInfoWithSignatures), Error> {
    // 响应必须同时提供新增数据和对应的 target ledger info。
    let (num_versions, target_ledger_info) = match &client_response_payload {
        ResponsePayload::NewTransactionsWithProof((
            transactions_with_proof,
            target_ledger_info,
        )) => (
            transactions_with_proof.get_num_transactions(),
            target_ledger_info.clone(),
        ),
        ResponsePayload::NewTransactionOutputsWithProof((
            outputs_with_proof,
            target_ledger_info,
        )) => (
            outputs_with_proof.get_num_outputs(),
            target_ledger_info.clone(),
        ),
        response_payload => {
            // TODO(joshlind): 后续应把坏响应反馈给 data client。
            return Err(Error::AptosDataClientResponseIsInvalid(format!(
                "Expected new transactions or outputs but got: {:?}",
                response_payload
            )));
        },
    };

    // 至少需要一个新增版本才能推进 request 和 stream 游标。
    if num_versions == 0 {
        // TODO(joshlind): 后续应把空响应反馈给 data client。
        return Err(Error::AptosDataClientResponseIsInvalid(
            "Received an empty transaction or output list!".into(),
        ));
    }

    Ok((num_versions, target_ledger_info))
}

/// 根据请求和响应类型更新 response chunk size 指标。
///
/// 指标按请求 label 和响应 label 打点，便于观察 peer 是否返回了小于 optimal chunk size 的响应。
fn update_response_chunk_size_metrics(
    client_request: &DataClientRequest,
    client_response_payload: &ResponsePayload,
) {
    metrics::observe_values(
        &metrics::RECEIVED_DATA_RESPONSE_CHUNK_SIZE,
        client_request.get_label(),
        client_response_payload.get_label(),
        client_response_payload.get_data_chunk_size() as u64,
    );
}

/// 记录 subscription stream 终止事件及其原因。
fn update_terminated_subscription_metrics(termination_reason: &str) {
    metrics::increment_counter(&metrics::TERMINATE_SUBSCRIPTION_STREAM, termination_reason);
}
