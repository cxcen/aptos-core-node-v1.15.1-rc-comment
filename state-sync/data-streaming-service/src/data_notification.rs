// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::streaming_client::Epoch;
use aptos_data_client::interface::{Response, ResponsePayload};
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_value::StateValueChunkWithProof,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
};
use std::{
    fmt::{Debug, Formatter},
    time::Instant,
};

/// 标识每个 data notification 的唯一 id。
pub type NotificationId = u64;

/// 单个发送给 stream listener 的 data notification。
///
/// `creation_time` 用于计算从 data client 响应完成到通知被发送/处理的延迟；
/// `notification_id` 用于后续反馈将错误映射回原始 response context。
#[derive(Clone, Debug)]
pub struct DataNotification {
    pub creation_time: Instant,
    pub notification_id: NotificationId,
    pub data_payload: DataPayload,
}

impl DataNotification {
    pub fn new(notification_id: NotificationId, data_payload: DataPayload) -> Self {
        Self {
            creation_time: Instant::now(),
            notification_id,
            data_payload,
        }
    }
}

/// 发送给 data listener 的单个数据 payload。
///
/// 每个变体表示 stream engine 已经完成顺序检查后的一个 chunk。`EndOfStream` 不携带数据，
/// 只通知 listener 该 stream 已经自然完成或提前结束。
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataPayload {
    ContinuousTransactionOutputsWithProof(
        LedgerInfoWithSignatures,
        TransactionOutputListWithProofV2,
    ),
    ContinuousTransactionsWithProof(LedgerInfoWithSignatures, TransactionListWithProofV2),
    EpochEndingLedgerInfos(Vec<LedgerInfoWithSignatures>),
    EndOfStream,
    StateValuesWithProof(StateValueChunkWithProof),
    TransactionOutputsWithProof(TransactionOutputListWithProofV2),
    TransactionsWithProof(TransactionListWithProofV2),
}

/// 已发送给 Aptos data client 的请求。
///
/// streaming service 使用该枚举在 pending queue 中追踪“请求什么”和“返回后如何解释 payload”。
/// 请求顺序与 queue 顺序共同保证通知按版本单调发送。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataClientRequest {
    EpochEndingLedgerInfos(EpochEndingLedgerInfosRequest),
    NewTransactionOutputsWithProof(NewTransactionOutputsWithProofRequest),
    NewTransactionsWithProof(NewTransactionsWithProofRequest),
    NumberOfStates(NumberOfStatesRequest),
    StateValuesWithProof(StateValuesWithProofRequest),
    TransactionsWithProof(TransactionsWithProofRequest),
    TransactionOutputsWithProof(TransactionOutputsWithProofRequest),
    NewTransactionsOrOutputsWithProof(NewTransactionsOrOutputsWithProofRequest),
    TransactionsOrOutputsWithProof(TransactionsOrOutputsWithProofRequest),
    SubscribeTransactionsWithProof(SubscribeTransactionsWithProofRequest),
    SubscribeTransactionOutputsWithProof(SubscribeTransactionOutputsWithProofRequest),
    SubscribeTransactionsOrOutputsWithProof(SubscribeTransactionsOrOutputsWithProofRequest),
}

impl DataClientRequest {
    /// 返回请求类型的日志和指标 label。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::EpochEndingLedgerInfos(_) => "epoch_ending_ledger_infos",
            Self::NewTransactionOutputsWithProof(_) => "new_transaction_outputs_with_proof",
            Self::NewTransactionsWithProof(_) => "new_transactions_with_proof",
            Self::NumberOfStates(_) => "number_of_states",
            Self::StateValuesWithProof(_) => "state_values_with_proof",
            Self::TransactionsWithProof(_) => "transactions_with_proof",
            Self::TransactionOutputsWithProof(_) => "transaction_outputs_with_proof",
            Self::NewTransactionsOrOutputsWithProof(_) => "new_transactions_or_outputs_with_proof",
            Self::TransactionsOrOutputsWithProof(_) => "transactions_or_outputs_with_proof",
            Self::SubscribeTransactionsWithProof(_) => "subscribe_transactions_with_proof",
            Self::SubscribeTransactionOutputsWithProof(_) => {
                "subscribe_transaction_outputs_with_proof"
            },
            Self::SubscribeTransactionsOrOutputsWithProof(_) => {
                "subscribe_transactions_or_outputs_with_proof"
            },
        }
    }

    /// 判断该请求是否用于获取链头之后的新数据。
    ///
    /// optimistic fetch 和 subscription 都依赖网络最新广告推进，失败时会通知 stream engine 重新规划。
    pub fn is_new_data_request(&self) -> bool {
        self.is_optimistic_fetch_request() || self.is_subscription_request()
    }

    /// 判断该请求是否为 optimistic fetch。
    pub fn is_optimistic_fetch_request(&self) -> bool {
        matches!(self, DataClientRequest::NewTransactionsWithProof(_))
            || matches!(self, DataClientRequest::NewTransactionOutputsWithProof(_))
            || matches!(
                self,
                DataClientRequest::NewTransactionsOrOutputsWithProof(_)
            )
    }

    /// 判断该请求是否为 subscription 请求。
    pub fn is_subscription_request(&self) -> bool {
        matches!(self, DataClientRequest::SubscribeTransactionsWithProof(_))
            || matches!(
                self,
                DataClientRequest::SubscribeTransactionOutputsWithProof(_)
            )
            || matches!(
                self,
                DataClientRequest::SubscribeTransactionsOrOutputsWithProof(_)
            )
    }
}

/// 获取指定版本 state values 的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateValuesWithProofRequest {
    pub version: Version,
    pub start_index: u64,
    pub end_index: u64,
}

/// 获取 epoch ending ledger infos 的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochEndingLedgerInfosRequest {
    pub start_epoch: Epoch,
    pub end_epoch: Epoch,
}

/// 获取最新 transactions 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTransactionsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
}

/// 获取最新 transactions 或 outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTransactionsOrOutputsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
}

/// 获取最新 transaction outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewTransactionOutputsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
}

/// 获取指定版本 state value 总数的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NumberOfStatesRequest {
    pub version: Version,
}

/// 订阅 transactions 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscribeTransactionsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
    pub subscription_stream_id: u64,
    pub subscription_stream_index: u64,
}

/// 订阅 transaction outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscribeTransactionOutputsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub subscription_stream_id: u64,
    pub subscription_stream_index: u64,
}

/// 订阅 transactions 或 outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubscribeTransactionsOrOutputsWithProofRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
    pub subscription_stream_id: u64,
    pub subscription_stream_index: u64,
}

/// 获取指定版本区间 transactions 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionsWithProofRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
    pub include_events: bool,
}

/// 获取指定版本区间 transaction outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionOutputsWithProofRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
}

/// 获取指定版本区间 transactions 或 outputs 及证明的请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionsOrOutputsWithProofRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
    pub include_events: bool,
}

/// 一个已发出但可能尚未返回的 data client 响应槽位。
///
/// `client_request` 保留原始请求，便于响应到达后做类型检查、缺口计算和重试；
/// `client_response` 由后台请求 task 填充，queue 头部槽位完成后才能向 listener 发通知。
pub struct PendingClientResponse {
    pub client_request: DataClientRequest,
    pub client_response: Option<Result<Response<ResponsePayload>, aptos_data_client::error::Error>>,
}

impl PendingClientResponse {
    pub fn new(client_request: DataClientRequest) -> Self {
        Self {
            client_request,
            client_response: None,
        }
    }

    #[cfg(test)]
    /// 测试用：创建一个已经带有响应的 pending client response。
    pub fn new_with_response(
        client_request: DataClientRequest,
        client_response: Result<Response<ResponsePayload>, aptos_data_client::error::Error>,
    ) -> Self {
        Self {
            client_request,
            client_response: Some(client_response),
        }
    }
}

impl Debug for PendingClientResponse {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "Client request: {:?}, client response: {:?}",
            self.client_request, self.client_response
        )
    }
}
