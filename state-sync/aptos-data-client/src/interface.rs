// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error, error::Error, global_summary::GlobalDataSummary};
use aptos_storage_service_types::{responses::TransactionOrOutputListWithProofV2, Epoch};
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures,
    state_store::state_value::StateValueChunkWithProof,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{fmt, time::Instant};

/// Aptos Data Client 向 state sync 和 data streaming service 暴露的请求接口。
///
/// 该 trait 只描述“从网络取到带证明的数据”这一边界。实现会负责 peer 选择、网络超时、
/// response 解码和错误反馈上下文；调用方仍必须验证 ledger info、proof、版本连续性和 epoch 边界。
#[async_trait]
pub trait AptosDataClientInterface {
    /// 获取当前网络中可用数据的聚合 summary。
    ///
    /// 该调用应当很轻量，通常直接返回 data client 缓存的快照。返回值可能落后于最新 peer 广告，
    /// 因此只能用于规划请求范围，不能作为最终数据可用性的证明。
    fn get_global_data_summary(&self) -> GlobalDataSummary;

    /// 获取 `[start_epoch, expected_end_epoch]` 内的 epoch ending ledger infos。
    ///
    /// 返回结果可能少于请求范围，例如 server 端按 chunk 限制截断或网络层为了容错只返回部分数据。
    /// 调用方必须检查返回区间是否覆盖自己的目标 epoch；无法取得任何可用数据时返回错误。
    async fn get_epoch_ending_ledger_infos(
        &self,
        start_epoch: Epoch,
        expected_end_epoch: Epoch,
        request_timeout_ms: u64,
    ) -> error::Result<Response<Vec<LedgerInfoWithSignatures>>>;

    /// 获取从 `known_version + 1` 开始的新 transaction outputs 及证明。
    ///
    /// 请求以 `known_epoch` 作为调用方已知的 epoch 边界；结束版本和 proof version 由 server 根据可用数据决定。
    /// 调用方必须验证返回 ledger info 与本地 trusted waypoint/ledger info 链一致。
    async fn get_new_transaction_outputs_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionOutputListWithProofV2, LedgerInfoWithSignatures)>>;

    /// 获取从 `known_version + 1` 开始的新 transactions 及证明。
    ///
    /// `include_events` 控制返回 proof 是否携带事件。server 决定本次返回的结束版本；
    /// 调用方负责检查交易连续性和 proof 覆盖关系。
    async fn get_new_transactions_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionListWithProofV2, LedgerInfoWithSignatures)>>;

    /// 获取从 `known_version + 1` 开始的新 transactions 或 outputs 及证明。
    ///
    /// server 可根据自身配置和压缩/降级策略返回交易列表或 output 列表。调用方必须接受两种 payload，
    /// 并根据同步模式决定后续走执行还是 apply-output 路径。
    async fn get_new_transactions_or_outputs_with_proof(
        &self,
        known_version: Version,
        known_epoch: Epoch,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)>>;

    /// 获取指定版本的 state value 总数。
    ///
    /// fast sync 用该值规划 state snapshot 的 chunk 范围。返回的是该版本下的索引空间大小，
    /// 不代表任意 peer 都能服务后续所有 state chunks。
    async fn get_number_of_states(
        &self,
        version: Version,
        request_timeout_ms: u64,
    ) -> error::Result<Response<u64>>;

    /// 获取指定版本下 `[start_index, end_index]` 的 state value chunk 及证明。
    ///
    /// proof version 与请求的 `version` 相同。server 可能为了 chunk 或响应大小限制返回更少 state values；
    /// 调用方必须根据返回的索引范围推进下一次请求，并验证 sparse Merkle proof。
    async fn get_state_values_with_proof(
        &self,
        version: u64,
        start_index: u64,
        end_index: u64,
        request_timeout_ms: u64,
    ) -> error::Result<Response<StateValueChunkWithProof>>;

    /// 获取 `[start_version, end_version]` 内的 transaction outputs 及证明。
    ///
    /// proof 相对于 `proof_version` 验证，通常由上层选择已信任或目标 ledger version。server 可返回
    /// 少于请求数量的 outputs；调用方必须检查实际返回范围并继续分页。
    async fn get_transaction_outputs_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        request_timeout_ms: u64,
    ) -> error::Result<Response<TransactionOutputListWithProofV2>>;

    /// 获取 `[start_version, end_version]` 内的 transactions 及证明。
    ///
    /// proof 相对于 `proof_version`；`include_events` 为 true 时，事件 proof 也会随交易返回。
    /// 返回数量可能因网络或 chunk 限制缩小，调用方必须根据实际结束版本继续请求。
    async fn get_transactions_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<TransactionListWithProofV2>>;

    /// 获取 `[start_version, end_version]` 内的 transactions 或 outputs 及证明。
    ///
    /// 该接口允许 server 在交易和 output 两种表示之间选择，以适配节点配置和响应大小。
    /// 调用方需要同时支持两类 payload，并用 `proof_version` 验证返回数据。
    async fn get_transactions_or_outputs_with_proof(
        &self,
        proof_version: Version,
        start_version: Version,
        end_version: Version,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<TransactionOrOutputListWithProofV2>>;

    /// 订阅从 `known_version + 1` 开始的新 transaction outputs 及证明。
    ///
    /// `SubscriptionRequestMetadata` 标识 stream 起点、stream id 和本次请求在 stream 内的索引。
    /// data client 会尽量把同一 stream 绑定到同一个 peer；若无法继续服务，会返回错误让上层重建 stream。
    async fn subscribe_to_transaction_outputs_with_proof(
        &self,
        subscription_request_metadata: SubscriptionRequestMetadata,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionOutputListWithProofV2, LedgerInfoWithSignatures)>>;

    /// 订阅从 `known_version + 1` 开始的新 transactions 及证明。
    ///
    /// `include_events` 为 true 时返回事件。server 决定每次响应的结束版本和 proof version；
    /// 调用方必须验证响应与 stream index 的连续性。
    async fn subscribe_to_transactions_with_proof(
        &self,
        subscription_request_metadata: SubscriptionRequestMetadata,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionListWithProofV2, LedgerInfoWithSignatures)>>;

    /// 订阅从 `known_version + 1` 开始的新 transactions 或 outputs 及证明。
    ///
    /// 该接口把订阅语义和 transaction-or-output 降级语义合并。返回 payload 的实际类型由 server 决定，
    /// 但 stream id/index 必须由调用方持续推进。
    async fn subscribe_to_transactions_or_outputs_with_proof(
        &self,
        subscription_request_metadata: SubscriptionRequestMetadata,
        include_events: bool,
        request_timeout_ms: u64,
    ) -> error::Result<Response<(TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)>>;
}

/// 每个 subscription 请求携带的 stream 元数据。
///
/// 该结构由上层 data streaming service 生成并随请求传入。data client 只用它维护 peer 粘性，
/// 不会自行推进 index 或验证版本连续性。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct SubscriptionRequestMetadata {
    /// stream 开始时调用方已知的最高 transaction version。
    pub known_version_at_stream_start: u64,
    /// stream 开始时调用方已知的最高 epoch。
    pub known_epoch_at_stream_start: u64,
    /// subscription stream 的唯一 id，用于把连续请求粘到同一 peer。
    pub subscription_stream_id: u64,
    /// 当前请求在该 stream 内的索引，由上层随每次订阅请求单调推进。
    pub subscription_stream_index: u64,
}

/// 调用方可反馈给 Aptos Data Client 的响应错误类型。
///
/// data client 无法完全验证所有 proof 和 payload 语义；上层发现无效数据后通过该枚举影响 peer 评分。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum ResponseError {
    InvalidData,
    InvalidPayloadDataType,
    ProofVerificationError,
}

/// 允许 response consumer 对已返回响应提供错误反馈的回调。
///
/// 回调通常持有底层 data client 的 clone，以及定位原始请求所需的上下文。它解决的边界是：
/// data client 负责网络和类型层面的校验，但 proof、ledger info 和 payload 语义常由上层组件验证。
///
/// 如果上层确认响应无效，应调用 `notify_bad_response()`，让最初提供该数据的 peer 被扣分。
pub trait ResponseCallback: fmt::Debug + Send + Sync + 'static {
    // TODO(philiphayes): 理想情况下这里应接收 `self: Box<Self>` 并消费 callback，
    // 从类型上表达一次响应只应报告一次错误；当前 state-sync-v2 调用方式还难以满足该签名。
    fn notify_bad_response(&self, error: ResponseError);
}

/// 每个请求/响应对的本地唯一 id。
pub type ResponseId = u64;

#[derive(Debug)]
pub struct ResponseContext {
    /// response context 创建时间。
    ///
    /// 上层用它计算从 data client 返回到处理完成之间的延迟；它不是网络发送时间。
    pub creation_time: Instant,
    /// 当前请求/响应对的唯一 id，主要用于日志和调试关联。
    pub id: ResponseId,
    /// 向 data client 数据源反馈该响应错误的回调。
    ///
    /// `Box<dyn ResponseCallback>` 把具体 data client 实现隐藏在 trait object 后；所有权随
    /// `ResponseContext` 一起转移给 consumer。
    pub response_callback: Box<dyn ResponseCallback>,
}

impl ResponseContext {
    pub fn new(id: ResponseId, response_callback: Box<dyn ResponseCallback>) -> Self {
        Self {
            creation_time: Instant::now(),
            id,
            response_callback,
        }
    }
}

/// 单次 Data Client API 调用的响应。
///
/// `context` 携带反馈与度量所需元数据，`payload` 是调用方请求的实际数据。调用方可以通过
/// `into_parts()` 拆分所有权，或通过 `map()` 在保留 context 的同时转换 payload。
#[derive(Debug)]
pub struct Response<T> {
    /// 响应上下文，包含创建时间、请求 id 和错误反馈回调。
    pub context: ResponseContext,
    /// 实际响应 payload，所有权随 `Response<T>` 返回给调用方。
    pub payload: T,
}

impl<T> Response<T> {
    pub fn new(context: ResponseContext, payload: T) -> Self {
        Self { context, payload }
    }

    pub fn into_payload(self) -> T {
        self.payload
    }

    pub fn into_parts(self) -> (ResponseContext, T) {
        (self.context, self.payload)
    }

    pub fn map<U, F>(self, f: F) -> Response<U>
    where
        F: FnOnce(T) -> U,
    {
        let (context, payload) = self.into_parts();
        Response::new(context, f(payload))
    }
}

/// data client 可返回的不同响应 payload。
///
/// 该枚举用于 data streaming service 将多个具体接口的响应统一放入通知流。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResponsePayload {
    EpochEndingLedgerInfos(Vec<LedgerInfoWithSignatures>),
    NewTransactionOutputsWithProof((TransactionOutputListWithProofV2, LedgerInfoWithSignatures)),
    NewTransactionsWithProof((TransactionListWithProofV2, LedgerInfoWithSignatures)),
    NumberOfStates(u64),
    StateValuesWithProof(StateValueChunkWithProof),
    TransactionOutputsWithProof(TransactionOutputListWithProofV2),
    TransactionsWithProof(TransactionListWithProofV2),
}

impl ResponsePayload {
    /// 返回 payload 类型标签，用于日志和指标。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::EpochEndingLedgerInfos(_) => "epoch_ending_ledger_infos",
            Self::NewTransactionOutputsWithProof(_) => "new_transaction_outputs_with_proof",
            Self::NewTransactionsWithProof(_) => "new_transactions_with_proof",
            Self::NumberOfStates(_) => "number_of_states",
            Self::StateValuesWithProof(_) => "state_values_with_proof",
            Self::TransactionOutputsWithProof(_) => "transaction_outputs_with_proof",
            Self::TransactionsWithProof(_) => "transactions_with_proof",
        }
    }

    /// 返回 payload 中包含的数据项数量。
    ///
    /// 对 `NumberOfStates` 而言，响应本身只携带一个计数值，因此 chunk size 记为 1；
    /// 其它变体返回交易、output、state value 或 ledger info 的实际数量。
    pub fn get_data_chunk_size(&self) -> usize {
        match self {
            Self::EpochEndingLedgerInfos(epoch_ending_ledger_infos) => {
                epoch_ending_ledger_infos.len()
            },
            Self::NewTransactionOutputsWithProof((outputs_with_proof, _)) => {
                outputs_with_proof.get_num_outputs()
            },
            Self::NewTransactionsWithProof((transactions_with_proof, _)) => {
                transactions_with_proof.get_num_transactions()
            },
            Self::NumberOfStates(_) => {
                1 // state 数量本身是一个单独的 `u64`。
            },
            Self::StateValuesWithProof(state_values_with_proof) => {
                state_values_with_proof.raw_values.len()
            },
            Self::TransactionOutputsWithProof(outputs_with_proof) => {
                outputs_with_proof.get_num_outputs()
            },
            Self::TransactionsWithProof(transactions_with_proof) => {
                transactions_with_proof.get_num_transactions()
            },
        }
    }
}

impl From<StateValueChunkWithProof> for ResponsePayload {
    fn from(inner: StateValueChunkWithProof) -> Self {
        Self::StateValuesWithProof(inner)
    }
}

impl From<Vec<LedgerInfoWithSignatures>> for ResponsePayload {
    fn from(inner: Vec<LedgerInfoWithSignatures>) -> Self {
        Self::EpochEndingLedgerInfos(inner)
    }
}

impl From<(TransactionOutputListWithProofV2, LedgerInfoWithSignatures)> for ResponsePayload {
    fn from(inner: (TransactionOutputListWithProofV2, LedgerInfoWithSignatures)) -> Self {
        Self::NewTransactionOutputsWithProof(inner)
    }
}

impl From<(TransactionListWithProofV2, LedgerInfoWithSignatures)> for ResponsePayload {
    fn from(inner: (TransactionListWithProofV2, LedgerInfoWithSignatures)) -> Self {
        Self::NewTransactionsWithProof(inner)
    }
}

impl TryFrom<(TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures)> for ResponsePayload {
    type Error = Error;

    fn try_from(
        inner: (TransactionOrOutputListWithProofV2, LedgerInfoWithSignatures),
    ) -> error::Result<Self, Error> {
        let ((transaction_list, output_list), ledger_info) = inner;
        if let Some(transaction_list) = transaction_list {
            Ok(Self::NewTransactionsWithProof((
                transaction_list,
                ledger_info,
            )))
        } else if let Some(output_list) = output_list {
            Ok(Self::NewTransactionOutputsWithProof((
                output_list,
                ledger_info,
            )))
        } else {
            Err(Error::InvalidResponse(
                "Invalid response! No transaction or output list was returned!".into(),
            ))
        }
    }
}

impl From<u64> for ResponsePayload {
    fn from(inner: u64) -> Self {
        Self::NumberOfStates(inner)
    }
}

impl From<TransactionOutputListWithProofV2> for ResponsePayload {
    fn from(inner: TransactionOutputListWithProofV2) -> Self {
        Self::TransactionOutputsWithProof(inner)
    }
}

impl From<TransactionListWithProofV2> for ResponsePayload {
    fn from(inner: TransactionListWithProofV2) -> Self {
        Self::TransactionsWithProof(inner)
    }
}

impl TryFrom<TransactionOrOutputListWithProofV2> for ResponsePayload {
    type Error = Error;

    fn try_from(inner: TransactionOrOutputListWithProofV2) -> error::Result<Self, Error> {
        let (transaction_list, output_list) = inner;
        if let Some(transaction_list) = transaction_list {
            Ok(Self::TransactionsWithProof(transaction_list))
        } else if let Some(output_list) = output_list {
            Ok(Self::TransactionOutputsWithProof(output_list))
        } else {
            Err(Error::InvalidResponse(
                "Invalid response! No transaction or output list was returned!".into(),
            ))
        }
    }
}
