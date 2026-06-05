// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    data_notification::NotificationId,
    data_stream::{DataStreamId, DataStreamListener},
    error::Error,
};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use async_trait::async_trait;
use futures::{
    channel::{mpsc, oneshot},
    stream::FusedStream,
    SinkExt, Stream,
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

pub type Epoch = u64;

/// state sync 用于从 Aptos 网络拉取同步数据的 streaming client 接口。
///
/// 语义约束：
///
/// 1. streaming service 按顺序发送 data notifications。客户端可以按接收顺序处理，例如交易流中的
///    transaction versions 单调递增。
/// 2. stream 完成或提前结束时，listener 会收到 `EndOfStream`。收到后客户端必须调用本接口终止
///    stream，并可携带对最后一个 notification 的反馈。
#[async_trait]
pub trait DataStreamingClient {
    /// 获取指定版本的所有 state values。
    ///
    /// 如果提供 `start_index`，从该索引开始拉取；否则从 0 开始。指定版本必须是 epoch ending version，
    /// state proofs 也基于同一版本。
    async fn get_all_state_values(
        &self,
        version: Version,
        start_index: Option<u64>,
    ) -> Result<DataStreamListener, Error>;

    /// 获取从 `start_epoch` 开始到网络当前广告最高 epoch 的所有 epoch ending ledger infos。
    async fn get_all_epoch_ending_ledger_infos(
        &self,
        start_epoch: Epoch,
    ) -> Result<DataStreamListener, Error>;

    /// 获取 `[start_version, end_version]` 内所有 transaction outputs 及证明。
    ///
    /// proof 相对于指定 `proof_version` 验证。
    async fn get_all_transaction_outputs(
        &self,
        start_version: Version,
        end_version: Version,
        proof_version: Version,
    ) -> Result<DataStreamListener, Error>;

    /// 获取 `[start_version, end_version]` 内所有 transactions 及证明。
    ///
    /// proof 相对于 `proof_version`；`include_events` 为 true 时事件也包含在 proof 中。
    async fn get_all_transactions(
        &self,
        start_version: Version,
        end_version: Version,
        proof_version: Version,
        include_events: bool,
    ) -> Result<DataStreamListener, Error>;

    /// 获取 `[start_version, end_version]` 内所有 transactions 或 outputs 及证明。
    ///
    /// server 可返回交易或 output 表示；若返回交易且 `include_events` 为 true，事件会包含在 proof 中。
    async fn get_all_transactions_or_outputs(
        &self,
        start_version: Version,
        end_version: Version,
        proof_version: Version,
        include_events: bool,
    ) -> Result<DataStreamListener, Error>;

    /// 随链增长连续 stream transaction outputs 及证明。
    ///
    /// stream 从 `known_version + 1` 开始，`known_epoch` 必须是包含该版本的 epoch。若
    /// `known_version` 本身发生 epoch change，客户端必须已经将该边界反映到 `known_epoch`。
    /// 同一 epoch 内 output proof version 绑定到 ledger info；跨 epoch 由 epoch ending ledger info
    /// 表示边界。
    ///
    /// 如果提供 `target`，stream 到达目标后结束；否则持续运行。
    async fn continuously_stream_transaction_outputs(
        &self,
        known_version: u64,
        known_epoch: u64,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error>;

    /// 随链增长连续 stream transactions 及证明。
    ///
    /// stream 从 `known_version + 1` 和 `known_epoch` 开始，epoch 边界语义与 output stream 相同。
    /// `include_events` 为 true 时事件随 proof 返回。
    ///
    /// 如果提供 `target`，stream 到达目标后结束；否则持续运行。
    async fn continuously_stream_transactions(
        &self,
        start_version: Version,
        start_epoch: Epoch,
        include_events: bool,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error>;

    /// 随链增长连续 stream transactions 或 outputs 及证明。
    ///
    /// stream 起点和 epoch 边界语义与其它连续 stream 相同。server 可按可用性返回交易或 output；
    /// 若返回交易且 `include_events` 为 true，事件会包含在 proof 中。
    ///
    /// 如果提供 `target`，stream 到达目标后结束；否则持续运行。
    async fn continuously_stream_transactions_or_outputs(
        &self,
        start_version: Version,
        start_epoch: Epoch,
        include_events: bool,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error>;

    /// 终止指定 stream，并可携带 notification 反馈。
    ///
    /// 客户端必须显式终止已完成 stream。若 payload 验证失败，也应通过 feedback 告知 streaming service，
    /// 由其终止 stream 并把错误反馈到 data client/peer scoring。需要继续拉取数据时必须新建 stream。
    async fn terminate_stream_with_feedback(
        &self,
        data_stream_id: DataStreamId,
        notification_and_feedback: Option<NotificationAndFeedback>,
    ) -> Result<(), Error>;
}

/// data streaming client 与 streaming service 之间的请求消息。
///
/// streaming service 处理 `stream_request` 后，通过 `response_sender` 返回 stream listener 或错误。
#[derive(Debug)]
pub struct StreamRequestMessage {
    pub stream_request: StreamRequest,
    pub response_sender: oneshot::Sender<Result<DataStreamListener, Error>>,
}

/// 客户端提交给 streaming service 的 stream 请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StreamRequest {
    GetAllEpochEndingLedgerInfos(GetAllEpochEndingLedgerInfosRequest),
    GetAllStates(GetAllStatesRequest),
    GetAllTransactions(GetAllTransactionsRequest),
    GetAllTransactionOutputs(GetAllTransactionOutputsRequest),
    GetAllTransactionsOrOutputs(GetAllTransactionsOrOutputsRequest),
    ContinuouslyStreamTransactions(ContinuouslyStreamTransactionsRequest),
    ContinuouslyStreamTransactionOutputs(ContinuouslyStreamTransactionOutputsRequest),
    ContinuouslyStreamTransactionsOrOutputs(ContinuouslyStreamTransactionsOrOutputsRequest),
    TerminateStream(TerminateStreamRequest),
}

impl StreamRequest {
    /// 返回 stream request 的日志和指标 label。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::GetAllEpochEndingLedgerInfos(_) => "get_all_epoch_ending_ledger_infos",
            Self::GetAllStates(_) => "get_all_states",
            Self::GetAllTransactions(_) => "get_all_transactions",
            Self::GetAllTransactionOutputs(_) => "get_all_transaction_outputs",
            Self::GetAllTransactionsOrOutputs(_) => "get_all_transactions_or_outputs",
            Self::ContinuouslyStreamTransactions(_) => "continuously_stream_transactions",
            Self::ContinuouslyStreamTransactionOutputs(_) => {
                "continuously_stream_transaction_outputs"
            },
            Self::ContinuouslyStreamTransactionsOrOutputs(_) => {
                "continuously_stream_transactions_or_outputs"
            },
            Self::TerminateStream(_) => "terminate_stream",
        }
    }
}

/// 获取所有可用 epoch ending ledger infos 的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAllEpochEndingLedgerInfosRequest {
    pub start_epoch: Epoch,
}

/// 获取指定版本所有 states 的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAllStatesRequest {
    pub version: Version,
    pub start_index: u64,
}

/// 获取所有指定区间 transactions 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAllTransactionsRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
    pub include_events: bool,
}

/// 获取所有指定区间 transaction outputs 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAllTransactionOutputsRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
}

/// 获取所有指定区间 transactions 或 outputs 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetAllTransactionsOrOutputsRequest {
    pub start_version: Version,
    pub end_version: Version,
    pub proof_version: Version,
    pub include_events: bool,
}

/// 连续 stream transactions 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuouslyStreamTransactionsRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
    pub target: Option<LedgerInfoWithSignatures>,
}

/// 连续 stream transaction outputs 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuouslyStreamTransactionOutputsRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub target: Option<LedgerInfoWithSignatures>,
}

/// 连续 stream transactions 或 outputs 及证明的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuouslyStreamTransactionsOrOutputsRequest {
    pub known_version: Version,
    pub known_epoch: Epoch,
    pub include_events: bool,
    pub target: Option<LedgerInfoWithSignatures>,
}

/// 终止 stream 并提供 payload 反馈的客户端请求。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminateStreamRequest {
    pub data_stream_id: DataStreamId,
    pub notification_and_feedback: Option<NotificationAndFeedback>,
}

/// 针对某个 notification 的客户端反馈。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotificationFeedback {
    EmptyPayloadData,
    EndOfStream,
    InvalidPayloadData,
    PayloadProofFailed,
    PayloadTypeIsIncorrect,
}

impl NotificationFeedback {
    /// 返回 notification feedback 的日志和指标 label。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::EmptyPayloadData => "empty_payload_data",
            Self::EndOfStream => "end_of_stream",
            Self::InvalidPayloadData => "invalid_payload_data",
            Self::PayloadProofFailed => "payload_proof_failed",
            Self::PayloadTypeIsIncorrect => "payload_type_is_correct",
        }
    }
}

/// 与 streaming service 通信的客户端句柄。
#[derive(Clone)]
pub struct StreamingServiceClient {
    request_sender: mpsc::UnboundedSender<StreamRequestMessage>,
}

impl StreamingServiceClient {
    pub fn new(request_sender: mpsc::UnboundedSender<StreamRequestMessage>) -> Self {
        Self { request_sender }
    }

    async fn send_stream_request(
        &self,
        client_request: StreamRequest,
    ) -> Result<oneshot::Receiver<Result<DataStreamListener, Error>>, Error> {
        let mut request_sender = self.request_sender.clone();
        let (response_sender, response_receiver) = oneshot::channel();
        let request_message = StreamRequestMessage {
            stream_request: client_request,
            response_sender,
        };
        request_sender.send(request_message).await?;

        Ok(response_receiver)
    }

    async fn send_request_and_await_response(
        &self,
        client_request: StreamRequest,
    ) -> Result<DataStreamListener, Error> {
        let response_receiver = self.send_stream_request(client_request).await?;
        response_receiver.await?
    }
}

#[async_trait]
impl DataStreamingClient for StreamingServiceClient {
    async fn get_all_state_values(
        &self,
        version: u64,
        start_index: Option<u64>,
    ) -> Result<DataStreamListener, Error> {
        let start_index = start_index.unwrap_or(0);
        let client_request = StreamRequest::GetAllStates(GetAllStatesRequest {
            version,
            start_index,
        });
        self.send_request_and_await_response(client_request).await
    }

    async fn get_all_epoch_ending_ledger_infos(
        &self,
        start_epoch: u64,
    ) -> Result<DataStreamListener, Error> {
        let client_request =
            StreamRequest::GetAllEpochEndingLedgerInfos(GetAllEpochEndingLedgerInfosRequest {
                start_epoch,
            });
        self.send_request_and_await_response(client_request).await
    }

    async fn get_all_transaction_outputs(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
    ) -> Result<DataStreamListener, Error> {
        let client_request =
            StreamRequest::GetAllTransactionOutputs(GetAllTransactionOutputsRequest {
                start_version,
                end_version,
                proof_version,
            });
        self.send_request_and_await_response(client_request).await
    }

    async fn get_all_transactions(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
        include_events: bool,
    ) -> Result<DataStreamListener, Error> {
        let client_request = StreamRequest::GetAllTransactions(GetAllTransactionsRequest {
            start_version,
            end_version,
            proof_version,
            include_events,
        });
        self.send_request_and_await_response(client_request).await
    }

    async fn get_all_transactions_or_outputs(
        &self,
        start_version: u64,
        end_version: u64,
        proof_version: u64,
        include_events: bool,
    ) -> Result<DataStreamListener, Error> {
        let client_request =
            StreamRequest::GetAllTransactionsOrOutputs(GetAllTransactionsOrOutputsRequest {
                start_version,
                end_version,
                proof_version,
                include_events,
            });
        self.send_request_and_await_response(client_request).await
    }

    async fn continuously_stream_transaction_outputs(
        &self,
        known_version: u64,
        known_epoch: u64,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error> {
        let client_request = StreamRequest::ContinuouslyStreamTransactionOutputs(
            ContinuouslyStreamTransactionOutputsRequest {
                known_version,
                known_epoch,
                target,
            },
        );
        self.send_request_and_await_response(client_request).await
    }

    async fn continuously_stream_transactions(
        &self,
        known_version: u64,
        known_epoch: u64,
        include_events: bool,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error> {
        let client_request =
            StreamRequest::ContinuouslyStreamTransactions(ContinuouslyStreamTransactionsRequest {
                known_version,
                known_epoch,
                include_events,
                target,
            });
        self.send_request_and_await_response(client_request).await
    }

    async fn continuously_stream_transactions_or_outputs(
        &self,
        known_version: u64,
        known_epoch: u64,
        include_events: bool,
        target: Option<LedgerInfoWithSignatures>,
    ) -> Result<DataStreamListener, Error> {
        let client_request = StreamRequest::ContinuouslyStreamTransactionsOrOutputs(
            ContinuouslyStreamTransactionsOrOutputsRequest {
                known_version,
                known_epoch,
                include_events,
                target,
            },
        );
        self.send_request_and_await_response(client_request).await
    }

    async fn terminate_stream_with_feedback(
        &self,
        data_stream_id: DataStreamId,
        notification_and_feedback: Option<NotificationAndFeedback>,
    ) -> Result<(), Error> {
        let client_request = StreamRequest::TerminateStream(TerminateStreamRequest {
            data_stream_id,
            notification_and_feedback,
        });
        // 终止请求不会返回 data stream listener，因此可以忽略 receiver。
        let _receiver = self.send_stream_request(client_request).await?;
        Ok(())
    }
}

/// 接收 streaming service client 请求的 listener。
///
/// 它实现 `Stream`，由 streaming service 主循环 poll；底层 channel 关闭时 stream 终止。
#[derive(Debug)]
pub struct StreamingServiceListener {
    request_receiver: mpsc::UnboundedReceiver<StreamRequestMessage>,
}

impl StreamingServiceListener {
    pub fn new(request_receiver: mpsc::UnboundedReceiver<StreamRequestMessage>) -> Self {
        Self { request_receiver }
    }
}

impl Stream for StreamingServiceListener {
    type Item = StreamRequestMessage;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().request_receiver).poll_next(cx)
    }
}

impl FusedStream for StreamingServiceListener {
    fn is_terminated(&self) -> bool {
        self.request_receiver.is_terminated()
    }
}

/// 客户端对已收到 notification 给出的反馈。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationAndFeedback {
    pub notification_id: NotificationId,
    pub notification_feedback: NotificationFeedback,
}

impl NotificationAndFeedback {
    pub fn new(
        notification_id: NotificationId,
        notification_feedback: NotificationFeedback,
    ) -> Self {
        Self {
            notification_id,
            notification_feedback,
        }
    }
}

/// 创建一对 `StreamingServiceClient` 和 `StreamingServiceListener`。
///
/// client 端发送 stream 请求，listener 端由 streaming service 轮询并返回响应。
pub fn new_streaming_service_client_listener_pair(
) -> (StreamingServiceClient, StreamingServiceListener) {
    let (request_sender, request_listener) = mpsc::unbounded();

    let streaming_service_client = StreamingServiceClient::new(request_sender);
    let streaming_service_listener = StreamingServiceListener::new(request_listener);

    (streaming_service_client, streaming_service_listener)
}
