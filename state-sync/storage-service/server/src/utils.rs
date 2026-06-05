// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error, handler::Handler, metrics, moderator::RequestModerator, network::ResponseSender,
    optimistic_fetch::OptimisticFetchRequest, storage::StorageReaderInterface,
    subscription::SubscriptionStreamRequests,
};
use aptos_config::network_id::PeerNetworkId;
use aptos_metrics_core::HistogramVec;
use aptos_storage_service_types::{
    requests::{DataRequest, EpochEndingLedgerInfoRequest, StorageServiceRequest},
    responses::{
        DataResponse, NewTransactionDataWithProofResponse, StorageServerSummary,
        StorageServiceResponse,
    },
};
use aptos_time_service::TimeService;
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use mini_moka::sync::Cache;
use once_cell::sync::Lazy;
use std::{sync::Arc, time::Instant};

/// 获取指定 epoch 的 epoch ending ledger info。
///
/// 该 helper 复用 `Handler::process_request()`，因此仍会经过 request moderation、LRU cache 和 storage
/// response 构造路径。它只在 server 内部使用，响应不会走网络，所以请求禁用压缩。
pub fn get_epoch_ending_ledger_info<T: StorageReaderInterface>(
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    epoch: u64,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    peer_network_id: &PeerNetworkId,
    storage: T,
    time_service: TimeService,
) -> aptos_storage_service_types::Result<LedgerInfoWithSignatures, Error> {
    // 构造只请求单个 epoch 的 storage request。
    let data_request = DataRequest::GetEpochEndingLedgerInfos(EpochEndingLedgerInfoRequest {
        start_epoch: epoch,
        expected_end_epoch: epoch,
    });
    let storage_request = StorageServiceRequest::new(
        data_request,
        // 内部调用不经过网络，不需要压缩响应。
        false,
    );

    // 使用 handler 统一执行审核和读取逻辑。
    let handler = Handler::new(
        cached_storage_server_summary,
        optimistic_fetches,
        lru_response_cache,
        request_moderator,
        storage,
        subscriptions,
        time_service,
    );
    let storage_response = handler.process_request(peer_network_id, storage_request, true);

    // 校验响应类型并取出第一个 ledger info。
    match storage_response {
        Ok(storage_response) => match &storage_response.get_data_response() {
            Ok(DataResponse::EpochEndingLedgerInfos(epoch_change_proof)) => {
                if let Some(ledger_info) = epoch_change_proof.ledger_info_with_sigs.first() {
                    Ok(ledger_info.clone())
                } else {
                    Err(Error::UnexpectedErrorEncountered(
                        "Empty change proof found!".into(),
                    ))
                }
            },
            data_response => Err(Error::StorageErrorEncountered(format!(
                "Failed to get epoch ending ledger info! Got: {:?}",
                data_response
            ))),
        },
        Err(error) => Err(Error::StorageErrorEncountered(format!(
            "Failed to get epoch ending ledger info! Error: {:?}",
            error
        ))),
    }
}

/// 按目标 ledger info 通知 peer 有新数据可用。
///
/// 函数先处理普通 missing data request，再把返回的普通响应转换成 `New*` 响应，并通过原 RPC sender
/// 回复给 peer。返回值是已发送的原始 data response 副本，subscription 状态机会用它推进 known
/// version/epoch。
///
/// 不需要在这里重新检查响应大小：每个子响应在 storage 读取阶段已经应用 chunk/frame 限制，外层转换只增加
/// target ledger info。
pub fn notify_peer_of_new_data<T: StorageReaderInterface>(
    cached_storage_server_summary: Arc<ArcSwap<StorageServerSummary>>,
    optimistic_fetches: Arc<DashMap<PeerNetworkId, OptimisticFetchRequest>>,
    subscriptions: Arc<DashMap<PeerNetworkId, SubscriptionStreamRequests>>,
    lru_response_cache: Cache<StorageServiceRequest, StorageServiceResponse>,
    request_moderator: Arc<RequestModerator>,
    storage: T,
    time_service: TimeService,
    peer_network_id: &PeerNetworkId,
    missing_data_request: StorageServiceRequest,
    target_ledger_info: LedgerInfoWithSignatures,
    response_sender: ResponseSender,
) -> aptos_storage_service_types::Result<DataResponse, Error> {
    // 先用普通 storage 请求读取 peer 缺失的数据。
    let use_compression = missing_data_request.use_compression;
    let handler = Handler::new(
        cached_storage_server_summary,
        optimistic_fetches,
        lru_response_cache,
        request_moderator,
        storage,
        subscriptions,
        time_service,
    );
    let storage_response =
        handler.process_request(peer_network_id, missing_data_request.clone(), true);

    // 将普通响应转换为等待新数据路径使用的 `New*` 响应。
    let transformed_data_response = match storage_response {
        Ok(storage_response) => match storage_response.get_data_response() {
            Ok(DataResponse::TransactionsWithProof(transactions_with_proof)) => {
                DataResponse::NewTransactionsWithProof((
                    transactions_with_proof,
                    target_ledger_info,
                ))
            },
            Ok(DataResponse::TransactionOutputsWithProof(outputs_with_proof)) => {
                DataResponse::NewTransactionOutputsWithProof((
                    outputs_with_proof,
                    target_ledger_info,
                ))
            },
            Ok(DataResponse::TransactionsOrOutputsWithProof((
                transactions_with_proof,
                outputs_with_proof,
            ))) => {
                if let Some(transactions_with_proof) = transactions_with_proof {
                    DataResponse::NewTransactionsOrOutputsWithProof((
                        (Some(transactions_with_proof), None),
                        target_ledger_info,
                    ))
                } else if let Some(outputs_with_proof) = outputs_with_proof {
                    DataResponse::NewTransactionsOrOutputsWithProof((
                        (None, Some(outputs_with_proof)),
                        target_ledger_info,
                    ))
                } else {
                    return Err(Error::UnexpectedErrorEncountered(
                        "Failed to get a transaction or output response for peer!".into(),
                    ));
                }
            },
            Ok(DataResponse::TransactionDataWithProof(transaction_data_with_proof)) => {
                DataResponse::NewTransactionDataWithProof(NewTransactionDataWithProofResponse {
                    transaction_data_response_type: transaction_data_with_proof
                        .transaction_data_response_type,
                    transaction_list_with_proof: transaction_data_with_proof
                        .transaction_list_with_proof,
                    transaction_output_list_with_proof: transaction_data_with_proof
                        .transaction_output_list_with_proof,
                    ledger_info_with_signatures: target_ledger_info,
                })
            },
            data_response => {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Failed to get appropriate data response for peer! Got: {:?}",
                    data_response
                )))
            },
        },
        response => {
            return Err(Error::UnexpectedErrorEncountered(format!(
                "Failed to fetch missing data for peer! {:?}",
                response
            )))
        },
    };

    // 按原请求 compression 标志构造协议响应。
    let storage_response =
        match StorageServiceResponse::new(transformed_data_response.clone(), use_compression) {
            Ok(storage_response) => storage_response,
            Err(error) => {
                return Err(Error::UnexpectedErrorEncountered(format!(
                    "Failed to create transformed response! Error: {:?}",
                    error
                )));
            },
        };

    // 消费 sender，把响应发回等待中的 peer。
    handler.send_response(missing_data_request, Ok(storage_response), response_sender);

    Ok(transformed_data_response)
}

/// 调用函数并记录执行耗时。
///
/// histogram label 可以来自 `(peer, request)`，也可以来自额外 `histogram_label`。如果调用方提供
/// `start_time`，计时从该时间开始；否则从调用函数前开始。函数结果会追加 success/failure label。
pub fn execute_and_time_duration<T, F>(
    histogram: &Lazy<HistogramVec>,
    peer_and_request: Option<(&PeerNetworkId, &StorageServiceRequest)>,
    histogram_label: Option<String>,
    function_to_call: F,
    start_time: Option<Instant>,
) -> Result<T, Error>
where
    F: FnOnce() -> Result<T, Error>,
{
    // 没有外部起始时间时，以当前时间作为计时起点。
    let start_time = start_time.unwrap_or_else(Instant::now);

    // 执行被计时函数，并保留其原始结果。
    let result = function_to_call();

    // 根据函数是否成功选择结果 label。
    let result_label = if result.is_ok() {
        metrics::RESULT_SUCCESS
    } else {
        metrics::RESULT_FAILURE
    };

    // 按约定组装 histogram labels。
    let mut label_values = vec![];
    if let Some((peer, request)) = peer_and_request {
        // 添加网络和请求类型 labels。
        label_values.push(peer.network_id().as_str().into());
        label_values.push(request.get_label());
    }
    if let Some(histogram_label) = histogram_label {
        // 添加调用方提供的额外 label。
        label_values.push(histogram_label);
    }
    // result label 固定放在最后。
    label_values.push(result_label.into());

    // 记录耗时。
    metrics::observe_duration(histogram, label_values, start_time);

    // 保持原函数返回值不变。
    result
}
